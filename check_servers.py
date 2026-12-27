#!/usr/bin/env python3
"""Проверка VPN-серверов из подписок (GitLab CI).

Этапы:
1. Скачать все подписки из списка SUBS (вверху файла), убрать дубли.
2. TCP-пинг каждого сервера.
3. Режим CHECK_MODE=full: ещё и реальная проверка через xray (generate_204).
4. Рабочие серверы -> vpn.json и vpn.txt (в порядке подписок).
5. Отчёт для владельца -> report.md и report.json (время, ошибки, история).
"""
import asyncio
import base64
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.parse as up
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import requests

# Только ОБЩЕДОСТУПНЫЕ подписки: проект открытый, всё здесь видно всем. (название, ссылка)
SUBS = [
    ("vlessfo", "https://sub.vlessfo.ru/vlessforu/working_configs.txt"),
    ("roskompozor (mos.ru)", "https://hub.mos.ru/rkp/sub-roskompozor/raw/main/wl"),
    ("SlavaKat gist", "https://gist.githubusercontent.com/SlavaKat/2d75a18830db8315ee79d58f5ee62e30/raw/"),
    ("dangerden white", "https://raw.githubusercontent.com/dangerden41k/vpn-checker/main/white"),
]
# tcp  = только TCP-пинг (быстро); full = TCP + реальная проверка через xray
MODE = os.environ.get("CHECK_MODE", "tcp").lower()
REPORT_JSON = os.environ.get("REPORT_JSON", "report.json")
REPORT_MD = os.environ.get("REPORT_MD", "report.md")
HISTORY = 50
OUT = os.environ.get("OUT_FILE", "vpn.json")
TCP_TIMEOUT = float(os.environ.get("TCP_TIMEOUT", "2.5"))
TCP_CONCURRENCY = int(os.environ.get("TCP_CONCURRENCY", "500"))
BATCH = int(os.environ.get("BATCH", "80"))
BASE_PORT = 21000
TEST_URL = os.environ.get("TEST_URL", "http://cp.cloudflare.com/generate_204")
HTTP_TIMEOUT = float(os.environ.get("HTTP_TIMEOUT", "8"))

HTML_MARKERS = (
    "<!doctype",
    "<html",
    "<head",
    "<body",
    "<script",
    "<style",
    "<iframe",
    "</html>",
    "</body>",
    "</p>",
    "</div>",
    "ym(",
    "gtag(",
)
SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]{1,20}://")


def b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "ignore")


def looks_like_html_page(text, content_type=""):
    """Возвращает True, если вместо подписки приехала веб-страница или заглушка."""
    body = (text or "").strip()
    if not body:
        return False
    ct = (content_type or "").lower()
    lower = body.lower()
    has_marker = ("text/html" in ct) or any(m in lower for m in HTML_MARKERS)
    if not has_marker:
        return False

    # Страховка: если внутри всё же есть строки с конфигами (включая кастомные схемы),
    # не считаем ответ чистой HTML-страницей.
    for line in body.splitlines():
        item = line.strip()
        if not item or item.startswith(("<", "#")):
            continue
        if SCHEME_RE.match(item) and not item.lower().startswith(("http://", "https://")):
            return False
    return True


# ---------- подписки ----------
def fetch_sub(url):
    """Возвращает (список ссылок или None, текст ошибки или None)."""
    try:
        r = requests.get(url, timeout=30, headers={"User-Agent": "v2rayN/6.0"})
        r.raise_for_status()
        text = r.text.strip()
        content_type = r.headers.get("Content-Type", "")
    except requests.Timeout:
        return None, "таймаут (30 с)"
    except requests.HTTPError as e:
        return None, f"HTTP {e.response.status_code}"
    except requests.ConnectionError:
        return None, "не удалось подключиться (сайт недоступен или блокирует сервер)"
    except Exception as e:
        return None, type(e).__name__

    if not text:
        return None, "пустой ответ"

    # Сначала пробуем декодировать base64 целиком, если это не явный HTML
    candidate = text
    if "://" not in text and not text.lstrip().lower().startswith(("<!doctype", "<html")):
        try:
            decoded = b64d(text).strip()
            if decoded:
                candidate = decoded
        except Exception:
            pass

    if looks_like_html_page(candidate, content_type=content_type):
        return None, "HTML вместо подписки (сайт/заглушка)"

    links = [
        l.strip()
        for l in candidate.splitlines()
        if "://" in l and not l.lstrip().startswith("#")
    ]
    return links, None


# ---------- парсинг ссылок -> outbound для xray ----------
def make_stream(p, default_sec="none"):
    net = p.get("type", "tcp") or "tcp"
    if net == "raw":
        net = "tcp"
    sec = p.get("security", default_sec) or "none"
    if sec not in ("none", "tls", "reality"):
        return None
    st = {"network": net, "security": sec}
    if sec == "tls":
        tls = {
            "serverName": p.get("sni") or p.get("host", ""),
            "fingerprint": p.get("fp") or "chrome",
            "allowInsecure": p.get("allowInsecure") == "1" or p.get("insecure") == "1",
        }
        if p.get("alpn"):
            tls["alpn"] = p["alpn"].split(",")
        st["tlsSettings"] = tls
    elif sec == "reality":
        st["realitySettings"] = {
            "serverName": p.get("sni", ""),
            "fingerprint": p.get("fp") or "chrome",
            "publicKey": p.get("pbk", ""),
            "shortId": p.get("sid", ""),
            "spiderX": p.get("spx", ""),
        }
    if net == "ws":
        ws = {"path": p.get("path") or "/"}
        if p.get("host"):
            ws["headers"] = {"Host": p["host"]}
        st["wsSettings"] = ws
    elif net == "grpc":
        st["grpcSettings"] = {"serviceName": p.get("serviceName", "")}
    elif net == "httpupgrade":
        st["httpupgradeSettings"] = {"path": p.get("path") or "/", "host": p.get("host", "")}
    elif net in ("xhttp", "splithttp"):
        st["network"] = "xhttp"
        st["xhttpSettings"] = {
            "path": p.get("path") or "/",
            "host": p.get("host", ""),
            "mode": p.get("mode", "auto"),
        }
        if p.get("extra"):
            try:
                st["xhttpSettings"]["extra"] = json.loads(p["extra"])
            except Exception:
                pass
    elif net != "tcp":
        return None
    return st


def parse_link(link):
    try:
        proto = link.split("://", 1)[0].lower()
        if proto in ("vless", "trojan"):
            u = up.urlparse(link)
            p = {k: v[0] for k, v in up.parse_qs(u.query).items()}
            host, port = u.hostname, u.port
            secret = up.unquote(u.username or "")
            name = up.unquote(u.fragment)
            if proto == "vless":
                st = make_stream(p)
                if st is None:
                    return None
                user = {"id": secret, "encryption": p.get("encryption", "none")}
                if p.get("flow"):
                    user["flow"] = p["flow"]
                out = {
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
                    "streamSettings": st,
                }
            else:
                st = make_stream(p, default_sec="tls")
                if st is None:
                    return None
                out = {
                    "protocol": "trojan",
                    "settings": {"servers": [{"address": host, "port": port, "password": secret}]},
                    "streamSettings": st,
                }
        elif proto == "vmess":
            d = json.loads(b64d(link[8:]))
            host, port = d["add"], int(d["port"])
            secret, name = d["id"], d.get("ps", "")
            p = {
                "type": d.get("net", "tcp"),
                "security": "tls" if d.get("tls") == "tls" else "none",
                "sni": d.get("sni", ""),
                "host": d.get("host", ""),
                "path": d.get("path", ""),
                "alpn": d.get("alpn", ""),
                "fp": d.get("fp", ""),
                "serviceName": d.get("path", ""),
            }
            st = make_stream(p)
            if st is None:
                return None
            out = {
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": host,
                        "port": port,
                        "users": [{
                            "id": secret,
                            "alterId": int(d.get("aid") or 0),
                            "security": d.get("scy") or "auto",
                        }],
                    }]
                },
                "streamSettings": st,
            }
        elif proto == "ss":
            if "plugin=" in link:
                return None
            body, name = link[5:], ""
            if "#" in body:
                body, name = body.split("#", 1)
                name = up.unquote(name)
            body = body.split("?")[0]
            if "@" not in body:
                body = b64d(body)
            userinfo, hostport = body.rsplit("@", 1)
            if ":" not in userinfo:
                userinfo = b64d(userinfo)
            method, secret = userinfo.split(":", 1)
            host, port = hostport.rsplit(":", 1)
            host, port = host.strip("[]"), int(port)
            out = {
                "protocol": "shadowsocks",
                "settings": {"servers": [{"address": host, "port": port, "method": method, "password": secret}]},
            }
        else:
            return None
        if not host or not port:
            return None
        return {
            "proto": proto,
            "host": host,
            "port": int(port),
            "name": name,
            "key": (proto, host, int(port), secret),
            "out": out,
            "link": link,
        }
    except Exception:
        return None


# ---------- этап 1: TCP ----------
async def _tcp_ok(host, port, sem):
    async with sem:
        t = time.perf_counter()
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(host, port), TCP_TIMEOUT)
            ms = int((time.perf_counter() - t) * 1000)
            w.close()
            return max(ms, 1)
        except Exception:
            return None


async def tcp_filter(servers):
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(200))
    sem = asyncio.Semaphore(TCP_CONCURRENCY)
    res = await asyncio.gather(*(_tcp_ok(s["host"], s["port"], sem) for s in servers))
    out = []
    for s, ms in zip(servers, res):
        if ms is not None:
            s["tcp_ms"] = ms
            out.append(s)
    return out


# ---------- этап 2: реальная проверка через xray ----------
def probe(port):
    px = {"http": f"socks5h://127.0.0.1:{port}", "https": f"socks5h://127.0.0.1:{port}"}
    best = None
    for _ in range(2):
        try:
            t = time.perf_counter()
            r = requests.get(TEST_URL, proxies=px, timeout=HTTP_TIMEOUT, allow_redirects=False)
            if r.status_code != 204:
                return None
            ms = int((time.perf_counter() - t) * 1000)
            best = ms if best is None else min(best, ms)
        except Exception:
            return None
    return best


def test_batch(batch, wd):
    if not batch:
        return []
    cfg = {"log": {"loglevel": "none"}, "inbounds": [], "outbounds": [], "routing": {"rules": []}}
    for i, s in enumerate(batch):
        cfg["inbounds"].append({
            "tag": f"in{i}",
            "listen": "127.0.0.1",
            "port": BASE_PORT + i,
            "protocol": "socks",
            "settings": {"udp": False},
        })
        cfg["outbounds"].append({**s["out"], "tag": f"out{i}"})
        cfg["routing"]["rules"].append({"type": "field", "inboundTag": [f"in{i}"], "outboundTag": f"out{i}"})
    path = os.path.join(wd, "cfg.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen(["xray", "run", "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(40):
            if proc.poll() is not None:
                break
            try:
                socket.create_connection(("127.0.0.1", BASE_PORT + len(batch) - 1), 0.2).close()
                break
            except OSError:
                time.sleep(0.2)
        if proc.poll() is not None:
            if len(batch) == 1:
                return []
            mid = len(batch) // 2
            return test_batch(batch[:mid], wd) + test_batch(batch[mid:], wd)
        with ThreadPoolExecutor(len(batch)) as ex:
            lat = list(ex.map(probe, [BASE_PORT + i for i in range(len(batch))]))
        return [{**s, "latency": ms} for s, ms in zip(batch, lat) if ms is not None]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


MSK = timezone(timedelta(hours=3))
MODE_NAMES = {"tcp": "TCP-пинг", "full": "TCP + реальная проверка через xray"}
STATUS_NAMES = {
    "success": "✅ Успешно",
    "partial": "⚠️ Частично (часть подписок не скачалась)",
    "failed": "❌ Ошибка (vpn.json не изменён)",
}
STATUS_SHORT = {"success": "✅", "partial": "⚠️", "failed": "❌"}


def pct(a, b):
    return f"{a / b * 100:.1f}%" if b else "0%"


def fmt_dur(sec):
    m, s = divmod(int(sec), 60)
    return f"{m} мин {s} с"


def fmt_time(iso):
    if not iso:
        return "ещё не было"
    return datetime.fromisoformat(iso).astimezone(MSK).strftime("%d.%m.%Y %H:%M МСК")


def load_prev():
    try:
        with open(REPORT_JSON, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


# ---------- отчёт для владельца ----------
def write_reports(run, prev):
    summary = {
        "time": run["finished"],
        "status": run["status"],
        "mode": run["mode"],
        "subs_ok": sum(1 for s in run["subs"] if s["ok"]),
        "subs_total": len(run["subs"]),
        "unique": run["totals"].get("unique", 0),
        "working": run["totals"].get("working", 0),
        "duration_sec": run["duration_sec"],
    }
    history = ([summary] + prev.get("history", []))[:HISTORY]
    last_success = run["finished"] if run["status"] in ("success", "partial") else prev.get("last_success")

    with open(REPORT_JSON, "w", encoding="utf-8") as f:
        json.dump(
            {"last_run": run, "last_success": last_success, "history": history},
            f,
            ensure_ascii=False,
            indent=1,
        )

    t = run["totals"]
    L = [
        "# Статус проверки VPN-серверов",
        "",
        "| | |",
        "|---|---|",
        f"| Последний запуск | {fmt_time(run['finished'])} |",
        f"| Результат | {STATUS_NAMES[run['status']]} |",
        f"| Последнее успешное обновление vpn.json | {fmt_time(last_success)} |",
        f"| Режим проверки | {MODE_NAMES.get(run['mode'], run['mode'])} |",
        f"| Длительность | {fmt_dur(run['duration_sec'])} |",
        "",
        "## Ошибки и предупреждения",
        "",
    ]
    if run["errors"] or run["warnings"]:
        L += [f"- ❌ {e}" for e in run["errors"]] + [f"- ⚠️ {w}" for w in run["warnings"]]
    else:
        L.append("Нет, всё прошло без ошибок.")
    if t:
        L += [
            "",
            "## Итоги запуска",
            "",
            "| Показатель | Значение |",
            "|---|---|",
            f"| Ссылок во всех подписках | {t['links']} |",
            f"| Не поддерживаются / не разобраны | {t['links'] - t['parsed']} |",
            f"| Дубли (убраны) | {t['dups']} |",
            f"| Уникальных серверов | {t['unique']} |",
            f"| Прошли TCP-пинг | {t['tcp_ok']} ({pct(t['tcp_ok'], t['unique'])}) |",
        ]
        if run["mode"] == "full":
            L.append(f"| Прошли проверку через xray | {t['working']} ({pct(t['working'], t['tcp_ok'])} от TCP) |")
        L.append(f"| **Записано в vpn.json** | **{t['working']}** |")
    L += [
        "",
        "## Подписки",
        "",
        "| # | Подписка | Статус | Ссылок | Дублей | Уникальных | TCP | В vpn.json |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for i, s in enumerate(run["subs"], 1):
        status = "✅" if s["ok"] else f"❌ {s['error']}"
        L.append(
            f"| {i} | {s['name']} | {status} | {s['links']} | {s['dups']} | "
            f"{s['unique']} | {s['tcp']} | {s['good']} |"
        )
    if run.get("skipped"):
        L += [
            "",
            "Пропущено (формат не поддерживается): "
            + ", ".join(f"{k}: {v}" for k, v in run["skipped"].items()),
        ]
    L.append("Дубль засчитывается подписке, которая стоит в списке позже.")
    if run.get("top"):
        L += ["", "## Самые быстрые серверы", ""]
        L += [f"- {x['name']} — {x['latency']} мс ({x['sub']})" for x in run["top"]]
    L += [
        "",
        "## История запусков",
        "",
        "| Время | Результат | Режим | Подписок ок | Уникальных | В vpn.json | Длительность |",
        "|---|---|---|---|---|---|---|",
    ]
    for h in history[:20]:
        L.append(
            f"| {fmt_time(h['time'])} | {STATUS_SHORT[h['status']]} | {h['mode']} | "
            f"{h['subs_ok']}/{h['subs_total']} | {h['unique']} | {h['working']} | "
            f"{fmt_dur(h['duration_sec'])} |"
        )
    text = "\n".join(L) + "\n"
    with open(REPORT_MD, "w", encoding="utf-8") as f:
        f.write(text)
    print(text)


# ---------- основная проверка ----------
def run_check(run):
    servers, seen = [], set()
    for idx, (name, url) in enumerate(SUBS, 1):
        links, err = fetch_sub(url)
        d = {
            "name": name,
            "ok": links is not None,
            "error": err,
            "links": 0,
            "dups": 0,
            "unique": 0,
            "tcp": 0,
            "good": 0,
        }
        run["subs"].append(d)
        if err:
            run["errors"].append(f"Подписка «{name}»: {err}")
        elif not links:
            d["ok"] = False
            d["error"] = "нет ссылок в ответе"
            run["errors"].append(f"Подписка «{name}»: скачалась, но ссылок в ней нет")
        for link in links or []:
            d["links"] += 1
            s = parse_link(link)
            if not s:
                run["skipped"][link.split("://", 1)[0].lower()[:20]] = (
                    run["skipped"].get(link.split("://", 1)[0].lower()[:20], 0) + 1
                )
                continue
            run["parsed"] += 1
            if s["key"] in seen:
                d["dups"] += 1
                continue
            seen.add(s["key"])
            s["sub"], s["idx"] = idx - 1, len(servers)
            servers.append(s)
            d["unique"] += 1
        print(f"подписка «{name}»: ссылок {d['links']}, новых {d['unique']}, ошибка: {err or 'нет'}")

    links_total = sum(d["links"] for d in run["subs"])
    run["totals"] = {
        "links": links_total,
        "parsed": run["parsed"],
        "dups": sum(d["dups"] for d in run["subs"]),
        "unique": len(servers),
        "tcp_ok": 0,
        "working": 0,
    }
    if not servers:
        run["status"] = "failed"
        run["errors"].append("Не получено ни одного сервера из подписок")
        return

    alive = asyncio.run(tcp_filter(servers))
    for s in alive:
        run["subs"][s["sub"]]["tcp"] += 1
    run["totals"]["tcp_ok"] = len(alive)
    print(f"после TCP-пинга: {len(alive)} из {len(servers)}")

    if MODE == "full":
        if not shutil.which("xray"):
            run["status"] = "failed"
            run["errors"].append("Режим full, но xray не установлен на раннере")
            return
        good = []
        with tempfile.TemporaryDirectory() as wd:
            for i in range(0, len(alive), BATCH):
                good += test_batch(alive[i : i + BATCH], wd)
                print(f"проверено {min(i + BATCH, len(alive))}/{len(alive)}, рабочих {len(good)}")
    else:
        good = [{**s, "latency": s["tcp_ms"]} for s in alive]

    if not good:
        run["status"] = "failed"
        run["errors"].append("Ни один сервер не прошёл проверку")
        return
    for s in good:
        run["subs"][s["sub"]]["good"] += 1
    run["totals"]["working"] = len(good)

    ordered = sorted(good, key=lambda s: s["idx"])
    links = [s["link"] for s in ordered]
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(
            {"updated": datetime.now(timezone.utc).isoformat(timespec="seconds"), "count": len(links), "servers": links},
            f,
            ensure_ascii=False,
            indent=1,
        )
    txt = os.path.splitext(OUT)[0] + ".txt"
    with open(txt, "w", encoding="utf-8") as f:
        f.write("#profile-title: Проверенные серверы\n#profile-update-interval: 1\n")
        f.write("\n".join(links) + "\n")

    top = sorted(good, key=lambda s: s["latency"])[:5]
    run["top"] = [
        {"name": s["name"] or s["host"], "latency": s["latency"], "sub": run["subs"][s["sub"]]["name"]}
        for s in top
    ]
    run["status"] = "partial" if any(not d["ok"] for d in run["subs"]) else "success"


def main():
    prev = load_prev()
    t0 = time.time()
    run = {
        "mode": MODE,
        "status": "failed",
        "errors": [],
        "warnings": [],
        "subs": [],
        "skipped": {},
        "parsed": 0,
        "totals": {},
        "top": [],
    }
    try:
        run_check(run)
    except Exception as e:
        run["status"] = "failed"
        run["errors"].append(f"Скрипт упал: {type(e).__name__}: {e}")
        traceback.print_exc()
    run["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    run["duration_sec"] = int(time.time() - t0)
    write_reports(run, prev)
    sys.exit(1 if run["status"] == "failed" else 0)


if __name__ == "__main__":
    main()
