#!/usr/bin/env python3
"""Проверка VPN-серверов из подписок.

Режимы (CHECK_MODE):
- all: без дедупликации, без TCP и без xray — записывает все ссылки из подписок.
- tcp: убирает дубли, делает TCP-пинг и сохраняет живые.
"""
import asyncio
import base64
import json
import os
import sys
import time
import traceback
import urllib.parse as up
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import requests

# Только ОБЩЕДОСТУПНЫЕ подписки: проект открытый, всё здесь видно всем. (название, ссылка)
SUBS = [
    ("mwoi", "https://mwoi.verymad.net/s/MWsub-5014763624-a13fb673a7c6aee84c96d6da"),
    ("vlessfo", "https://sub.vlessfo.ru/vlessforu/working_configs.txt"),
    ("v17", "https://gist.githubusercontent.com/SlavaKat/2d75a18830db8315ee79d58f5ee62e30/raw/"),
    ("v24", "https://raw.githubusercontent.com/dangerden41k/vpn-checker/main/white"),
    ("v26", "https://raw.githubusercontent.com/flaafix/AetrisVPN-white-list-lite/refs/heads/main/AetrisVPN.txt"),
    ("crypt5", "https://bayram9797.github.io/Vitaminvpn/happ_crypt/cryptsubs.txt"),
    ("roskompozor (mos.ru)", "https://hub.mos.ru/rkp/subs/-/raw/main/all"),
]

# all = без удаления дублей, без TCP/xray; tcp = дедупликация + TCP-пинг
MODE = os.environ.get("CHECK_MODE", "all").lower()
if MODE not in ("all", "tcp"):
    MODE = "all"

REPORT_JSON = os.environ.get("REPORT_JSON", "report.json")
REPORT_MD = os.environ.get("REPORT_MD", "report.md")
HISTORY = 50
OUT = os.environ.get("OUT_FILE", "vpn.json")
TCP_TIMEOUT = float(os.environ.get("TCP_TIMEOUT", "2.5"))
TCP_CONCURRENCY = int(os.environ.get("TCP_CONCURRENCY", "500"))

MAX_RETRIES = 3
RETRY_STATUSES = {429, 500, 502, 503, 504}
RETRY_DELAYS = (3, 7, 15)


def b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "ignore")


def _xray_json_to_links(text):
    """Раскладывает JSON-массив конфигов Xray/Sing-box-подобных outbounds в vless:// ссылки."""
    try:
        data = json.loads(text)
    except Exception:
        return None
    if not isinstance(data, list):
        return None

    links = []
    for cfg in data:
        if not isinstance(cfg, dict):
            continue
        remark = str(cfg.get("remarks") or "").strip()
        for ob in cfg.get("outbounds") or []:
            if not isinstance(ob, dict) or ob.get("protocol") != "vless":
                continue
            vnext = (ob.get("settings") or {}).get("vnext") or []
            if not vnext:
                continue
            srv = vnext[0]
            host = srv.get("address")
            port = srv.get("port")
            users = srv.get("users") or []
            if not host or not port or not users:
                continue
            u = users[0]
            uid = u.get("id")
            if not uid:
                continue

            st = ob.get("streamSettings") or {}
            net = st.get("network") or "tcp"
            sec = st.get("security") or "none"
            params = {
                "encryption": u.get("encryption") or "none",
                "type": net,
                "security": sec,
            }
            if u.get("flow"):
                params["flow"] = u["flow"]

            if sec == "reality":
                rs = st.get("realitySettings") or {}
                for src_key, dst_key in (
                    ("serverName", "sni"),
                    ("fingerprint", "fp"),
                    ("publicKey", "pbk"),
                    ("shortId", "sid"),
                    ("spiderX", "spx"),
                ):
                    if rs.get(src_key):
                        params[dst_key] = rs[src_key]
            elif sec == "tls":
                ts = st.get("tlsSettings") or {}
                if ts.get("serverName"):
                    params["sni"] = ts["serverName"]
                if ts.get("fingerprint"):
                    params["fp"] = ts["fingerprint"]
                if ts.get("alpn"):
                    params["alpn"] = ",".join(ts["alpn"])
                if ts.get("allowInsecure"):
                    params["allowInsecure"] = "1"

            if net == "ws":
                ws = st.get("wsSettings") or {}
                params["path"] = ws.get("path") or "/"
                host_hdr = (ws.get("headers") or {}).get("Host")
                if host_hdr:
                    params["host"] = host_hdr
            elif net == "grpc":
                gs = st.get("grpcSettings") or {}
                if gs.get("serviceName"):
                    params["serviceName"] = gs["serviceName"]
            elif net in ("xhttp", "splithttp"):
                xs = st.get("xhttpSettings") or {}
                params["path"] = xs.get("path") or "/"
                if xs.get("host"):
                    params["host"] = xs["host"]
                if xs.get("mode"):
                    params["mode"] = xs["mode"]

            query = up.urlencode(params)
            tag = str(ob.get("tag") or "").strip()
            frag = (
                remark
                if (remark and tag == "proxy")
                else (f"{remark} {tag}".strip() if remark and tag else (remark or tag))
            )
            links.append(f"vless://{uid}@{host}:{port}?{query}#{up.quote(frag, safe='')}")

    return links


def _parse_retry_after(resp):
    if resp is None:
        return None
    val = resp.headers.get("Retry-After")
    if not val:
        return None
    try:
        sec = float(val.strip())
        return max(1.0, min(sec, 30.0))
    except ValueError:
        return None


def _extract_links(text):
    json_links = _xray_json_to_links(text)
    if json_links is not None:
        return json_links

    if "://" not in text:
        try:
            text = b64d(text)
        except Exception:
            pass
    return [
        line.strip()
        for line in text.splitlines()
        if "://" in line and not line.lstrip().startswith("#")
    ]


def fetch_sub(url, name=""):
    """Возвращает (список ссылок или None, текст ошибки или None)."""
    headers = {"User-Agent": "v2rayN/6.0", "Accept": "*/*"}
    last_err = "неизвестная ошибка"

    for attempt in range(1, MAX_RETRIES + 1):
        retry_after = None
        try:
            r = requests.get(url, timeout=30, headers=headers)
            status = r.status_code
            if status in RETRY_STATUSES:
                retry_after = _parse_retry_after(r)
                last_err = f"HTTP {status}"
            else:
                r.raise_for_status()
                text = r.text.strip()
                if not text:
                    last_err = "пустой ответ"
                else:
                    return _extract_links(text), None
        except requests.Timeout:
            last_err = "таймаут (30 с)"
        except requests.HTTPError as e:
            code = e.response.status_code if e.response is not None else None
            if code in RETRY_STATUSES:
                retry_after = _parse_retry_after(e.response)
                last_err = f"HTTP {code}"
            else:
                return None, f"HTTP {code}" if code else "HTTP ошибка"
        except requests.ConnectionError:
            last_err = "не удалось подключиться (сайт недоступен или блокирует сервер)"
        except Exception as e:
            return None, type(e).__name__

        if attempt < MAX_RETRIES:
            delay = (
                retry_after
                if retry_after is not None
                else RETRY_DELAYS[min(attempt - 1, len(RETRY_DELAYS) - 1)]
            )
            print(f"повтор {name or url}: попытка {attempt}/{MAX_RETRIES} вернула {last_err}, ждём {delay} с")
            time.sleep(delay)

    return None, f"{last_err} (после {MAX_RETRIES} попыток)"


def parse_identity(link):
    """Возвращает словарь с полями ссылки и ключом дедупликации (для режима tcp)."""
    raw = link.strip()
    proto = raw.split("://", 1)[0].lower() if "://" in raw else "unknown"
    name = ""
    if "#" in raw:
        base, frag = raw.split("#", 1)
        name = up.unquote(frag)
    else:
        base = raw

    host, port = "", None
    secret = ""
    try:
        if proto in ("vless", "trojan"):
            u = up.urlparse(raw)
            host, port = u.hostname or "", u.port
            secret = up.unquote(u.username or "")
            name = up.unquote(u.fragment)
        elif proto == "vmess" and len(raw) > 8:
            d = json.loads(b64d(raw[8:]))
            host = str(d.get("add") or "")
            port = int(d["port"]) if d.get("port") else None
            secret = str(d.get("id") or "")
            name = str(d.get("ps") or name)
        elif proto == "ss":
            body = base[5:]
            body = body.split("?", 1)[0]
            if "@" not in body:
                body = b64d(body)
            userinfo, hostport = body.rsplit("@", 1)
            if ":" not in userinfo:
                userinfo = b64d(userinfo)
            method, secret = userinfo.split(":", 1)
            host, port_s = hostport.rsplit(":", 1)
            host = host.strip("[]")
            port = int(port_s)
            secret = f"{method}:{secret}"
        else:
            u = up.urlparse(base)
            host = u.hostname or ""
            port = u.port
    except Exception:
        host, port = "", None

    if host and port:
        key = ("endpoint", proto, host.lower(), int(port), secret)
    else:
        key = ("raw", base)

    return {
        "proto": proto,
        "host": host,
        "port": port,
        "name": name,
        "key": key,
        "link": raw,
    }


async def _tcp_ok(host, port, sem):
    async with sem:
        t = time.perf_counter()
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(host, port), TCP_TIMEOUT)
            ms = int((time.perf_counter() - t) * 1000)
            w.close()
            try:
                await w.wait_closed()
            except Exception:
                pass
            return max(ms, 1)
        except Exception:
            return None


async def tcp_filter(servers):
    loop = asyncio.get_running_loop()
    with ThreadPoolExecutor(max_workers=200) as executor:
        loop.set_default_executor(executor)
        sem = asyncio.Semaphore(TCP_CONCURRENCY)
        targets = [s for s in servers if s["host"] and s["port"]]
        res = await asyncio.gather(*(_tcp_ok(s["host"], s["port"], sem) for s in targets))
    alive_ids = set()
    for s, ms in zip(targets, res):
        if ms is not None:
            s["tcp_ms"] = ms
            alive_ids.add(s["idx"])
    return [s for s in servers if s["idx"] in alive_ids or not (s["host"] and s["port"])]


MSK = timezone(timedelta(hours=3))
MODE_NAMES = {
    "all": "Все ссылки без фильтра (без дублей, TCP и xray)",
    "tcp": "TCP-пинг (с удалением дублей)",
}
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
    try:
        return datetime.fromisoformat(iso).astimezone(MSK).strftime("%d.%m.%Y %H:%M МСК")
    except Exception:
        return str(iso)


def load_prev():
    try:
        with open(REPORT_JSON, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def write_reports(run, prev):
    t = run.get("totals") or {}
    summary = {
        "time": run["finished"],
        "status": run["status"],
        "mode": run["mode"],
        "subs_ok": sum(1 for s in run["subs"] if s["ok"]),
        "subs_total": len(run["subs"]),
        "unique": t.get("unique", 0),
        "working": t.get("working", 0),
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

    lines = [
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
        lines += [f"- ❌ {e}" for e in run["errors"]] + [f"- ⚠️ {w}" for w in run["warnings"]]
    else:
        lines.append("Нет, всё прошло без ошибок.")
    if t:
        lines += [
            "",
            "## Итоги запуска",
            "",
            "| Показатель | Значение |",
            "|---|---|",
            f"| Ссылок во всех подписках | {t.get('links', 0)} |",
            f"| Дубли (убраны) | {t.get('dups', 0)} |",
            f"| В списке после дедупликации | {t.get('unique', 0)} |",
        ]
        if run["mode"] == "tcp":
            lines.append(f"| Прошли TCP-пинг | {t.get('tcp_ok', 0)} ({pct(t.get('tcp_ok', 0), t.get('unique', 0))}) |")
        lines.append(f"| **Записано в vpn.json** | **{t.get('working', 0)}** |")
    lines += [
        "",
        "## Подписки",
        "",
        "| # | Подписка | Статус | Ссылок | Дублей | В списке | TCP | В vpn.json |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for i, s in enumerate(run["subs"], 1):
        status = "✅" if s["ok"] else f"❌ {s['error']}"
        lines.append(
            f"| {i} | {s['name']} | {status} | {s['links']} | {s['dups']} | "
            f"{s['unique']} | {s['tcp']} | {s['good']} |"
        )
    if run["mode"] == "tcp":
        lines.append("Дубль засчитывается подписке, которая стоит в списке позже.")
    else:
        lines.append("Режим all: дубликаты не удаляются, записаны все ссылки.")
    if run.get("top"):
        lines += ["", "## Самые быстрые серверы (TCP)", ""]
        lines += [f"- {x['name']} — {x['latency']} мс ({x['sub']})" for x in run["top"]]
    lines += [
        "",
        "## История запусков",
        "",
        "| Время | Результат | Режим | Подписок ок | В списке | В vpn.json | Длительность |",
        "|---|---|---|---|---|---|---|",
    ]
    for h in history[:20]:
        lines.append(
            f"| {fmt_time(h['time'])} | {STATUS_SHORT[h['status']]} | {h['mode']} | "
            f"{h['subs_ok']}/{h['subs_total']} | {h['unique']} | {h['working']} | "
            f"{fmt_dur(h['duration_sec'])} |"
        )
    text = "\n".join(lines) + "\n"
    with open(REPORT_MD, "w", encoding="utf-8") as f:
        f.write(text)
    print(text)


def run_check(run):
    servers, seen = [], set()
    dedup_enabled = MODE == "tcp"

    for idx, (name, url) in enumerate(SUBS, 1):
        links, err = fetch_sub(url, name=name)
        d = {
            "name": name,
            "ok": links is not None and len(links) > 0,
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
            s = parse_identity(link)
            if dedup_enabled and s["key"] in seen:
                d["dups"] += 1
                continue
            if dedup_enabled:
                seen.add(s["key"])
            s["sub"] = idx - 1
            s["idx"] = len(servers)
            servers.append(s)
            d["unique"] += 1
        print(
            f"подписка «{name}»: ссылок {d['links']}, "
            f"дублей {d['dups']}, взято {d['unique']}, ошибка: {d['error'] or 'нет'}"
        )

    links_total = sum(d["links"] for d in run["subs"])
    run["totals"] = {
        "links": links_total,
        "parsed": len(servers),
        "dups": sum(d["dups"] for d in run["subs"]),
        "unique": len(servers),
        "tcp_ok": 0,
        "working": 0,
    }
    if not servers:
        run["status"] = "failed"
        run["errors"].append("Не получено ни одного сервера из подписок")
        return

    if MODE == "tcp":
        good = asyncio.run(tcp_filter(servers))
        for s in good:
            run["subs"][s["sub"]]["tcp"] += 1
        run["totals"]["tcp_ok"] = len(good)
        print(f"после TCP-пинга: {len(good)} из {len(servers)}")
        with_tcp = [s for s in good if "tcp_ms" in s]
        top = sorted(with_tcp, key=lambda s: s["tcp_ms"])[:5]
        run["top"] = [
            {"name": s["name"] or s["host"], "latency": s["tcp_ms"], "sub": run["subs"][s["sub"]]["name"]}
            for s in top
        ]
    else:
        good = servers
        print(f"режим all: записываем все {len(good)} ссылок без удаления дублей и без TCP")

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
            {
                "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "mode": MODE,
                "count": len(links),
                "servers": links,
            },
            f,
            ensure_ascii=False,
            indent=1,
        )
    txt = os.path.splitext(OUT)[0] + ".txt"
    with open(txt, "w", encoding="utf-8") as f:
        f.write("#profile-title: Все серверы\n#profile-update-interval: 1\n")
        f.write("\n".join(links) + "\n")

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
