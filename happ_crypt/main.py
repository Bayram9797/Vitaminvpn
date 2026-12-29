import os
import re
import json
import base64
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path
from datetime import datetime, timezone, timedelta

CHANNEL_NAME = "happvpn"
BASE_DIR = Path(__file__).resolve().parent
LAST_SENT_FILE = BASE_DIR / "last_sent.txt"
OUTPUT_FILE = BASE_DIR / "cryptsubs.txt"
STATUS_FILE = BASE_DIR / "status.txt"
DECRYPT_CLI = BASE_DIR / "decrypt_cli.mjs"

PROTOCOLS = (
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "ssr://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "wireguard://",
)


def fetch_latest_post(channel: str):
    url = f"https://t.me/s/{channel}"
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            html = resp.read().decode("utf-8", errors="replace")

        messages = re.findall(r'<div class="tgme_widget_message_text[^>]*>(.*?)</div>', html, re.DOTALL)
        if not messages:
            return None

        raw_msg = messages[-1]
        text = re.sub(r'<br\s*/?>', '\n', raw_msg)
        text = re.sub(r'</p>|</div>', '\n', text)
        text = re.sub(r'<[^>]+>', '', text)
        text = (
            text.replace('&amp;', '&')
            .replace('&lt;', '<')
            .replace('&gt;', '>')
            .replace('&quot;', '"')
        )
        return text.strip()
    except Exception as e:
        print(f"❌ Ошибка при чтении канала {channel}: {e}")
        return None


def extract_crypt5_links(text: str) -> list[str]:
    links = re.findall(r'happ://crypt5/[^\s<>"]+', text)
    return list(dict.fromkeys(links))


def decrypt_links(links: list[str]) -> list[str]:
    if not links:
        return []
    proc = subprocess.run(
        ["node", str(DECRYPT_CLI), *links],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.stderr.strip():
        print(f"⚠️ decrypt_cli stderr: {proc.stderr.strip()}")
    urls = []
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if line.startswith(("http://", "https://")):
            urls.append(line)
    return urls


def xray_outbound_to_uri(outbound: dict, remarks: str = "") -> str | None:
    proto = outbound.get("protocol")
    tag = outbound.get("tag") or remarks or proto or "node"
    remark = urllib.parse.quote(f"{remarks} {tag}".strip() if remarks and remarks not in tag else tag)
    settings = outbound.get("settings") or {}
    stream = outbound.get("streamSettings") or {}
    net = stream.get("network") or "tcp"
    security = stream.get("security") or "none"

    if proto == "vless":
        vnext_list = settings.get("vnext") or []
        if not vnext_list:
            return None
        vnext = vnext_list[0]
        users = vnext.get("users") or []
        if not users:
            return None
        user = users[0]
        uuid = user.get("id")
        addr = vnext.get("address")
        port = vnext.get("port")
        if not (uuid and addr and port):
            return None

        params = {
            "encryption": user.get("encryption", "none"),
            "type": net,
            "security": security,
        }
        flow = user.get("flow")
        if flow:
            params["flow"] = flow

        if security == "tls":
            tls = stream.get("tlsSettings") or {}
            if tls.get("serverName"):
                params["sni"] = tls["serverName"]
            if tls.get("fingerprint"):
                params["fp"] = tls["fingerprint"]
            if tls.get("alpn"):
                params["alpn"] = ",".join(tls["alpn"]) if isinstance(tls["alpn"], list) else str(tls["alpn"])
        elif security == "reality":
            reality = stream.get("realitySettings") or {}
            for k_src, k_dst in (
                ("serverName", "sni"),
                ("fingerprint", "fp"),
                ("publicKey", "pbk"),
                ("shortId", "sid"),
                ("spiderX", "spx"),
            ):
                if reality.get(k_src):
                    params[k_dst] = reality[k_src]

        if net == "ws":
            ws = stream.get("wsSettings") or {}
            if ws.get("path"):
                params["path"] = ws["path"]
            headers = ws.get("headers") or {}
            if headers.get("Host"):
                params["host"] = headers["Host"]
        elif net == "grpc":
            grpc = stream.get("grpcSettings") or {}
            if grpc.get("serviceName"):
                params["serviceName"] = grpc["serviceName"]

        query = urllib.parse.urlencode(params)
        return f"vless://{uuid}@{addr}:{port}?{query}#{remark}"

    if proto == "vmess":
        vnext_list = settings.get("vnext") or []
        if not vnext_list:
            return None
        vnext = vnext_list[0]
        user = (vnext.get("users") or [{}])[0]
        ws = stream.get("wsSettings") or {}
        tls = stream.get("tlsSettings") or {}
        payload = {
            "v": "2",
            "ps": tag,
            "add": vnext.get("address", ""),
            "port": str(vnext.get("port", "")),
            "id": user.get("id", ""),
            "aid": str(user.get("alterId", 0)),
            "scy": user.get("security", "auto"),
            "net": net,
            "type": "none",
            "host": (ws.get("headers") or {}).get("Host", tls.get("serverName", "")),
            "path": ws.get("path", ""),
            "tls": "tls" if security == "tls" else "",
            "sni": tls.get("serverName", ""),
        }
        b64 = base64.b64encode(json.dumps(payload, ensure_ascii=False).encode("utf-8")).decode("ascii")
        return f"vmess://{b64}"

    if proto == "trojan":
        servers = settings.get("servers") or []
        if not servers:
            return None
        srv = servers[0]
        pwd = srv.get("password")
        addr = srv.get("address")
        port = srv.get("port")
        if not (pwd and addr and port):
            return None
        tls = stream.get("tlsSettings") or {}
        params = {"type": net, "security": security if security != "none" else "tls"}
        if tls.get("serverName"):
            params["sni"] = tls["serverName"]
        query = urllib.parse.urlencode(params)
        return f"trojan://{urllib.parse.quote(pwd)}@{addr}:{port}?{query}#{remark}"

    return None


def parse_subscription_content(raw: str) -> list[str]:
    text = raw.strip()
    if not text:
        return []

    # 1. Пробуем распарсить как JSON-конфиг (как на первом скриншоте)
    if text.startswith("{") or text.startswith("["):
        try:
            data = json.loads(text)
            configs = data if isinstance(data, list) else [data]
            uris = []
            for cfg in configs:
                if not isinstance(cfg, dict):
                    continue
                remarks = str(cfg.get("remarks") or "")
                for out in cfg.get("outbounds") or []:
                    if isinstance(out, dict):
                        uri = xray_outbound_to_uri(out, remarks=remarks)
                        if uri:
                            uris.append(uri)
            if uris:
                return uris
        except Exception:
            pass

    # 2. Пробуем Base64-подписку
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    if not any(l.startswith(PROTOCOLS) for l in lines[:3]):
        compact = "".join(lines)
        try:
            padded = compact + "=" * (-len(compact) % 4)
            decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
            if any(p in decoded for p in PROTOCOLS):
                lines = [l.strip() for l in decoded.splitlines() if l.strip()]
        except Exception:
            pass

    # 3. Оставляем только строки с протоколами (без JSON-мусора)
    return [l for l in lines if l.startswith(PROTOCOLS)]


def download_servers(sub_url: str) -> list[str]:
    try:
        req = urllib.request.Request(sub_url, headers={"User-Agent": "Happ/4.6.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        return parse_subscription_content(raw)
    except Exception as e:
        print(f"❌ Ошибка скачивания {sub_url}: {e}")
        return []


def main():
    msk_tz = timezone(timedelta(hours=3))
    now_msk = datetime.now(msk_tz).strftime("%d.%m.%Y %H:%M")

    print(f"Проверяем канал: {CHANNEL_NAME} в {now_msk} МСК...")
    latest_post = fetch_latest_post(CHANNEL_NAME)
    if not latest_post:
        print("⚠️ Не удалось получить посты.")
        return

    previous_post = ""
    if LAST_SENT_FILE.exists():
        previous_post = LAST_SENT_FILE.read_text(encoding="utf-8").strip()

    if latest_post == previous_post:
        print("ℹ️ Новых постов нет.")
    else:
        crypt_links = extract_crypt5_links(latest_post)
        print(f"🔥 Новый пост! Найдено crypt5-ссылок: {len(crypt_links)}")
        sub_urls = decrypt_links(crypt_links)
        print(f"🔓 Расшифровано URL: {len(sub_urls)}")

        all_servers = []
        seen = set()
        for sub_url in sub_urls:
            for srv in download_servers(sub_url):
                if srv not in seen:
                    seen.add(srv)
                    all_servers.append(srv)

        if all_servers:
            OUTPUT_FILE.write_text("\n".join(all_servers) + "\n", encoding="utf-8")
            print(f"✅ Записано серверов в {OUTPUT_FILE}: {len(all_servers)}")
            LAST_SENT_FILE.write_text(latest_post, encoding="utf-8")
        else:
            raise RuntimeError("Серверы не получены; старый cryptsubs.txt сохранён.")

    STATUS_FILE.write_text(f"Last check: {now_msk} MSK\n", encoding="utf-8")


if __name__ == "__main__":
    main()
