import os
import re
import base64
import subprocess
import urllib.request
from pathlib import Path
from datetime import datetime, timezone, timedelta

CHANNEL_NAME = "happvpn"
BASE_DIR = Path(__file__).resolve().parent
LAST_SENT_FILE = BASE_DIR / "last_sent.txt"
OUTPUT_FILE = BASE_DIR / "cryptsubs.txt"
STATUS_FILE = BASE_DIR / "status.txt"
DECRYPT_CLI = BASE_DIR / "decrypt_cli.mjs"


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


def decode_if_base64(content: str) -> str:
    lines = [l.strip() for l in content.splitlines() if l.strip()]
    if not lines:
        return ""
    if any("://" in l for l in lines[:3]):
        return "\n".join(lines)
    compact = "".join(lines)
    try:
        padded = compact + "=" * (-len(compact) % 4)
        decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
        if "://" in decoded:
            return decoded
    except Exception:
        pass
    return "\n".join(lines)


def download_servers(sub_url: str) -> list[str]:
    try:
        req = urllib.request.Request(sub_url, headers={"User-Agent": "Happ/4.6.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        decoded = decode_if_base64(raw)
        return [line.strip() for line in decoded.splitlines() if line.strip()]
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
            print("⚠️ Серверы не получены; старый cryptsubs.txt сохранён.")

    STATUS_FILE.write_text(f"Last check: {now_msk} MSK\n", encoding="utf-8")


if __name__ == "__main__":
    main()
