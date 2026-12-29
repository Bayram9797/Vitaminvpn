import os
import re
import subprocess
import base64
import urllib.request
from datetime import datetime, timezone, timedelta

CHANNEL_NAME = "happvpn"
LAST_SENT_FILE = "last_sent.txt"
OUTPUT_FILE = "cryptsubs.txt"
STATUS_FILE = "status.txt"
HPWNR_BIN = os.environ.get("HPWNR_BIN", "hpwnr")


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


def extract_crypt_links(text: str) -> list[str]:
    pattern = r'happ://crypt\d+/[^\s<>"]+'
    links = re.findall(pattern, text)
    # Убираем дубликаты с сохранением порядка
    return list(dict.fromkeys(links))


def decode_if_base64(content: str) -> str:
    compact = "".join(content.strip().splitlines())
    if not compact or "://" in content.splitlines()[0]:
        return content
    try:
        padded = compact + "=" * (-len(compact) % 4)
        decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
        if any(p in decoded for p in ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "tuic://")):
            return decoded
    except Exception:
        pass
    return content


def fetch_servers_via_hpwnr(crypt_link: str) -> list[str]:
    try:
        proc = subprocess.run(
            [HPWNR_BIN, crypt_link, "ua", "happ", "uri", "stdout"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        out = (proc.stdout or "").strip()
        if proc.returncode != 0 or not out:
            print(f"⚠️ hpwnr не вернул данные для ссылки ({proc.returncode}): {(proc.stderr or '').strip()}")
            return []

        # Если hpwnr вернул чистую http(s)-ссылку вместо готовых серверов — докачиваем напрямую
        if out.startswith(("http://", "https://")) and "\n" not in out:
            req = urllib.request.Request(out, headers={"User-Agent": "Happ/4.6.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                out = resp.read().decode("utf-8", errors="replace")

        out = decode_if_base64(out)
        lines = [line.strip() for line in out.splitlines() if line.strip()]
        return lines
    except Exception as e:
        print(f"❌ Ошибка при обработке ссылки через hpwnr: {e}")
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
    if os.path.exists(LAST_SENT_FILE):
        with open(LAST_SENT_FILE, "r", encoding="utf-8") as f:
            previous_post = f.read().strip()

    if latest_post == previous_post:
        print("ℹ️ Новых постов нет.")
    else:
        crypt_links = extract_crypt_links(latest_post)
        print(f"🔥 Новый пост! Найдено crypt-ссылок: {len(crypt_links)}")

        all_servers = []
        seen = set()

        for idx, link in enumerate(crypt_links, start=1):
            print(f"Расшифровываем и качаем ссылку #{idx}...")
            servers = fetch_servers_via_hpwnr(link)
            for srv in servers:
                if srv not in seen:
                    seen.add(srv)
                    all_servers.append(srv)

        if all_servers:
            with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
                f.write("\n".join(all_servers) + "\n")
            print(f"✅ Записано серверов в {OUTPUT_FILE}: {len(all_servers)}")

            with open(LAST_SENT_FILE, "w", encoding="utf-8") as f:
                f.write(latest_post)
        else:
            print("⚠️ Не удалось получить серверы ни по одной ссылке; старый cryptsubs.txt сохранён.")

    with open(STATUS_FILE, "w", encoding="utf-8") as f:
        f.write(f"Last check: {now_msk} MSK\n")


if __name__ == "__main__":
    main()
