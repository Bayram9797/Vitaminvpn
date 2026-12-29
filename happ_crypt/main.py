import re
import json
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
    "happ://",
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
    # Берём все crypt5-ссылки в порядке появления (без удаления дублей самих ссылок)
    raw_links = re.findall(r'happ://crypt5/[A-Za-z0-9+/=_-]+', text)
    links = []
    for link in raw_links:
        # Если в посте к концу токена прилип суффикс вроде "ff" после "=" или короткого хвоста,
        # оставляем как есть, если decrypt_cli уже умеет это обрабатывать;
        # при необходимости раскомментируйте проверку ниже.
        links.append(link.strip())
    return links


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
    if proc.returncode != 0:
        raise RuntimeError(f"decrypt_cli завершился с кодом {proc.returncode}")

    urls = []
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if line.startswith(("http://", "https://")):
            urls.append(line)
    return urls


def download_raw_subscription(sub_url: str) -> str:
    req = urllib.request.Request(sub_url, headers={"User-Agent": "Happ/4.6.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="replace").strip()


def try_decode_base64_lines(text: str) -> list[str] | None:
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    if lines and any(l.startswith(PROTOCOLS) or l.startswith("#") for l in lines[:3]):
        return lines

    compact = "".join(lines)
    if not compact:
        return None
    try:
        padded = compact + "=" * (-len(compact) % 4)
        decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore").strip()
        decoded_lines = [l.strip() for l in decoded.splitlines() if l.strip()]
        if decoded_lines and any(l.startswith(PROTOCOLS) or l.startswith("#") for l in decoded_lines):
            return decoded_lines
    except Exception:
        return None
    return None


def build_happ_subscription(raw_items: list[str]) -> str | None:
    json_configs = []
    uri_lines = []

    for raw in raw_items:
        text = raw.strip()
        if not text:
            continue

        if text.startswith("{") or text.startswith("["):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, list):
                    json_configs.extend(parsed)
                    continue
                if isinstance(parsed, dict):
                    json_configs.append(parsed)
                    continue
            except Exception:
                pass

        decoded_lines = try_decode_base64_lines(text)
        if decoded_lines:
            uri_lines.extend(decoded_lines)
        else:
            for line in text.splitlines():
                line = line.strip()
                if line:
                    uri_lines.append(line)

    # Если всё пришло в JSON — отдаём единый JSON-массив без дедупликации
    if json_configs and not uri_lines:
        return json.dumps(json_configs, ensure_ascii=False, separators=(",", ":"))

    # Если есть URI/base64 — сохраняем все строки без дедупликации
    if uri_lines:
        merged = list(uri_lines)
        if json_configs:
            merged.append(json.dumps(json_configs, ensure_ascii=False, separators=(",", ":")))
        return "\n".join(merged) + "\n"

    return None


def main():
    msk_tz = timezone(timedelta(hours=3))
    now_msk = datetime.now(msk_tz).strftime("%d.%m.%Y %H:%M")

    print(f"Проверяем канал: {CHANNEL_NAME} в {now_msk} МСК...")
    latest_post = fetch_latest_post(CHANNEL_NAME)
    if not latest_post:
        raise RuntimeError("Не удалось получить посты из канала.")

    previous_post = ""
    if LAST_SENT_FILE.exists():
        previous_post = LAST_SENT_FILE.read_text(encoding="utf-8").strip()

    if latest_post == previous_post:
        print("ℹ️ Новых постов нет.")
        STATUS_FILE.write_text(f"Last check: {now_msk} MSK | no new post\n", encoding="utf-8")
        return

    crypt_links = extract_crypt5_links(latest_post)
    count = len(crypt_links)
    print(f"🔥 Новый пост! Найдено crypt5-ссылок: {count}")

    # Пост-новость без VPN-подписок: старый cryptsubs.txt не трогаем
    if count == 0:
        print("📰 В посте нет crypt5-подписок (похоже на новость/текст). Старый cryptsubs.txt сохранён.")
        LAST_SENT_FILE.write_text(latest_post, encoding="utf-8")
        STATUS_FILE.write_text(f"Last check: {now_msk} MSK | news post (0 crypt5)\n", encoding="utf-8")
        return

    sub_urls = decrypt_links(crypt_links)
    print(f"🔓 Расшифровано URL: {len(sub_urls)} из {count}")

    raw_items = []
    downloaded_ok = 0
    for idx, sub_url in enumerate(sub_urls, start=1):
        try:
            raw = download_raw_subscription(sub_url)
            if raw:
                raw_items.append(raw)
                downloaded_ok += 1
                print(f"⬇️ Подписка {idx}/{len(sub_urls)} скачана ({len(raw)} симв.)")
        except Exception as e:
            print(f"❌ Ошибка скачивания подписки {idx} ({sub_url}): {e}")

    payload = build_happ_subscription(raw_items)
    if payload:
        OUTPUT_FILE.write_text(payload, encoding="utf-8")
        print(f"✅ Записано в {OUTPUT_FILE} ({len(payload)} символов, подписок скачано: {downloaded_ok}/{count})")
        LAST_SENT_FILE.write_text(latest_post, encoding="utf-8")
        STATUS_FILE.write_text(f"Last check: {now_msk} MSK | updated ({downloaded_ok}/{count} crypt5)\n", encoding="utf-8")
    else:
        # Если ссылки были, но ни одну подписку скачать/разобрать не удалось — файл не затираем
        STATUS_FILE.write_text(f"Last check: {now_msk} MSK | failed ({count} crypt5)\n", encoding="utf-8")
        raise RuntimeError("Подписки не получены; старый cryptsubs.txt сохранён.")


if __name__ == "__main__":
    main()
