#!/usr/bin/env python3
import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request

FILES = ["vpn.json", "vpn.txt", "report.md", "report.json"]

GITLAB_HOST = os.environ.get("GITLAB_HOST", "https://gitlab.com").strip().rstrip("/")
PROJECT_ID = os.environ.get("GITLAB_PROJECT_ID", "").strip()
TOKEN = os.environ.get("GITLAB_TOKEN", "").strip()
BRANCH = os.environ.get("GITLAB_BRANCH", "main").strip() or "main"


def _build_url(path: str) -> str:
    encoded_project = urllib.parse.quote(PROJECT_ID, safe="")
    return f"{GITLAB_HOST}/api/v4/projects/{encoded_project}{path}"


def api_request(method: str, path: str, payload=None, _redirects: int = 0):
    url = _build_url(path)
    headers = {
        "PRIVATE-TOKEN": TOKEN,
        "Accept": "application/json",
    }
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw_body = resp.read().decode("utf-8", errors="replace")
            if not raw_body:
                return resp.status, {}
            try:
                return resp.status, json.loads(raw_body)
            except json.JSONDecodeError:
                return resp.status, {"raw": raw_body[:500]}
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        location = e.headers.get("Location", "") if e.headers else ""
        if e.code in (301, 302, 307, 308) and location and _redirects < 2:
            parsed_loc = urllib.parse.urlparse(location)
            global GITLAB_HOST
            if parsed_loc.scheme and parsed_loc.netloc:
                GITLAB_HOST = f"{parsed_loc.scheme}://{parsed_loc.netloc}"
                return api_request(method, parsed_loc.path or path, payload=payload, _redirects=_redirects + 1)
        return e.code, {
            "url": url,
            "location": location,
            "error": body[:500],
        }
    except urllib.error.URLError as e:
        return 0, {"url": url, "error": str(e.reason)}


def get_remote_file(path: str):
    enc_path = urllib.parse.quote(path, safe="")
    query = urllib.parse.urlencode({"ref": BRANCH})
    status, data = api_request("GET", f"/repository/files/{enc_path}?{query}")
    if status == 200 and isinstance(data, dict) and "content" in data:
        try:
            content = base64.b64decode(data["content"]).decode("utf-8", errors="replace")
            return content, True
        except Exception:
            return None, False
    return None, False


def _normalize_text(text: str) -> str:
    return text.replace("\r\n", "\n")


def main():
    if not GITLAB_HOST.startswith(("http://", "https://")):
        raise RuntimeError(f"Некорректный GITLAB_HOST: {GITLAB_HOST!r}")
    if not PROJECT_ID:
        raise RuntimeError("Не задан GITLAB_PROJECT_ID (проверь vars.GITLAB_PROJECT_ID в GitHub).")
    if not TOKEN:
        raise RuntimeError("Не задан GITLAB_TOKEN (проверь secrets.GITLAB_TOKEN в GitHub).")

    actions = []
    for fname in FILES:
        if not os.path.exists(fname):
            continue
        with open(fname, "r", encoding="utf-8") as f:
            local_content = f.read()

        remote_content, exists = get_remote_file(fname)
        if not exists:
            actions.append({
                "action": "create",
                "file_path": fname,
                "content": local_content,
            })
        elif _normalize_text(remote_content or "") != _normalize_text(local_content):
            actions.append({
                "action": "update",
                "file_path": fname,
                "content": local_content,
            })

    if not actions:
        print("Изменений для GitLab нет.")
        return

    status, resp = api_request(
        "POST",
        "/repository/commits",
        {
            "branch": BRANCH,
            "commit_message": "Update vpn results from GitHub Actions [skip ci]",
            "actions": actions,
        },
    )
    if status in (200, 201):
        short_id = resp.get("short_id") or resp.get("id") or "ok"
        print(f"Отправлено в GitLab ({len(actions)} файл(ов)): {short_id}")
    else:
        raise RuntimeError(f"Ошибка коммита в GitLab ({status}): {resp}")


if __name__ == "__main__":
    main()
