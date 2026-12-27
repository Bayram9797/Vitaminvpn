import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request

FILES = ["vpn.json", "vpn.txt", "report.md", "report.json"]

GITLAB_HOST = os.environ.get("GITLAB_HOST", "https://gitlab.com").rstrip("/")
PROJECT_ID = os.environ["GITLAB_PROJECT_ID"]
TOKEN = os.environ["GITLAB_TOKEN"]
BRANCH = os.environ.get("GITLAB_BRANCH", "main")


def api_request(method, path, payload=None):
    url = f"{GITLAB_HOST}/api/v4/projects/{urllib.parse.quote(str(PROJECT_ID), safe='')}{path}"
    headers = {"PRIVATE-TOKEN": TOKEN}
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        return e.code, {"error": body}


def get_remote_file(path):
    enc_path = urllib.parse.quote(path, safe="")
    status, data = api_request(
        "GET",
        f"/repository/files/{enc_path}?ref={urllib.parse.quote(BRANCH, safe='')}",
    )
    if status == 200 and "content" in data:
        return base64.b64decode(data["content"]).decode("utf-8", errors="replace"), True
    return None, False


def main():
    actions = []
    for fname in FILES:
        if not os.path.exists(fname):
            continue
        with open(fname, "r", encoding="utf-8") as f:
            local_content = f.read()
        remote_content, exists = get_remote_file(fname)
        if not exists:
            actions.append({"action": "create", "file_path": fname, "content": local_content})
        elif remote_content != local_content:
            actions.append({"action": "update", "file_path": fname, "content": local_content})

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
        print(f"Отправлено в GitLab ({len(actions)} файл(ов)): {resp.get('short_id', 'ok')}")
    else:
        raise RuntimeError(f"Ошибка коммита в GitLab ({status}): {resp}")


if __name__ == "__main__":
    main()
