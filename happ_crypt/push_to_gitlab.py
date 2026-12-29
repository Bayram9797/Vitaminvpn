import os
import sys
import json
import base64
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# (локальный файл внутри happ_crypt/, путь в репозитории GitLab)
FILES_TO_SYNC = [
    ("cryptsubs.txt", "cryptsubs.txt"),
    # Если нужно дублировать статус в GitLab, раскомментируйте:
    # ("status.txt", "happ_crypt/status.txt"),
]


def gitlab_request(method: str, api_url: str, token: str, payload: dict | None = None):
    data = None
    headers = {
        "PRIVATE-TOKEN": token,
        "User-Agent": "happ-crypt-github-sync",
    }
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(api_url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.status, resp.read().decode("utf-8", errors="replace")


def sync_file(project_id: str, branch: str, token: str, local_path: Path, remote_path: str):
    if not local_path.exists():
        print(f"ℹ️ {local_path.name} не найден, пропуск.")
        return

    content_bytes = local_path.read_bytes()
    if not content_bytes.strip():
        print(f"⚠️ {local_path.name} пустой, в GitLab не отправляем.")
        return

    encoded_project = urllib.parse.quote(str(project_id), safe="")
    encoded_path = urllib.parse.quote(remote_path, safe="")
    encoded_branch = urllib.parse.quote(branch, safe="")
    api_url = (
        f"https://gitlab.com/api/v4/projects/{encoded_project}"
        f"/repository/files/{encoded_path}"
    )

    remote_exists = False
    remote_bytes = None
    try:
        _, body = gitlab_request("GET", f"{api_url}?ref={encoded_branch}", token)
        meta = json.loads(body)
        remote_exists = True
        remote_bytes = base64.b64decode(meta.get("content", ""))
    except urllib.error.HTTPError as e:
        if e.code != 404:
            err_body = e.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"GET {remote_path} -> HTTP {e.code}: {err_body}")

    if remote_exists and remote_bytes == content_bytes:
        print(f"ℹ️ GitLab:{remote_path} уже актуален.")
        return

    payload = {
        "branch": branch,
        "content": base64.b64encode(content_bytes).decode("ascii"),
        "encoding": "base64",
        "commit_message": f"chore(happ_crypt): update {remote_path}",
    }

    method = "PUT" if remote_exists else "POST"
    action = "обновлён" if remote_exists else "создан"
    try:
        gitlab_request(method, api_url, token, payload)
        print(f"✅ GitLab:{remote_path} {action} (ветка {branch}).")
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{method} {remote_path} -> HTTP {e.code}: {err_body}")


def main():
    token = os.environ.get("GITLAB_TOKEN", "").strip()
    project_id = os.environ.get("GITLAB_PROJECT_ID", "").strip()
    branch = os.environ.get("GITLAB_BRANCH", "main").strip() or "main"

    if not token or not project_id:
        print("⚠️ Не заданы GITLAB_TOKEN или GITLAB_PROJECT_ID, пропуск.")
        sys.exit(0)

    for local_name, remote_name in FILES_TO_SYNC:
        sync_file(project_id, branch, token, BASE_DIR / local_name, remote_name)


if __name__ == "__main__":
    main()
