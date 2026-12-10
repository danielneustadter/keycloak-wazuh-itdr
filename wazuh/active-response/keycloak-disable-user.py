#!/var/ossec/framework/python/bin/python3
"""Wazuh active response: disable a Keycloak account and revoke its sessions.

Triggered on the manager by rule 100213 (login right after a brute force).
Reads the Wazuh AR message (JSON, one line) from stdin, looks up the user in
Keycloak with a dedicated service account, sets enabled=false and logs the
user out everywhere. Each run writes one audit line to active-responses.log,
which Wazuh reads back and alerts on (rules 100250/100251).
"""
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

CONF_PATH = "/var/ossec/etc/keycloak-responder.json"
AR_LOG = "/var/ossec/logs/active-responses.log"


def audit(line: str) -> None:
    with open(AR_LOG, "a", encoding="utf-8") as f:
        f.write(f"[keycloak-responder] {line}\n")


FRONTEND_HOST = None


def call(method, url, token=None, json_body=None, form=None):
    headers, body = {}, None
    if FRONTEND_HOST:
        # Keycloak validates admin API tokens against the URL it was reached on. The issuer is the
        # browser-facing hostname, so present that host even though we connect over the docker network.
        headers["Host"] = FRONTEND_HOST
    if form is not None:
        body = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif json_body is not None:
        body = json.dumps(json_body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=10) as resp:
        raw = resp.read()
        return json.loads(raw) if raw else None


def main() -> None:
    msg = json.loads(sys.stdin.readline())
    if msg.get("command") != "add":
        return

    alert = msg.get("parameters", {}).get("alert", {})
    data = alert.get("data", {})
    user = data.get("srcuser") or "-"
    srcip = data.get("srcip") or "-"
    rule = alert.get("rule", {}).get("id", "-")

    with open(CONF_PATH, encoding="utf-8") as f:
        conf = json.load(f)
    global FRONTEND_HOST
    FRONTEND_HOST = conf.get("frontend_host")
    base, realm = conf["url"].rstrip("/"), conf["realm"]
    fields = f"action=disable_user user={user} realm={realm} rule={rule} srcip={srcip}"

    if user == "-":
        audit(f"{fields} result=skipped reason=no_username_in_alert")
        return
    if user in conf.get("protected_users", []):
        audit(f"{fields} result=skipped reason=protected_user")
        return

    stage = "token"
    try:
        token = call("POST", f"{base}/realms/{realm}/protocol/openid-connect/token", form={
            "grant_type": "client_credentials",
            "client_id": conf["client_id"],
            "client_secret": conf["client_secret"],
        })["access_token"]

        stage = "find_user"
        query = urllib.parse.urlencode({"username": user, "exact": "true"})
        matches = call("GET", f"{base}/admin/realms/{realm}/users?{query}", token)
        if not matches:
            audit(f"{fields} result=failed reason=user_not_found")
            return

        uid = matches[0]["id"]
        stage = "disable"
        call("PUT", f"{base}/admin/realms/{realm}/users/{uid}", token, json_body={"enabled": False})
        stage = "logout"
        call("POST", f"{base}/admin/realms/{realm}/users/{uid}/logout", token)
        audit(f"{fields} result=success")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode(errors="replace")[:160]
        body += " " + (exc.headers.get("WWW-Authenticate") or "")
        body = body.strip().replace(" ", "_").replace("\n", "")
        audit(f"{fields} result=failed reason=HTTP{exc.code}@{stage} detail={body}")
    except Exception as exc:  # report every failure into the SIEM
        audit(f"{fields} result=failed reason={type(exc).__name__}@{stage}")


if __name__ == "__main__":
    main()
