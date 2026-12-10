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
import urllib.parse
import urllib.request

CONF_PATH = "/var/ossec/etc/keycloak-responder.json"
AR_LOG = "/var/ossec/logs/active-responses.log"


def audit(line: str) -> None:
    with open(AR_LOG, "a", encoding="utf-8") as f:
        f.write(f"[keycloak-responder] {line}\n")


def call(method, url, token=None, json_body=None, form=None):
    headers, body = {}, None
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
    base, realm = conf["url"].rstrip("/"), conf["realm"]
    fields = f"action=disable_user user={user} realm={realm} rule={rule} srcip={srcip}"

    if user == "-":
        audit(f"{fields} result=skipped reason=no_username_in_alert")
        return
    if user in conf.get("protected_users", []):
        audit(f"{fields} result=skipped reason=protected_user")
        return

    try:
        token = call("POST", f"{base}/realms/{realm}/protocol/openid-connect/token", form={
            "grant_type": "client_credentials",
            "client_id": conf["client_id"],
            "client_secret": conf["client_secret"],
        })["access_token"]

        query = urllib.parse.urlencode({"username": user, "exact": "true"})
        matches = call("GET", f"{base}/admin/realms/{realm}/users?{query}", token)
        if not matches:
            audit(f"{fields} result=failed reason=user_not_found")
            return

        uid = matches[0]["id"]
        rep = call("GET", f"{base}/admin/realms/{realm}/users/{uid}", token)
        rep["enabled"] = False
        call("PUT", f"{base}/admin/realms/{realm}/users/{uid}", token, json_body=rep)
        call("POST", f"{base}/admin/realms/{realm}/users/{uid}/logout", token)
        audit(f"{fields} result=success")
    except Exception as exc:  # report every failure into the SIEM
        audit(f"{fields} result=failed reason={type(exc).__name__}")


if __name__ == "__main__":
    main()
