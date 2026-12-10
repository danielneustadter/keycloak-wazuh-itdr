"""Rule unit tests via the Wazuh API logtest endpoint (no Keycloak traffic needed).

Each case sends raw Keycloak log lines through the live decoders and rules and
asserts the rule that fires. Cases that share a session exercise correlation.

    python tests/test_rules.py
"""
import os
import sys

import requests

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from lab import WAZUH_API, wazuh_api_token  # noqa: E402

LOC = "/var/log/keycloak/keycloak.log"
P = "Dec 10 14:03:22 keycloak keycloak: [org.keycloak.events]"


def login_error(user, ip, error="invalid_user_credentials"):
    return (f'{P} WARN  type="LOGIN_ERROR", realmId="1f0c", realmName="lab", clientId="legacy-portal", '
            f'userId="null", sessionId="null", ipAddress="{ip}", error="{error}", auth_method="openid-connect", '
            f'grant_type="password", client_auth_method="client-secret", username="{user}"')


def login(user, ip):
    return (f'{P} DEBUG type="LOGIN", realmId="1f0c", realmName="lab", clientId="legacy-portal", '
            f'userId="9a1e", sessionId="77ab", ipAddress="{ip}", auth_method="openid-connect", '
            f'grant_type="password", username="{user}"')


def admin(op, rtype, path, ip="203.0.113.200"):
    return (f'{P} DEBUG operationType="{op}", realmId="1f0c", realmName="lab", clientId="3c2d", '
            f'userId="5e6f", ipAddress="{ip}", resourceType="{rtype}", resourcePath="{path}"')


CASES = [
    ("success", [login("alice", "10.0.0.5")], "100201"),
    ("bad password", [login_error("bob", "10.0.0.6")], "100202"),
    ("unknown user", [login_error("root", "10.0.0.7", "user_not_found")], "100203"),
    ("disabled user", [login_error("dave", "10.0.0.8", "user_disabled")], "100204"),
    ("other error", [login_error("bob", "10.0.0.9", "invalid_client_credentials")], "100205"),
    ("brute force", [login_error("dave", "203.0.113.1")] * 10, "100210"),
    ("takeover", [login_error("dave", "203.0.113.2")] * 10 + [login("dave", "203.0.113.2")], "100213"),
    ("spray", [login_error(u, "198.51.100.1") for u in "abcdefgh"], "100211"),
    ("enumeration", [login_error(f"u{i}", "192.0.2.1", "user_not_found") for i in range(8)], "100212"),
    ("admin create user", [admin("CREATE", "USER", "users/1234")], "100221"),
    ("admin grant role", [admin("CREATE", "CLIENT_ROLE_MAPPING", "users/1234/role-mappings/clients/99")], "100222"),
    ("admin client secret", [admin("ACTION", "CLIENT", "clients/99/client-secret")], "100223"),
    ("admin realm update", [admin("UPDATE", "REALM", "")], "100224"),
    ("admin delete user", [admin("DELETE", "USER", "users/1234")], "100225"),
    ("admin other", [admin("UPDATE", "USER", "users/1234")], "100220"),
    ("response ok", ["[keycloak-responder] action=disable_user user=dave realm=lab rule=100213 "
                     "srcip=203.0.113.66 result=success"], "100250"),
    ("response failed", ["[keycloak-responder] action=disable_user user=dave realm=lab rule=100213 "
                         "srcip=203.0.113.66 result=failed reason=URLError"], "100251"),
]


def run():
    headers = {"Authorization": f"Bearer {wazuh_api_token()}"}
    failures = 0
    for name, lines, expected in CASES:
        session, rule, fired = None, None, []
        for line in lines:
            body = {"event": line, "log_format": "syslog", "location": LOC}
            if session:
                body["token"] = session
            r = requests.put(f"{WAZUH_API}/logtest", json=body, headers=headers, verify=False, timeout=15)
            r.raise_for_status()
            data = r.json()["data"]
            session = data.get("token", session)
            rule = data["output"].get("rule", {}).get("id")
            fired.append(rule)
        if session:
            requests.delete(f"{WAZUH_API}/logtest/sessions/{session}", headers=headers, verify=False, timeout=15)
        # Correlation rules may fire before the last line, so a sequence passes if the rule fired at any point.
        ok = expected in fired
        rule = expected if ok else rule
        failures += not ok
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:22} expected {expected}, got {rule}")
        if not ok:
            print("         rules fired:", fired)
            print("         last output:", data["output"])
    print(f"{len(CASES) - failures}/{len(CASES)} passed")
    return failures


if __name__ == "__main__":
    sys.exit(1 if run() else 0)
