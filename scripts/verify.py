"""End-to-end check: every detection fired in Wazuh and the active response disabled dave."""
import json
import sys
import time

from lab import kc_admin_token, kc_user, search_alerts

EXPECTED = {
    "100201": "successful login",
    "100202": "wrong password",
    "100203": "unknown user",
    "100204": "login to disabled account",
    "100210": "brute force",
    "100211": "password spray",
    "100212": "username enumeration",
    "100213": "account takeover",
    "100221": "admin created account",
    "100222": "admin granted role",
    "100223": "client secret regenerated",
    "100224": "realm security settings changed",
    "100250": "active response disabled account",
}

deadline = time.time() + 240
seen = {}
while time.time() < deadline:
    alerts = search_alerts({"terms": {"rule.id": list(EXPECTED)}}, size=500)
    seen = {}
    for a in alerts:
        seen.setdefault(a["rule"]["id"], a)
    if set(EXPECTED) <= set(seen):
        break
    time.sleep(10)

failed = False
for rid, what in EXPECTED.items():
    hit = seen.get(rid)
    mark = "PASS" if hit else "FAIL"
    failed |= not hit
    desc = hit["rule"]["description"] if hit else ""
    print(f"  [{mark}] {rid} {what:34} {desc}")

dave = kc_user("dave", kc_admin_token())
disabled = dave is not None and not dave["enabled"]
print(f"  [{'PASS' if disabled else 'FAIL'}] keycloak: dave is disabled")
failed |= not disabled

with open("alerts-sample.json", "w") as f:
    json.dump(list(seen.values()), f, indent=2)

sys.exit(1 if failed else 0)
