"""Block until Keycloak, the Wazuh indexer, manager API and dashboard all answer."""
import requests

from lab import (DASHBOARD, INDEXER, INDEXER_AUTH, KEYCLOAK, REALM, wait_for,
                 wazuh_api_token)

wait_for("keycloak", lambda: requests.get(
    f"{KEYCLOAK}/realms/{REALM}/.well-known/openid-configuration", timeout=5).ok)
wait_for("wazuh indexer", lambda: requests.get(
    INDEXER, auth=INDEXER_AUTH, verify=False, timeout=5).ok)
wait_for("wazuh manager api", lambda: bool(wazuh_api_token()))
wait_for("wazuh dashboard", lambda: requests.get(
    f"{DASHBOARD}/api/status", auth=INDEXER_AUTH, verify=False, timeout=5).ok)
wait_for("filebeat alerts template", lambda: requests.get(
    f"{INDEXER}/_template/wazuh", auth=INDEXER_AUTH, verify=False, timeout=5).ok)
print("all services ready")
