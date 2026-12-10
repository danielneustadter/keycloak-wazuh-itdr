"""Shared settings and HTTP helpers for the lab scripts (lab defaults, override with env vars)."""
import os
import time

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

KEYCLOAK = os.environ.get("KEYCLOAK_URL", "http://localhost:8080")
REALM = os.environ.get("KEYCLOAK_REALM", "lab")
KC_ADMIN = (os.environ.get("KEYCLOAK_ADMIN", "admin"), os.environ.get("KEYCLOAK_ADMIN_PASSWORD", "admin"))

INDEXER = os.environ.get("WAZUH_INDEXER_URL", "https://localhost:9200")
INDEXER_AUTH = (os.environ.get("WAZUH_INDEXER_USER", "admin"), os.environ.get("WAZUH_INDEXER_PASSWORD", "SecretPassword"))

WAZUH_API = os.environ.get("WAZUH_API_URL", "https://localhost:55000")
WAZUH_API_AUTH = (os.environ.get("WAZUH_API_USER", "wazuh-wui"), os.environ.get("WAZUH_API_PASSWORD", "MyS3cr37P450r.*-"))

DASHBOARD = os.environ.get("WAZUH_DASHBOARD_URL", "https://localhost")


def wait_for(name, check, timeout=600, interval=5):
    start = time.time()
    last = None
    while time.time() - start < timeout:
        try:
            if check():
                print(f"[ready] {name} ({time.time() - start:.0f}s)")
                return
        except Exception as exc:  # service still booting
            last = exc
        time.sleep(interval)
    raise SystemExit(f"[timeout] {name} not ready after {timeout}s (last error: {last})")


def kc_admin_token(ip=None):
    headers = {"X-Forwarded-For": ip} if ip else {}
    r = requests.post(f"{KEYCLOAK}/realms/master/protocol/openid-connect/token", headers=headers, data={
        "grant_type": "password", "client_id": "admin-cli",
        "username": KC_ADMIN[0], "password": KC_ADMIN[1],
    }, timeout=10)
    r.raise_for_status()
    return r.json()["access_token"]


def kc_realm_admin_token(ip=None, username="it-admin", password="ItAdmin-Lab-2026!"):
    """Token for a realm-level administrator of the lab realm (realm-management/realm-admin)."""
    headers = {"X-Forwarded-For": ip} if ip else {}
    r = requests.post(f"{KEYCLOAK}/realms/{REALM}/protocol/openid-connect/token", headers=headers, data={
        "grant_type": "password", "client_id": "admin-cli", "username": username, "password": password,
    }, timeout=10)
    if not r.ok:
        raise SystemExit(f"realm admin login failed: HTTP {r.status_code} {r.text[:300]}")
    return r.json()["access_token"]


def kc_admin(method, path, token, ip=None, **kwargs):
    headers = {"Authorization": f"Bearer {token}"}
    if ip:
        headers["X-Forwarded-For"] = ip
    r = requests.request(method, f"{KEYCLOAK}/admin/realms/{REALM}{path}", headers=headers, timeout=10, **kwargs)
    if not r.ok:
        raise SystemExit(f"{method} {path} failed: HTTP {r.status_code} {r.text[:300]}")
    return r.json() if r.content else None


def kc_user(username, token):
    users = kc_admin("GET", "/users", token, params={"username": username, "exact": "true"})
    return users[0] if users else None


def wazuh_api_token():
    r = requests.post(f"{WAZUH_API}/security/user/authenticate", auth=WAZUH_API_AUTH, verify=False, timeout=10)
    r.raise_for_status()
    return r.json()["data"]["token"]


def search_alerts(query, size=200):
    r = requests.post(f"{INDEXER}/wazuh-alerts-*/_search", auth=INDEXER_AUTH, verify=False, timeout=15,
                      json={"size": size, "query": query, "sort": [{"timestamp": "desc"}]})
    if r.status_code == 404:
        return []
    r.raise_for_status()
    return [h["_source"] for h in r.json()["hits"]["hits"]]
