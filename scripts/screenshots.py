"""Capture README screenshots with Playwright after the simulations ran.

    python -m playwright install chromium
    python scripts/screenshots.py
"""
import html
import json
import os
import sys
import traceback
from urllib.parse import quote

from playwright.sync_api import sync_playwright

from lab import DASHBOARD, KEYCLOAK, REALM, kc_admin_token, kc_user, search_alerts

OUT = os.path.join(os.path.dirname(__file__), "..", "docs", "screenshots")
os.makedirs(OUT, exist_ok=True)
errors = []


def shot(page, name, full_page=False):
    path = os.path.join(OUT, f"{name}.png")
    page.screenshot(path=path, full_page=full_page)
    print(f"[shot] {path}")


def step(name):
    def wrap(fn):
        def run(*a, **kw):
            try:
                fn(*a, **kw)
            except Exception:
                errors.append(name)
                print(f"[error] {name}\n{traceback.format_exc()}", file=sys.stderr)
        return run
    return wrap


def discover_url(query, columns):
    cols = ",".join(columns)
    q = quote(query, safe="")
    return (f"{DASHBOARD}/app/data-explorer/discover#?"
            f"_a=(discover:(columns:!({cols}),isDirty:!f,sort:!()),metadata:(indexPattern:'wazuh-alerts-*',view:discover))"
            f"&_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:now-2h,to:now))"
            f"&_q=(filters:!(),query:(language:kuery,query:'{q}'))")


@step("sso")
def sso(page):
    page.goto(DASHBOARD, wait_until="networkidle")
    page.get_by_text("Log in with Keycloak").wait_for(timeout=60000)
    shot(page, "01-wazuh-login")
    page.get_by_text("Log in with Keycloak").click()
    page.wait_for_url(f"{KEYCLOAK}/**", timeout=60000)
    page.fill("#username", "alice")
    page.fill("#password", "Alice-Lab-2026!")
    shot(page, "02-keycloak-sso")
    page.click("#kc-login")
    page.wait_for_url(f"{DASHBOARD}/**", timeout=60000)
    page.wait_for_timeout(15000)
    shot(page, "03-wazuh-home-as-alice")


@step("discover")
def discover(page):
    cols = ["rule.id", "rule.level", "rule.description", "data.srcip", "data.srcuser", "rule.mitre.technique"]
    views = [
        ("04-keycloak-detections", "rule.groups:keycloak and rule.level >= 8 and not data.kc_trigger_rule:smoke"),
        ("05-takeover-and-response", "rule.id:(100210 or 100213 or 100250 or 100204) and data.srcip:203.0.113.66"),
    ]
    for name, query in views:
        page.goto("about:blank")  # force a full load; hash-only changes keep the old query
        page.goto(discover_url(query, cols), wait_until="networkidle")
        page.wait_for_timeout(15000)
        shot(page, name)


@step("keycloak console")
def keycloak_console(page):
    """The lab realm's admin console as alice (SOC admin, read-only Keycloak roles)."""
    console = f"{KEYCLOAK}/admin/{REALM}/console/"
    page.goto(console, wait_until="networkidle")
    if page.locator("#username").count():  # already signed in via the dashboard SSO otherwise
        page.fill("#username", "alice")
        page.fill("#password", "Alice-Lab-2026!")
        page.click("#kc-login")
    page.wait_for_timeout(6000)
    dave = kc_user("dave", kc_admin_token())
    page.goto(f"{console}#/{REALM}/users/{dave['id']}/settings", wait_until="networkidle")
    page.wait_for_timeout(5000)
    shot(page, "06-keycloak-dave-disabled")
    page.goto(f"{console}#/{REALM}/events/admin-events", wait_until="networkidle")
    page.wait_for_timeout(5000)
    shot(page, "07-keycloak-admin-events")


@step("summary")
def summary(page):
    """A compact, always-readable table of the detections, rendered from the indexer."""
    alerts = search_alerts({"bool": {"must": [{"prefix": {"rule.id": "1002"}},
                                               {"range": {"rule.level": {"gte": 5}}}],
                                     "must_not": [{"term": {"data.kc_trigger_rule": "smoke"}}]}}, size=500)
    by_rule = {}
    for a in alerts:
        r = by_rule.setdefault(a["rule"]["id"], {"alert": a, "count": 0})
        r["count"] += 1
    rows = []
    for rid in sorted(by_rule):
        a, n = by_rule[rid]["alert"], by_rule[rid]["count"]
        lvl = a["rule"]["level"]
        sev = "crit" if lvl >= 12 else "high" if lvl >= 10 else "med" if lvl >= 7 else "low"
        mitre = ", ".join(a["rule"].get("mitre", {}).get("id", []))
        rows.append(f"<tr><td>{rid}</td><td><span class='lvl {sev}'>{lvl}</span></td>"
                    f"<td>{html.escape(a['rule']['description'])}</td><td>{html.escape(mitre)}</td><td>{n}</td></tr>")
    page.set_content(f"""<html><head><style>
      body {{ font: 14px -apple-system, Segoe UI, Roboto, sans-serif; background:#0d1117; color:#e6edf3; padding:28px; }}
      h1 {{ font-size:20px; margin:0 0 4px; }} p {{ color:#8b949e; margin:0 0 18px; }}
      table {{ border-collapse:collapse; width:100%; }}
      th, td {{ text-align:left; padding:9px 12px; border-bottom:1px solid #30363d; vertical-align:top; }}
      th {{ color:#8b949e; font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:.04em; }}
      .lvl {{ display:inline-block; min-width:26px; text-align:center; border-radius:4px; padding:2px 6px; font-weight:700; }}
      .low {{ background:#1f6feb33; color:#79c0ff; }} .med {{ background:#d2992233; color:#e3b341; }}
      .high {{ background:#f8514933; color:#ff7b72; }} .crit {{ background:#da3633; color:#fff; }}
    </style></head><body>
      <h1>Keycloak detections in Wazuh</h1>
      <p>Alerts of level 5 and above produced by one run of <code>scripts/simulate.py all</code>, read back from the Wazuh indexer.</p>
      <table><tr><th>Rule</th><th>Level</th><th>Description (latest alert)</th><th>MITRE ATT&amp;CK</th><th>Count</th></tr>
      {''.join(rows)}</table></body></html>""")
    shot(page, "00-detection-summary", full_page=True)
    with open(os.path.join(OUT, "..", "alerts-by-rule.json"), "w") as f:
        json.dump({k: v["count"] for k, v in sorted(by_rule.items())}, f, indent=2)


with sync_playwright() as p:
    browser = p.chromium.launch()
    ctx = browser.new_context(ignore_https_errors=True, viewport={"width": 1600, "height": 1000}, device_scale_factor=1)
    page = ctx.new_page()
    page.set_default_timeout(60000)
    summary(page)
    sso(page)
    discover(page)
    keycloak_console(page)
    browser.close()

if errors:
    sys.exit(f"screenshot steps failed: {', '.join(errors)}")
