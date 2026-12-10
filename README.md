# keycloak-wazuh-itdr

[![e2e](https://github.com/danielneustadter/keycloak-wazuh-itdr/actions/workflows/e2e.yml/badge.svg)](https://github.com/danielneustadter/keycloak-wazuh-itdr/actions/workflows/e2e.yml)

**Identity Threat Detection and Response (ITDR) lab built on [Keycloak](https://www.keycloak.org/) and the [Wazuh](https://wazuh.com/) open source SIEM.**

One `docker compose up` gives you:

- **Keycloak as the identity provider**, including SSO into the SIEM itself: SOC staff log in to the Wazuh dashboard with Keycloak (OIDC), and Keycloak realm roles decide what they can see.
- **Keycloak events in Wazuh**: every login, failure and admin action is shipped to Wazuh and parsed by custom decoders.
- **19 detection rules** for identity attacks, mapped to MITRE ATT&CK: brute force, password spray, username enumeration, account takeover, rogue admin activity and more.
- **Automated response**: when Wazuh sees a successful login right after a brute force, an active response disables the account in Keycloak and kills its sessions. The response itself is audited back into the SIEM.
- **Attack simulations and a CI pipeline** that boots the whole stack on every push, runs the attacks, checks that every detection and the response fired, and takes the screenshots below.

![Detections summary](docs/screenshots/00-detection-summary.png)

## Architecture

```mermaid
flowchart LR
    subgraph Users
        A[Attacker<br/>scripts/simulate.py]
        S[SOC analyst<br/>browser]
    end

    subgraph Keycloak["Keycloak 26 (realm: lab)"]
        KC[Auth endpoints<br/>+ Admin API]
        EV[(jboss-logging<br/>event listener)]
    end

    subgraph Wazuh["Wazuh 4.14 SIEM"]
        M[Manager<br/>decoders + rules]
        AR[Active response<br/>keycloak-disable-user.py]
        I[(Indexer)]
        D[Dashboard]
    end

    A -- password grant / admin API --> KC
    KC --> EV -- keycloak.log<br/>shared volume --> M
    M -- alerts --> I --> D
    M -- rule 100213 --> AR -- disable user + logout --> KC
    AR -- audit line --> M
    S -- OIDC login --> KC
    S --> D
    D -. validates token .-> KC
```

## Detections

| Rule | Level | What it catches | MITRE ATT&CK |
|---|---|---|---|
| 100201 | 3 | Successful login | |
| 100202 | 5 | Failed login, wrong password | T1110 |
| 100203 | 5 | Login attempt for a username that does not exist | T1110 |
| 100204 | 7 | Login attempt on a disabled account (e.g. after the response kicked in) | T1078.004 |
| 100205 | 4 | Any other login error | |
| 100206 | 4 | Password / credential change or reset | T1098 |
| 100207 | 5 | Client credential failure (bad client secret) | T1110 |
| **100210** | 10 | **Brute force**: 8+ wrong passwords for one user from one IP in 2 min | T1110.001 |
| **100211** | 10 | **Password spray**: 6+ different accounts failing from one IP in 2 min | T1110.003 |
| **100212** | 8 | **Username enumeration**: 6+ unknown usernames from one IP in 2 min | T1589.003 |
| **100213** | 13 | **Account takeover**: successful login from an IP that just brute forced | T1110.001, T1078.004 |
| 100220 | 3 | Any admin API change (audit trail) | |
| 100221 | 8 | Admin created a new account | T1136.003 |
| **100222** | 12 | **Admin granted a role** (privilege escalation / persistence) | T1098.003 |
| 100223 | 10 | Client secret regenerated | T1098.001 |
| 100224 | 10 | Realm security settings changed (brute force protection, events) | T1562.001 |
| 100225 | 8 | Admin deleted an account | T1531 |
| **100250** | 12 | **Response**: account disabled and sessions revoked by Wazuh | |
| 100251 | 10 | Response failed (disable the account by hand) | |

Rules live in [`wazuh/rules/keycloak_rules.xml`](wazuh/rules/keycloak_rules.xml), decoders in [`wazuh/decoders/keycloak_decoders.xml`](wazuh/decoders/keycloak_decoders.xml).

## Attack scenarios

[`scripts/simulate.py`](scripts/simulate.py) plays five scenarios against the `legacy-portal` client (which, like many real legacy apps, still allows the password grant). Source IPs are spoofed with `X-Forwarded-For` from the RFC 5737 documentation ranges.

| Scenario | Source IP | What happens | Expected detections |
|---|---|---|---|
| `baseline` | 10.20.0.x | Four normal logins | 100201 |
| `enumeration` | 192.0.2.77 | Probes `admin`, `root`, `test`, ... | 100203, 100212 |
| `spray` | 198.51.100.23 | `Winter2026!` against seven employees | 100202, 100211 |
| `brute-force` | 203.0.113.66 | Wordlist against `dave`, whose password is `Summer2026!` | 100202, 100210, **100213**, then **100250** and 100204 when the attacker comes back |
| `admin-abuse` | 203.0.113.200 | Phished `it-admin` creates `svc-backup`, makes it realm admin, rotates a client secret, turns off brute force protection | 100221, 100222, 100223, 100224 |

## Screenshots

All screenshots are taken automatically by [`scripts/screenshots.py`](scripts/screenshots.py) in CI.

**SSO into the SIEM.** The Wazuh dashboard offers "Log in with Keycloak" next to the break-glass internal login:

![Wazuh login](docs/screenshots/01-wazuh-login.png)

![Keycloak login for the SIEM](docs/screenshots/02-keycloak-sso.png)

**Keycloak detections in Wazuh** (level 8+), viewed as `alice` (a `soc-admin` in Keycloak):

![Keycloak detections](docs/screenshots/04-keycloak-detections.png)

**Account takeover and the automated response**, the timeline for 203.0.113.66: brute force, takeover, Wazuh disables `dave`, the attacker's next login bounces off a disabled account:

![Takeover and response](docs/screenshots/05-takeover-and-response.png)

**The result in Keycloak**: `dave` is disabled by Wazuh.

![dave disabled](docs/screenshots/06-keycloak-dave-disabled.png)

**Keycloak's own admin event log** of the rogue admin session:

![Keycloak admin events](docs/screenshots/07-keycloak-admin-events.png)

## Quick start

Needs Docker with Compose v2 and about 6 GB of free RAM. On Linux, first raise the mmap limit for the indexer:

```bash
sudo sysctl -w vm.max_map_count=262144
```

Then:

```bash
git clone https://github.com/danielneustadter/keycloak-wazuh-itdr && cd keycloak-wazuh-itdr
docker compose -f generate-indexer-certs.yml run --rm generator   # once
docker compose up -d

pip install -r requirements.txt
python scripts/wait_ready.py        # 2-4 minutes on first boot
python tests/test_rules.py          # rule unit tests through the Wazuh logtest API
python scripts/simulate.py all      # run the attacks
python scripts/verify.py            # check every detection and the response fired
```

| Service | URL | Login |
|---|---|---|
| Wazuh dashboard | https://localhost | **Log in with Keycloak**: `alice` / `Alice-Lab-2026!` (soc-admin) or `bob` / `Bob-Lab-2026!` (soc-analyst, read only). Break-glass: `admin` / `SecretPassword` |
| Keycloak admin console | http://localhost:8080/admin | `admin` / `admin` (master). SOC view of the lab realm: http://localhost:8080/admin/lab/console as `alice` (read-only) |
| Wazuh API | https://localhost:55000 | `wazuh-wui` / `MyS3cr37P450r.*-` |

To reset the lab (including re-enabling `dave`): `docker compose down -v && docker compose up -d`.

## How it works

**Log shipping.** Keycloak's built-in `jboss-logging` event listener writes user and admin events. Keycloak writes them to a file in a syslog-like format (`... keycloak keycloak: [org.keycloak.events] ...`) on a volume shared with the Wazuh manager, which tails it with a `localfile` block. Successful events are logged at DEBUG, so `org.keycloak.events` is set to DEBUG.

**Decoding.** The Wazuh pre-decoder pulls out `program_name=keycloak`. The `keycloak` decoder matches only `org.keycloak.events` lines, and a set of sibling decoders extract each `key="value"` pair independently (`srcip`, `srcuser`, `kc_type`, `kc_error`, `kc_operation`, `kc_resource_type`, ...), so the decoders don't care about field order or missing keys.

**Correlation.** Brute force uses `same_srcip` + `same_srcuser`, password spray uses `same_srcip` + `different_srcuser`, so one attack doesn't trigger the other. Account takeover (100213) is a login success that follows a brute force alert from the same IP within 5 minutes. The rules use their own `keycloak_*` groups instead of Wazuh's generic `authentication_*` ones, so the stock correlation rules don't fight with them.

**Response.** Rule 100213 triggers [`keycloak-disable-user.py`](wazuh/active-response/keycloak-disable-user.py) on the manager. It authenticates as the `wazuh-responder` service account (only `manage-users` and `view-users`, plus the `kc-admin-api` client scope that Keycloak 26.8.2+ requires on every admin API token), disables the user and revokes all their sessions, then writes an audit line that Wazuh decodes into rule 100250 (or 100251 if it failed). `alice` and the responder itself are on a protected list.

**SSO for the SIEM.** The Wazuh indexer has an OpenID auth domain pointing at the Keycloak `lab` realm, and the dashboard is configured for `basicauth` + `openid`. A protocol mapper puts Keycloak realm roles in a `roles` claim, which [`roles_mapping.yml`](config/wazuh_indexer/roles_mapping.yml) maps to `all_access` (`soc-admin`) or read-only (`soc-analyst`).

**Hostnames.** Browsers reach Keycloak at `localhost:8080`, containers at `keycloak:8080`. Keycloak runs with `KC_HOSTNAME=http://localhost:8080` and `KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true`, so token issuers are stable while back-channel calls work over the Docker network.

## CI

[`.github/workflows/e2e.yml`](.github/workflows/e2e.yml) runs on every push: generate certs, start the stack, run the logtest unit tests (17 cases, including correlation sequences), run all attacks, verify 13 detections plus the account being disabled, and take screenshots. Screenshots and logs (Keycloak events, `alerts.json`, `ossec.log`) are uploaded as build artifacts.

## Ideas for extending it

- GeoIP-based impossible travel on `data.srcip`
- Wazuh agents on app servers to correlate identity events with host activity
- An `UPDATE_PASSWORD` right after a takeover as a higher-severity persistence signal
- Ship to a Wazuh `integrations` webhook (Slack, Teams) for the level 12+ alerts

## Lab only

Every password and secret in this repo is a published lab default, Keycloak runs in dev mode over HTTP and trusts `X-Forwarded-For` from anyone. Don't expose this stack to a network you don't control.

## License

MIT for the code in this repository. Files under `config/` and `generate-indexer-certs.yml` are adapted from [wazuh/wazuh-docker](https://github.com/wazuh/wazuh-docker) and remain under GPLv2.
