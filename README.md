# Gwless — Network Client Dashboard

> Single pane of glass for networks running **Sophos XGS (SFOS 22)** + **UniFi Network v10** — a combination UniFi's own dashboards handle poorly.

Merges DHCP lease data from Sophos and client data from UniFi into one unified, real-time table. Runs as a lightweight LXC container on Proxmox VE.

---

## Requirements

- **Proxmox VE** host (tested on PVE 8)
- **Sophos XGS** firewall running **SFOS 22** — WebAdmin API access required (port 4444)
- **UniFi Network Application** v8+ — local or cloud controller

The LXC container needs outbound internet access on first start to download Python packages and the OUI vendor database.

---

## Features

**Dashboard**
- Unified client table — merges Sophos DHCP leases with UniFi data via MAC (IP fallback)
- Source tagging: `both`, `sophos_only`, `unifi_only`
- Hosts with a fixed IP set on the host itself (no lease, no reservation) from the firewall's ARP table, named by reverse DNS — shown as lease type *Fixed IP*
- Live status — green = active in UniFi, or answered the firewall recently (ARP state reachable/delay/probe), grey = lease-only
- Detail panel at mouse cursor — full Sophos + UniFi data, one-click copy, and history
- Custom display names — rename any device; shown in accent colour throughout the UI
- Sortable columns, full-text search (hostname / IP / MAC / vendor)
- Multi-select filters: VLAN, source, connection type, lease type — with one-click clear
- Auto-refresh every 30 s with visible countdown
- Stale-data warnings when backend sources go silent
- Light/dark mode, 12/24 h clock, EU/US date format

**Data sources**
- Sophos XML API — DHCP server config, static reservations, VLAN IDs
- Sophos SNMPv3 — the ARP table (optional, read-only), see [Hosts with a fixed IP](#hosts-with-a-fixed-ip-snmpv3)
- Sophos UDP syslog — the active DHCP leases, from real-time DHCP events, SQLite-persisted
- UniFi Proxy API — live client list, WLAN/port, signal, uptime

**History & events**
- SQLite-backed device history — first/last seen, IP/hostname changes
- Global event feed (`⏱` in the header) — shows device name alongside MAC for easy reading

**DHCP Management**
- Create and remove static DHCP reservations directly from the device panel
- Form pre-filled with current IP and hostname — editable before submitting
- Real-time validation: warns if IP is inside the dynamic range or already reserved

**Management**
- In-app update — check, preview changelog, one-click apply with live output
- In-app OS update (`apt upgrade`) streamed live
- Backup & Restore — download/upload a ZIP of `config.yaml` + `history.db`
- OUI vendor lookup — local database, auto-downloaded on first start, manual update in Settings
- Login required — random first password from the installer, reset from the Proxmox host if you are locked out
- Version number displayed in the header

---

## Quick Install (Proxmox VE)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/jonaskul/gwless/main/install.sh)
```

The installer prompts for optional customisation (CT ID, RAM, disk, bridge), then:

1. Downloads the Debian 13 template if needed
2. Creates an unprivileged LXC and configures it
3. Installs the latest release (checked against its SHA-256 checksum), Python dependencies and the `gwless` systemd service
4. Sets a random root password and enables SSH
5. Creates the dashboard login (`admin` with a random password)
6. Prints the dashboard URL, SSH address, root password and dashboard login

Open the dashboard URL, click **⚙ Settings**, enter your UniFi and Sophos credentials, and use the **Test** buttons before saving.

### With Ansible (no installer)

`ansible/roles/gwless` installs a release into an existing Debian 13 machine or container, the same way as [dynet-watch](https://github.com/jonaskul/dynet-watch): the tarball is downloaded on the machine running Ansible, checked against its `.sha256` and copied over. Each release gets its own folder and Python environment under `/opt/gwless/releases/`, and `/opt/gwless/current` points at the one that runs. The service runs as its own user `gwless`, not root. It may bind UDP 514 for syslog and write nothing but `/var/lib/gwless`.

```bash
cd ansible
cp inventory.example.yml inventory.yml         # fill in the host and gwless_version
ansible-playbook playbook.yml --check --diff   # what would change
ansible-playbook playbook.yml
```

Installed this way (`GWLESS_MANAGED=ansible` in `/etc/gwless/env`), the in-app update and **Update OS packages** are off: a new version is a new `gwless_version`, and Debian's security updates install by themselves (unattended-upgrades). The data is in `/var/lib/gwless` (`GWLESS_DATA_DIR`). The first password is in `/var/lib/gwless/initial-admin-password`. To reset the login, run `pct exec <CTID> -- bash /opt/gwless/reset-password.sh`, the same as for the installer's container.

#### Login and accounts set in code

The role can give gwless its login password and its Sophos and UniFi accounts, for example from CI secrets. Each one is optional:

| Role variable | Environment (`/etc/gwless/env`) | What |
|---|---|---|
| `gwless_password` | `GWLESS_PASSWORD` | The dashboard password (user `admin`) |
| `gwless_sophos.host` / `.username` / `.password` | `GWLESS_SOPHOS_HOST` / `_USERNAME` / `_PASSWORD` | The Sophos XGS (XML API) |
| `gwless_sophos.snmp_username` / `.snmp_auth_password` / `.snmp_priv_password` | `GWLESS_SOPHOS_SNMP_USERNAME` / `_SNMP_AUTH_PASSWORD` / `_SNMP_PRIV_PASSWORD` | The SNMPv3 user that reads the ARP table (turn it on and pick the algorithms on the page) |
| `gwless_unifi.host` / `.username` / `.password` | `GWLESS_UNIFI_HOST` / `_USERNAME` / `_PASSWORD` | The UniFi controller |
| `gwless_proxmox.host` / `.token_id` / `.token_secret` | `GWLESS_PROXMOX_HOST` / `_TOKEN_ID` / `_TOKEN_SECRET` | Proxmox VE, for guest names (API token with VM.Audit on /vms) |

A value given this way wins over what the page saved. The page shows the field locked. A Sophos or UniFi value is never written to `config.yaml` or put in a backup; the login password is kept there only as its scrypt hash, as a password set on the page is. With the Sophos password given, the older `sophos.api_password` is emptied, so the XML API uses the same password. To change a value, change it where it comes from and run the role again. A value left empty is set on the page: if it was given before, the field is then empty until it is filled in again there, while the login keeps the last password given. `GWLESS_PASSWORD` must be at least 8 characters, or gwless does not start. With `gwless_password` set, `reset-password.sh` refuses and points there instead.

The values go into `/etc/gwless/env` as they are, so the role refuses one with a line break, a quote (`'` or `"`) or a backslash.

In the lab, tryggvang-azure's `proxmox` workflow runs this role, from the tag of the release it installs.

---

## Updating

Installed with Ansible? Then change `gwless_version` instead: the steps below are for the installer's container.

### In-app (recommended)

**⚙ Settings → Update → Check for update** — looks up the latest [release](https://github.com/jonaskul/gwless/releases) and its changelog, then lets you apply with one click. `config.yaml`, `oui.json`, and `history.db` are preserved.

Updates install GitHub releases, never the main branch. The release's tarball is checked against the SHA-256 checksum published with it before anything is unpacked.

### Manual

```bash
bash /opt/gwless/update.sh            # the latest release
bash /opt/gwless/update.sh v0.3.20    # a given release, e.g. to go back one
```

### Making a release

Make a release on GitHub's Releases page with a new tag `v<VERSION>` (e.g. `v0.3.20` when `VERSION` says `0.3.20`). The Release workflow runs the tests and attaches `gwless-<version>.tar.gz` and its `.sha256` to the release.

---

## Syslog DHCP Events

An embedded UDP syslog receiver lets Sophos push DHCP events in real time. This is where gwless gets the active leases: with the receiver off, only reservations (XML API) and fixed-IP hosts (SNMP) are listed. Leases are kept in SQLite, so they survive restarts. A new install learns a lease when the client next asks for or renews it, so the list fills within one lease time.

Before 0.6.0 gwless could also read `/tmp/dhcpd.leases` over SSH, as a full admin with the advanced shell. That is gone: gwless never logs in to the firewall over SSH.

### Setup

**1. Enable in Gwless** — ⚙ Settings → Sophos → Syslog DHCP Events → tick *Enable*, set port (default `514`), save.

> Port `514` requires root. The default LXC installer runs as root. For unprivileged setups use port > 1024 (e.g. `5140`).

**2. Configure Sophos SFOS** — Logging & Monitoring → Log Settings → Syslog Servers → Add:

| Field | Value |
|-------|-------|
| Name | `gwless` (or anything) |
| IP address / Domain | Gwless container IP |
| Secure log transmission | ☐ unchecked |
| Port | `514` (or your port) |
| Facility | `LOCAL0` |
| Severity level | `Information` |
| Format | `Standard syslog protocol` |

After saving the server, go to **Log Settings** and ensure **DHCP** events are enabled for the syslog destination.

**3. Verify** — the Settings status row turns green (*"Receiving — N lease(s), last event Xs ago"*) on the first DHCP event. Trigger one immediately by releasing/renewing a lease on any device.

---

## Security

### Login

The dashboard always requires a login (since v0.4.0). Every `/api/*` endpoint except login, logout, auth status and the version needs a session.

- **First password**: the installer creates the user `admin` with a random password, prints it, and also leaves it in `/opt/gwless/initial-admin-password` until you change it.
- **Upgrading from v0.3.x**: if the login page was on, the same username and password keep working. If it was off, the first start of v0.4.0 creates `admin` with a random password in `/opt/gwless/initial-admin-password` (also logged to the journal). From the Proxmox host: `pct exec <CTID> -- cat /opt/gwless/initial-admin-password`.
- **Change it** in **⚙ Settings → App → Login** (at least 8 characters). That signs out every other session.
- The password is stored only as a scrypt hash. Sessions last 24 hours from the last activity and survive restarts; the cookie is `HttpOnly` and `SameSite=Strict`.
- After 5 failed logins in 5 minutes, that address has to wait up to 5 minutes. Other addresses, and the reset below, are unaffected.

#### Locked out?

The Proxmox host always has root in the container, so you can set a new password from there:

```bash
pct exec <CTID> -- bash /opt/gwless/reset-password.sh                  # prints a new random password
pct exec <CTID> -- bash /opt/gwless/reset-password.sh --password '...'  # or choose one
```

It signs out every session and restarts the service. A backup restore never changes the login, so restoring an old backup cannot lock you out either.

### Cross-site requests

Every state-changing API request (POST, PATCH, DELETE) must carry the header `X-Gwless-Request: 1`; the dashboard adds it. Another web page can make your browser send a plain form post to Gwless, but not with a custom header, so such requests are refused (403). Scripts calling the API must add the header themselves.

### API Secret

An optional extra check on top of the login, for mutating endpoints.

1. Set `app.secret: your-secret` in `config.yaml` and restart
2. Enter the same value in **⚙ Settings → App → API Secret** — sent as `X-Gwless-Secret`

### Saved passwords

Settings never sends saved passwords back to the browser. The **Test** buttons use the saved Sophos/UniFi password only against the saved host: to test another host, type the password again.

### Hosts with a fixed IP (SNMPv3)

A host with its address set on itself (no DHCP lease, no reservation) never shows up in the leases. The firewall still learns its MAC as soon as it sends anything through it, so with **Find hosts with a fixed IP (SNMPv3)** ticked under Settings → Sophos, gwless reads the firewall's ARP table every 2 minutes over SNMPv3 and lists those hosts as lease type *Fixed IP*. This is independent of syslog.

- **Read-only.** SFOS's SNMP agent only answers queries and sends traps; there is no SNMP write access, so the SNMPv3 user cannot change anything. No admin account or shell is needed.
- **What is read:** the standard IP-MIB neighbour table (`ipNetToPhysicalTable`, with each entry's state; `ipNetToMediaTable` if the agent has no state table) and interface names (`ifDescr`) for the VLAN. A host whose entry is reachable, delay or probe counts as online; a stale entry lists the host without making it online.
- Only private (RFC 1918) addresses are kept, so if the XGS's WAN port has a private address, the router on that side is listed too.
- The table is read in a thread of its own, never while a page waits. A failed read is shown as an amber alert; after 3 failed reads in a row the last table is no longer shown.
- A host's name, when DHCP gave none, comes from (in this order): its Proxmox guest name, if [Proxmox](#guest-names-from-proxmox) is set up (a DHCP hostname still wins over it); the PTR record of its address (from the gwless container's DNS servers); its NetBIOS name, asked of the host itself (UDP 137, as `nbtstat -A` does; Windows answers when NetBIOS over TCP/IP is on and its firewall lets it). PTR and NetBIOS names are cached for an hour. Or give the host a display name in the dashboard.

On the Sophos (SFOS 22):

1. **Administration → SNMP**: tick **Enable SNMP agent**, fill in name, location and contact, **Apply**.
2. Under **SNMPv3**, **Add** a user (letters only, e.g. `gwless`): tick **Accept queries**, leave **Send traps** off. Encryption **AES** and authentication **SHA256**, each with its own password of at least 12 characters. The *Authorized hosts* list is only used for traps: SFOS answers queries from any address that has the right user and passwords.
3. **Administration → Device access**: tick **SNMP** for the zone gwless is in (LAN). Never for WAN.
4. In gwless, enter the same username, algorithms and passwords and press **Test SNMP**.

### Guest names from Proxmox

Many fixed-IP hosts are Proxmox VMs and containers. With Settings → Proxmox filled in, gwless reads every guest's name and MAC addresses every 10 minutes and uses the name where DHCP gave none; the detail panel shows the guest's ID and node. The token only needs VM.Audit on `/vms` (a role of its own; PVEAuditor would also let it read nodes, storage and users). Without privilege separation the token has exactly the user's rights. On the Proxmox host:

```bash
pveum role add GwlessAudit --privs VM.Audit
pveum user add gwless@pve --comment "gwless: guest names"
pveum acl modify /vms --users gwless@pve --roles GwlessAudit
pveum user token add gwless@pve gwless --privsep 0   # prints the secret once
```

Then enter the host (`10.250.50.10` or `https://pve:8006`; plain http is refused, since the token would go in the clear), the token ID `gwless@pve!gwless` and the secret, and press **Test Proxmox**.

---

## Configuration

All settings can be managed from the **⚙ Settings** panel. Direct file reference:

### `sophos`

| Key | Default | Description |
|-----|---------|-------------|
| `host` | — | Sophos XGS IP or hostname |
| `username` | `admin` | Sophos API user (read-only is enough unless you create or remove reservations from gwless) |
| `password` | — | Sophos API password |
| `api_password` | — | Optional separate WebAdmin API password — falls back to `password` |
| `api_port` | `4444` | WebAdmin API port |
| `poll_interval_config` | `300` | Seconds between XML API reads (in the background; pages never wait for them) |
| `verify_ssl` | `false` | Verify Sophos TLS certificate |
| `snmp_enabled` | `false` | Read the ARP table over SNMPv3 (hosts with a fixed IP) |
| `snmp_port` | `161` | SNMP port |
| `snmp_username` | — | SNMPv3 user |
| `snmp_auth_protocol` | `SHA256` | `SHA256`, `SHA512` or `MD5` |
| `snmp_auth_password` | — | SNMPv3 authentication password |
| `snmp_priv_protocol` | `AES` | `AES`, `DES` or `none` |
| `snmp_priv_password` | — | SNMPv3 encryption password (not used with `none`) |

### `unifi`

| Key | Default | Description |
|-----|---------|-------------|
| `host` | — | UniFi Network Application host |
| `username` | — | UniFi local admin user |
| `password` | — | UniFi password |
| `port` | `443` | HTTPS port |
| `site` | `default` | UniFi site name |
| `poll_interval` | `30` | Seconds between UniFi reads (in the background; pages never wait for them) |
| `verify_ssl` | `false` | Verify UniFi TLS certificate |

### `syslog`

| Key | Default | Description |
|-----|---------|-------------|
| `enabled` | `false` | Enable embedded UDP syslog receiver |
| `port` | `514` | UDP port |
| `bind_host` | `0.0.0.0` | Bind address |

### `app`

| Key | Default | Description |
|-----|---------|-------------|
| `port` | `8080` | HTTP listen port |
| `log_level` | `info` | `debug` / `info` / `warning` / `error` |
| `oui_update_on_start` | `true` | Download OUI database if missing |
| `secret` | — | Optional API secret (protects mutating endpoints) |
| `auth_username` | `admin` | Dashboard login username |
| `auth_password_hash` | *(generated)* | scrypt hash of the login password — set it with Settings or `reset-password.sh` |
| `session_key` | *(generated)* | Signs session cookies; changes with the password |

---

## API Reference

### Data

| Endpoint | Description |
|----------|-------------|
| `GET /api/clients` | All merged clients — supports `?q=`, `?vlan=`, `?source=`, `?status=` |
| `GET /api/clients/{mac}` | Full detail for one client |
| `GET /api/scopes` | DHCP scopes with static reservations and active-lease counts (`leases_used` / `leases_total`) |
| `GET /api/stats` | Summary counts and data freshness |
| `GET /api/syslog/status` | Syslog receiver status and recent log |
| `GET /api/version` | Installed version |
| `GET /health` | Source health: `ok` / `stale` / `error` |

### History

| Endpoint | Description |
|----------|-------------|
| `GET /api/history/device/{mac}` | First/last seen + event log for a MAC |
| `GET /api/history/events` | Recent events across all devices (`?limit=`, max 500) |

### Devices

| Endpoint | Description |
|----------|-------------|
| `PATCH /api/device/{mac}/name` | Set a custom display name (`{"name": "..."}`) |
| `DELETE /api/device/{mac}/name` | Clear custom display name |

### Update

| Endpoint | Description |
|----------|-------------|
| `GET /api/update/info` | Installed version + local changelog |
| `GET /api/update/check` | Compare with GitHub + remote changelog |
| `POST /api/update/apply` | Run `update.sh`, stream output (SSE) |
| `POST /api/update/os` | Run `apt upgrade`, stream output (SSE) |

### Auth

| Endpoint | Description |
|----------|-------------|
| `GET /api/auth/status` | Returns `{auth_enabled: true, authenticated}` |
| `POST /api/auth/login` | Login with `{username, password}` — sets session cookie |
| `POST /api/auth/logout` | Clears session |

### Configuration *(also checks `X-Gwless-Secret` if `app.secret` is set)*

| Endpoint | Description |
|----------|-------------|
| `GET /api/config` | Current config (passwords masked) |
| `POST /api/config` | Save config |
| `GET /api/refresh` | Invalidate all caches |
| `GET /api/backup` | Download backup ZIP (`config.yaml` + `history.db`) |
| `POST /api/restore` | Restore from backup ZIP |
| `POST /api/oui/update` | Re-download OUI vendor database |
| `POST /api/restart` | Restart the gwless service |
| `POST /api/sophos/dhcp/reserve` | Create a static DHCP reservation |
| `POST /api/sophos/dhcp/unreserve` | Remove a static DHCP reservation |
| `POST /api/test/sophos-api` | Test Sophos XML API |
| `POST /api/test/unifi` | Test UniFi connectivity |
| `POST /api/test/sophos-api/stream` | Test Sophos XML API — live log (SSE) |
| `POST /api/test/sophos-snmp/stream` | Test Sophos SNMPv3 (ARP table) — live log (SSE) |
| `POST /api/test/unifi/stream` | Test UniFi — live log (SSE) |

---

## Persistent Data

Stored in `/opt/gwless/` (installer) or `/var/lib/gwless/` (Ansible, `GWLESS_DATA_DIR`), never overwritten by updates:

| File | Purpose |
|------|---------|
| `config.yaml` | All credentials and settings |
| `oui.json` | OUI vendor database (~5 MB) |
| `history.db` | Device history, events, syslog DHCP leases |

---

## Container Management

```bash
# Restart service
pct exec <CTID> -- systemctl restart gwless

# Follow logs
pct exec <CTID> -- journalctl -u gwless -f

# Edit config directly
pct exec <CTID> -- nano /opt/gwless/config.yaml

# Inspect history database
pct exec <CTID> -- sqlite3 /opt/gwless/history.db \
  "SELECT * FROM events ORDER BY ts DESC LIMIT 20;"
```

---

## Manual Setup

Gwless runs on any Linux host with Python 3.11+.

```bash
git clone https://github.com/jonaskul/gwless.git
cd gwless
pip install -r requirements.txt
cp config.yaml.example config.yaml   # optional — configure everything from the UI
python3 -m uvicorn backend.main:app --host 0.0.0.0 --port 8080
```

Open `http://<host-ip>:8080`, go to **⚙ Settings**, enter your credentials, and click **Test** before saving.

### Running as a systemd service

```bash
sudo cp gwless.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now gwless
```

> The service file assumes `/opt/gwless` as the working directory. Adjust `WorkingDirectory` and `ExecStart` if you cloned elsewhere.

---

## Stack

| Layer | Technology |
|-------|-----------|
| Backend | Python 3 · FastAPI · uvicorn · pysnmp · requests · xmltodict · SQLite |
| Frontend | Single-file HTML — vanilla JS, no build step |
| Fonts | Inter + JetBrains Mono |
| Container | Debian 13 LXC on Proxmox VE |

---

*Built with [Claude Code](https://claude.ai/code)*
