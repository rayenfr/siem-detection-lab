# SIEM Detection Lab: Splunk + Sysmon on Windows 11

A home SOC lab built on a single Windows 11 host. Endpoint telemetry (Sysmon, Windows Security
auditing, PowerShell Script Block Logging) flows into **Splunk Enterprise 10.6**, where
**13 MITRE ATT&CK-mapped detections** run every 5 minutes, raise alerts, and feed a SOC dashboard.
A benign attack simulation reproduces brute force, password spraying, PowerShell abuse, discovery
and persistence techniques, and **all 10 simulated detections fire**.

![SOC overview dashboard](docs/screenshots/01-soc-overview.png)

## Architecture

```
 Windows 11 host
 ┌───────────────────────────────────────────────────────────────────────────┐
 │  Sysmon (SwiftOnSecurity config + custom LSASS rule) ─┐                   │
 │  Security log (auditpol: logon, lockout, accounts,    ├─► Splunk 10.6     │
 │     groups, scheduled tasks, process creation)        │   WinEventLog     │
 │  PowerShell/Operational (Script Block Logging 4104) ──┘   inputs (XML)    │
 │                                                            │              │
 │                         indexes: sysmon / wineventlog / powershell        │
 │                                                            │              │
 │        siem_lab app: field extractions, 13 scheduled detections ─► alerts │
 │                      + summary index lab_alerts ─► SOC Overview dashboard │
 └───────────────────────────────────────────────────────────────────────────┘
```

## What is in the repo

| Path | What it is |
|---|---|
| `setup/00-elevated-setup.ps1` | One-shot admin setup: Sysmon, audit policy, Script Block Logging, Splunk silent install, test account |
| `setup/sysmon/sysmonconfig.xml` | SwiftOnSecurity config (CC BY 4.0) + an added ProcessAccess rule for LSASS (T1003.001) |
| `splunk-app/siem_lab/` | Splunk app: inputs, indexes, field extractions, event-name lookup, saved searches, dashboard |
| `detections/detections.py` | Single source of truth for detections; generates `savedsearches.conf` and [`DETECTIONS.md`](detections/DETECTIONS.md) |
| `simulation/simulate-attacks.ps1` | Benign, local-only attack simulation (no admin needed) |
| `tools/splunk_search.py` | Runs SPL over the Splunk REST API (used to validate detections) |
| `setup/99-uninstall.ps1` | Removes everything the lab installed |

## Detections

| ID | Detection | ATT&CK | Simulated | Fired |
|---|---|---|---|---|
| D01 | Brute force: 5+ failed logons on one account | T1110.001 | yes | ✅ |
| D02 | Password spray: one source, 3+ accounts | T1110.003 | yes | ✅ |
| D03 | Brute force **followed by a successful logon** | T1110 | yes | ✅ |
| D04 | Account locked out (4740) | T1110 | yes | ✅ |
| D05 | Local account created / added to a group | T1136.001 | yes (setup) | ✅ |
| D06 | Encoded PowerShell command line | T1059.001, T1027 | yes | ✅ |
| D07 | Suspicious script block (download cradle, base64, reflection, AMSI) | T1059.001 | yes | ✅ |
| D08 | Discovery burst: 4+ recon tools in 5 min | T1087, T1082, T1016 | yes | ✅ |
| D09 | Scheduled task created from the command line | T1053.005 | yes | ✅ |
| D10 | Registry Run key persistence | T1547.001 | yes | ✅ |
| D11 | LSASS memory access | T1003.001 | no (out of scope) | - |
| D12 | Security/System log cleared | T1070.001 | no (destroys evidence) | - |
| D13 | New service installed | T1543.003 | no | - |

Full SPL for every rule is in [`detections/DETECTIONS.md`](detections/DETECTIONS.md). Example, D03:

```spl
index=wineventlog (EventCode=4625 OR (EventCode=4624 LogonType IN (2,3,7,10,11)))
| eval user=lower(TargetUserName)
| where NOT like(user, "%$")
| eval fail_time=if(EventCode=4625,_time,null()), ok_time=if(EventCode=4624,_time,null())
| stats count(fail_time) as failures count(ok_time) as successes min(fail_time) as first_failure max(ok_time) as last_success by ComputerName user
| where failures>=5 AND successes>=1 AND last_success>first_failure
```

Each detection is a scheduled alert (`*/5 * * * *` over the last 10 minutes, 15-minute suppression),
appears under **Triggered Alerts**, and writes its result rows, tagged with `detection_id`,
`mitre_technique`, `mitre_tactic` and `severity`, to the `lab_alerts` summary index that drives the dashboard.

## Attack simulation

`simulation/simulate-attacks.ps1` runs as a normal user and only touches this machine:

| Step | Technique | What it does |
|---|---|---|
| 1 | T1087 / T1082 / T1016 | whoami, net, systeminfo, ipconfig, tasklist, netstat in a burst |
| 2 | T1059.001 / T1027 | `powershell -EncodedCommand` that prints a message |
| 3 | T1059.001 / T1105 | script block with `Net.WebClient.DownloadString('http://127.0.0.1:9/...')` (nothing listens) + `FromBase64String` |
| 4 | T1053.005 | `schtasks /create` of a task that never runs, then deletes it |
| 5 | T1547.001 | HKCU Run value pointing to notepad.exe, then removes it |
| 6 | T1110.001 / T1110 | 8 wrong passwords for local test account `labuser`, then the right one |
| 7 | T1110.003 | one wrong password each for 4 non-existent accounts |
| 8 | T1110 | 11 more wrong passwords: Windows locks `labuser` for 10 minutes |

## Results

Brute force against `labuser`: 8 failures, a success (D03, critical), more failures, then the lockout (D04):

![Brute force timeline](docs/screenshots/03-bruteforce-then-success.png)

Encoded PowerShell caught by Sysmon process creation (D06) and the decoded script block caught by Event 4104 (D07):

![Encoded PowerShell](docs/screenshots/04-encoded-powershell.png)
![Script block 4104](docs/screenshots/05-scriptblock-4104.png)

Detections recorded in the `lab_alerts` index, and the 13 scheduled alerts:

![Detections fired](docs/screenshots/02-detections-fired.png)
![Scheduled alerts](docs/screenshots/07-scheduled-alerts.png)

## Tuning and troubleshooting notes

Real problems hit while building the lab, and how they were solved:

- **False positive, D06.** Right after deployment D06 fired on legitimate activity: an approved admin
  automation tool on this host (Claude Code) launches PowerShell with `-EncodedCommand`. The parent process
  path was added as a documented exclusion, and D06 then fired only on the simulated attack.
- **Splunk 10 service account.** Splunk 10 installs as the low-privilege virtual account `NT SERVICE\Splunkd`.
  On this host it could not read the event logs (`errorCode=5` on Sysmon, then ingestion silently stopped after a
  restart), even as a member of **Event Log Readers**. The service runs as LocalSystem, the classic setup for a host
  collecting its own logs. Trade-off: Splunk 10's KV store (PostgreSQL) refuses to run as an administrator, so the
  launcher home page (bookmarks, recent items) shows errors; searches, alerts and dashboards are unaffected. In a real
  deployment a Universal Forwarder collects the logs and the indexer keeps its default account.
- **Sysmon install.** The standalone Sysmon64 install failed on this Insider build with
  `wevtutil.exe returned failure`. The setup retries, then falls back to the Sysmon built into recent Windows 11
  builds, which takes the same XML config.
- **No add-on needed for parsing.** Fields come from the XML-rendered events through a `REPORT` transform
  (`<Data Name='X'>value</Data>` becomes field `X`) plus a lookup that names every Event ID.
- **Small disk.** The host had about 6 GB free, so indexes are size-capped and `minFreeSpace` is lowered to 1 GB.

## Reproduce

**Step-by-step install and uninstall guide (French, click by click): [INSTALLATION.md](INSTALLATION.md).**

1. Unzip `Sysmon.zip` (Sysinternals) into `_downloads/sysmon/` and the Splunk Enterprise MSI into `_downloads/splunk/splunk.msi`.
2. As Administrator: `powershell -ExecutionPolicy Bypass -File setup\00-elevated-setup.ps1`
3. As a normal user: `powershell -ExecutionPolicy Bypass -File simulation\simulate-attacks.ps1`
4. Open http://localhost:8000 → app **SIEM Detection Lab** (password in `lab-secrets\splunk-admin.txt`).
5. After the 60-day Enterprise trial, Splunk can switch to the Free license (note: Free disables scheduled alerts).
6. Remove everything: `setup\99-uninstall.ps1` (as Administrator).

## Resume bullets

- Built a Splunk Enterprise SIEM lab on Windows 11 ingesting Sysmon, Windows Security and PowerShell
  Script Block logs (15k+ events in the first hours); wrote custom XML field extractions with no vendor add-on.
- Engineered 13 MITRE ATT&CK-mapped detections in SPL (brute force, password spray, brute-force-then-success
  correlation, encoded PowerShell, script-block analysis, persistence, discovery), scheduled as alerts
  feeding a SOC dashboard.
- Simulated 8 attack techniques safely on the host and validated that all 10 related detections fired;
  tuned a false positive from legitimate admin tooling and fixed Splunk 10 event-log collection
  (service account permissions, checkpointing).
