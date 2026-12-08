"""Single source of truth for the lab detections.

Generates:
  splunk-app/siem_lab/default/savedsearches.conf   (scheduled alerts)
  detections/DETECTIONS.md                         (human-readable catalogue)

Run:  python detections/detections.py
"""
import pathlib
import textwrap

DETECTIONS = [
    dict(id="D01", name="Brute force - repeated failed logons on one account", technique="T1110.001",
         tactic="Credential Access", severity="high", simulated=True,
         why="5+ failed logons (4625) against the same account inside 10 minutes.",
         spl=r'''index=wineventlog EventCode=4625
| eval user=lower(TargetUserName)
| stats count as failures values(LogonType) as logon_types values(SubStatus) as sub_status values(ProcessName) as caller min(_time) as first_seen max(_time) as last_seen by ComputerName user
| where failures>=5'''),
    dict(id="D02", name="Password spray - one source, many accounts", technique="T1110.003",
         tactic="Credential Access", severity="high", simulated=True,
         why="Failed logons for 3+ different accounts from the same source process or IP in 10 minutes.",
         spl=r'''index=wineventlog EventCode=4625
| eval user=lower(TargetUserName), source_id=coalesce(src_ip, ProcessName, WorkstationName)
| stats dc(user) as accounts values(user) as targeted_accounts count as failures by ComputerName source_id
| where accounts>=3'''),
    dict(id="D03", name="Brute force followed by successful logon", technique="T1110",
         tactic="Credential Access", severity="critical", simulated=True,
         why="An account with 5+ failures and then a successful logon (4624): the guess worked.",
         spl=r'''index=wineventlog (EventCode=4625 OR (EventCode=4624 LogonType IN (2,3,7,10,11)))
| eval user=lower(TargetUserName)
| where NOT like(user, "%$")
| eval fail_time=if(EventCode=4625,_time,null()), ok_time=if(EventCode=4624,_time,null())
| stats count(fail_time) as failures count(ok_time) as successes min(fail_time) as first_failure max(ok_time) as last_success by ComputerName user
| where failures>=5 AND successes>=1 AND last_success>first_failure'''),
    dict(id="D04", name="Account locked out", technique="T1110",
         tactic="Credential Access", severity="medium", simulated=True,
         why="Windows locked an account (4740) after too many bad passwords.",
         spl=r'''index=wineventlog EventCode=4740
| stats count values(SubjectUserName) as reported_by latest(_time) as last_seen by ComputerName TargetUserName'''),
    dict(id="D05", name="Local account created or added to a group", technique="T1136.001",
         tactic="Persistence", severity="medium", simulated=True,
         why="New local user (4720) or a member added to a local security group (4732), e.g. Administrators.",
         spl=r'''index=wineventlog EventCode IN (4720, 4732)
| eval action=if(EventCode=4720, "user created: ".TargetUserName, "added ".coalesce(if(MemberName="-", null(), MemberName), MemberSid)." to group ".TargetUserName)
| table _time ComputerName SubjectUserName action EventCode'''),
    dict(id="D06", name="Encoded PowerShell command line", technique="T1059.001",
         tactic="Execution", severity="high", simulated=True,
         why="powershell/pwsh started with -enc / -EncodedCommand and a base64 blob (also T1027, obfuscation). Tuned: an approved admin tool on this host (Claude Code) legitimately launches encoded commands, so its parent path is excluded.",
         spl=r'''index=sysmon EventCode=1 (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| regex CommandLine="(?i)\s[-/]e(c|n|nc|nco|ncod|ncode|ncoded|ncodedc\w*)?\s+[A-Za-z0-9+/=]{16,}"
| search NOT ParentImage="*\\claude-code\\*" ``` tuning: known admin tool on this host launches encoded commands ```
| table _time ComputerName User ParentImage Image CommandLine'''),
    dict(id="D07", name="Suspicious PowerShell script block", technique="T1059.001",
         tactic="Execution", severity="high", simulated=True,
         why="Script Block Logging (4104) shows 2+ offensive keywords (download cradle, base64 decode, reflection, AMSI tampering).",
         spl=r'''index=powershell EventCode=4104
| eval sb=lower(ScriptBlockText)
| eval hits=mvappend(if(like(sb,"%net.webclient%"),"Net.WebClient",null()), if(like(sb,"%downloadstring%") OR like(sb,"%downloadfile%"),"Download*",null()), if(like(sb,"%frombase64string%"),"FromBase64String",null()), if(like(sb,"%invoke-expression%") OR match(sb,"(^|[^a-z])iex[ (]"),"IEX",null()), if(like(sb,"%reflection.assembly%"),"Reflection.Assembly",null()), if(like(sb,"%virtualalloc%"),"VirtualAlloc",null()), if(like(sb,"%amsiutils%"),"AmsiUtils",null()), if(like(sb,"%-bxor%"),"-bxor",null()))
| eval score=mvcount(hits)
| where score>=2
| eval script_excerpt=substr(ScriptBlockText,1,300)
| table _time ComputerName UserSid Path score hits script_excerpt'''),
    dict(id="D08", name="Discovery burst - many recon tools in 5 minutes", technique="T1087.001",
         tactic="Discovery", severity="medium", simulated=True,
         why="4+ different recon binaries (whoami, net, systeminfo, ipconfig, ...) run by one user within 5 minutes (also T1082, T1016, T1033, T1069).",
         spl=r'''index=sysmon EventCode=1 (Image="*\\whoami.exe" OR Image="*\\net.exe" OR Image="*\\net1.exe" OR Image="*\\systeminfo.exe" OR Image="*\\ipconfig.exe" OR Image="*\\nltest.exe" OR Image="*\\quser.exe" OR Image="*\\tasklist.exe" OR Image="*\\netstat.exe" OR Image="*\\arp.exe" OR Image="*\\route.exe" OR Image="*\\hostname.exe")
| bin _time span=5m
| stats dc(process_name) as distinct_tools values(process_name) as tools values(cmdline) as commands by _time ComputerName User
| where distinct_tools>=4'''),
    dict(id="D09", name="Scheduled task created from the command line", technique="T1053.005",
         tactic="Persistence", severity="medium", simulated=True,
         why="schtasks.exe /create (Sysmon 1) or a task registration (Security 4698).",
         spl=r'''(index=sysmon EventCode=1 Image="*\\schtasks.exe" CommandLine="*/create*") OR (index=wineventlog EventCode=4698)
| eval detail=coalesce(CommandLine, "task registered: ".TaskName), who=coalesce(User, SubjectUserName)
| table _time ComputerName who EventCode detail'''),
    dict(id="D10", name="Registry Run key persistence", technique="T1547.001",
         tactic="Persistence", severity="high", simulated=True,
         why="A value was written under ...\\CurrentVersion\\Run or RunOnce (Sysmon 13).",
         spl=r'''index=sysmon EventCode=13 TargetObject="*\\CurrentVersion\\Run*"
| table _time ComputerName User Image TargetObject Details'''),
    dict(id="D11", name="LSASS memory access", technique="T1003.001",
         tactic="Credential Access", severity="critical", simulated=False,
         why="A process opened lsass.exe with memory-read rights (Sysmon 10, custom rule added to the config). Not simulated: real credential dumping is out of scope.",
         spl=r'''index=sysmon EventCode=10 TargetImage="*\\lsass.exe"
| search NOT SourceImage IN ("*\\MsMpEng.exe", "*\\wininit.exe", "*\\csrss.exe", "*\\svchost.exe", "*\\lsm.exe", "*\\MsSense.exe", "*\\Sysmon64.exe")
| table _time ComputerName SourceImage GrantedAccess CallTrace'''),
    dict(id="D12", name="Security or System log cleared", technique="T1070.001",
         tactic="Defense Evasion", severity="critical", simulated=False,
         why="Audit log cleared (Security 1102 / System 104). Not simulated: clearing real logs destroys evidence.",
         spl=r'''index=wineventlog EventCode IN (1102, 104)
| table _time ComputerName Channel SubjectUserName'''),
    dict(id="D13", name="New service installed", technique="T1543.003",
         tactic="Persistence", severity="medium", simulated=False,
         why="A service was installed (System 7045), common for persistence and remote-execution tools.",
         spl=r'''index=wineventlog EventCode=7045
| table _time ComputerName ServiceName ImagePath ServiceType StartType AccountName'''),
]

ROOT = pathlib.Path(__file__).resolve().parent.parent
SEV = {"low": 2, "medium": 3, "high": 4, "critical": 5}


def tagged(d):
    return d["spl"] + (f'\n| eval detection_id="{d["id"]}", detection="{d["name"]}", '
                       f'mitre_technique="{d["technique"]}", mitre_tactic="{d["tactic"]}", severity="{d["severity"]}"')


def write_conf():
    out = ["# Generated by detections/detections.py - edit there, not here.\n"]
    for d in DETECTIONS:
        body = tagged(d).replace("\n", " \\\n")
        out.append(textwrap.dedent("""\
            [LAB - {id} {name}]
            description = {why} MITRE ATT&CK {technique} ({tactic}).
            search = {body}
            dispatch.earliest_time = -10m@m
            dispatch.latest_time = now
            enableSched = 1
            cron_schedule = */5 * * * *
            schedule_window = auto
            is_visible = 1
            alert_type = number of events
            alert_comparator = greater than
            alert_threshold = 0
            alert.track = 1
            alert.severity = {sev}
            alert.digest_mode = 1
            alert.suppress = 1
            alert.suppress.period = 15m
            action.summary_index = 1
            action.summary_index._name = lab_alerts
            request.ui_dispatch_app = siem_lab
            request.ui_dispatch_view = search
            """).format(body=body, sev=SEV[d["severity"]], **d))
    path = ROOT / "splunk-app/siem_lab/default/savedsearches.conf"
    path.write_text("\n".join(out), encoding="utf-8")


def write_md():
    L = ["# Detection catalogue", "",
         "Generated from `detections/detections.py`. Each detection is a scheduled Splunk alert that runs every "
         "5 minutes over the last 10 minutes, appears under *Triggered Alerts*, and writes its result rows to the "
         "`lab_alerts` summary index (used by the SOC dashboard).", "",
         "| ID | Detection | ATT&CK | Tactic | Severity | Simulated in lab |", "|---|---|---|---|---|---|"]
    for d in DETECTIONS:
        url = "https://attack.mitre.org/techniques/" + d["technique"].replace(".", "/") + "/"
        L.append(f"| {d['id']} | {d['name']} | [{d['technique']}]({url}) | {d['tactic']} | {d['severity']} | "
                 f"{'yes' if d['simulated'] else 'no'} |")
    for d in DETECTIONS:
        L += ["", f"## {d['id']} - {d['name']}", "",
              f"**ATT&CK:** {d['technique']} ({d['tactic']}) | **Severity:** {d['severity']}", "",
              d["why"], "", "```spl", d["spl"], "```"]
    (ROOT / "detections/DETECTIONS.md").write_text("\n".join(L) + "\n", encoding="utf-8")


if __name__ == "__main__":
    write_conf()
    write_md()
    print(f"{len(DETECTIONS)} detections written")
