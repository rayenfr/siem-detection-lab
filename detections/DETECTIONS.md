# Detection catalogue

Generated from `detections/detections.py`. Each detection is a scheduled Splunk alert that runs every 5 minutes over the last 10 minutes, appears under *Triggered Alerts*, and writes its result rows to the `lab_alerts` summary index (used by the SOC dashboard).

| ID | Detection | ATT&CK | Tactic | Severity | Simulated in lab |
|---|---|---|---|---|---|
| D01 | Brute force - repeated failed logons on one account | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Credential Access | high | yes |
| D02 | Password spray - one source, many accounts | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Credential Access | high | yes |
| D03 | Brute force followed by successful logon | [T1110](https://attack.mitre.org/techniques/T1110/) | Credential Access | critical | yes |
| D04 | Account locked out | [T1110](https://attack.mitre.org/techniques/T1110/) | Credential Access | medium | yes |
| D05 | Local account created or added to a group | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Persistence | medium | yes |
| D06 | Encoded PowerShell command line | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Execution | high | yes |
| D07 | Suspicious PowerShell script block | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Execution | high | yes |
| D08 | Discovery burst - many recon tools in 5 minutes | [T1087.001](https://attack.mitre.org/techniques/T1087/001/) | Discovery | medium | yes |
| D09 | Scheduled task created from the command line | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Persistence | medium | yes |
| D10 | Registry Run key persistence | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Persistence | high | yes |
| D11 | LSASS memory access | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | Credential Access | critical | no |
| D12 | Security or System log cleared | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) | Defense Evasion | critical | no |
| D13 | New service installed | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | Persistence | medium | no |

## D01 - Brute force - repeated failed logons on one account

**ATT&CK:** T1110.001 (Credential Access) | **Severity:** high

5+ failed logons (4625) against the same account inside 10 minutes.

```spl
index=wineventlog EventCode=4625
| eval user=lower(TargetUserName)
| stats count as failures values(LogonType) as logon_types values(SubStatus) as sub_status values(ProcessName) as caller min(_time) as first_seen max(_time) as last_seen by ComputerName user
| where failures>=5
```

## D02 - Password spray - one source, many accounts

**ATT&CK:** T1110.003 (Credential Access) | **Severity:** high

Failed logons for 3+ different accounts from the same source process or IP in 10 minutes.

```spl
index=wineventlog EventCode=4625
| eval user=lower(TargetUserName), source_id=coalesce(src_ip, ProcessName, WorkstationName)
| stats dc(user) as accounts values(user) as targeted_accounts count as failures by ComputerName source_id
| where accounts>=3
```

## D03 - Brute force followed by successful logon

**ATT&CK:** T1110 (Credential Access) | **Severity:** critical

An account with 5+ failures and then a successful logon (4624): the guess worked.

```spl
index=wineventlog (EventCode=4625 OR (EventCode=4624 LogonType IN (2,3,7,10,11)))
| eval user=lower(TargetUserName)
| where NOT like(user, "%$")
| eval fail_time=if(EventCode=4625,_time,null()), ok_time=if(EventCode=4624,_time,null())
| stats count(fail_time) as failures count(ok_time) as successes min(fail_time) as first_failure max(ok_time) as last_success by ComputerName user
| where failures>=5 AND successes>=1 AND last_success>first_failure
```

## D04 - Account locked out

**ATT&CK:** T1110 (Credential Access) | **Severity:** medium

Windows locked an account (4740) after too many bad passwords.

```spl
index=wineventlog EventCode=4740
| stats count values(SubjectUserName) as reported_by latest(_time) as last_seen by ComputerName TargetUserName
```

## D05 - Local account created or added to a group

**ATT&CK:** T1136.001 (Persistence) | **Severity:** medium

New local user (4720) or a member added to a local security group (4732), e.g. Administrators.

```spl
index=wineventlog EventCode IN (4720, 4732)
| eval action=if(EventCode=4720, "user created: ".TargetUserName, "added ".coalesce(if(MemberName="-", null(), MemberName), MemberSid)." to group ".TargetUserName)
| table _time ComputerName SubjectUserName action EventCode
```

## D06 - Encoded PowerShell command line

**ATT&CK:** T1059.001 (Execution) | **Severity:** high

powershell/pwsh started with -enc / -EncodedCommand and a base64 blob (also T1027, obfuscation). Tuned: an approved admin tool on this host (Claude Code) legitimately launches encoded commands, so its parent path is excluded.

```spl
index=sysmon EventCode=1 (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| regex CommandLine="(?i)\s[-/]e(c|n|nc|nco|ncod|ncode|ncoded|ncodedc\w*)?\s+[A-Za-z0-9+/=]{16,}"
| search NOT ParentImage="*\\claude-code\\*" ``` tuning: known admin tool on this host launches encoded commands ```
| table _time ComputerName User ParentImage Image CommandLine
```

## D07 - Suspicious PowerShell script block

**ATT&CK:** T1059.001 (Execution) | **Severity:** high

Script Block Logging (4104) shows 2+ offensive keywords (download cradle, base64 decode, reflection, AMSI tampering).

```spl
index=powershell EventCode=4104
| eval sb=lower(ScriptBlockText)
| eval hits=mvappend(if(like(sb,"%net.webclient%"),"Net.WebClient",null()), if(like(sb,"%downloadstring%") OR like(sb,"%downloadfile%"),"Download*",null()), if(like(sb,"%frombase64string%"),"FromBase64String",null()), if(like(sb,"%invoke-expression%") OR match(sb,"(^|[^a-z])iex[ (]"),"IEX",null()), if(like(sb,"%reflection.assembly%"),"Reflection.Assembly",null()), if(like(sb,"%virtualalloc%"),"VirtualAlloc",null()), if(like(sb,"%amsiutils%"),"AmsiUtils",null()), if(like(sb,"%-bxor%"),"-bxor",null()))
| eval score=mvcount(hits)
| where score>=2
| eval script_excerpt=substr(ScriptBlockText,1,300)
| table _time ComputerName UserSid Path score hits script_excerpt
```

## D08 - Discovery burst - many recon tools in 5 minutes

**ATT&CK:** T1087.001 (Discovery) | **Severity:** medium

4+ different recon binaries (whoami, net, systeminfo, ipconfig, ...) run by one user within 5 minutes (also T1082, T1016, T1033, T1069).

```spl
index=sysmon EventCode=1 (Image="*\\whoami.exe" OR Image="*\\net.exe" OR Image="*\\net1.exe" OR Image="*\\systeminfo.exe" OR Image="*\\ipconfig.exe" OR Image="*\\nltest.exe" OR Image="*\\quser.exe" OR Image="*\\tasklist.exe" OR Image="*\\netstat.exe" OR Image="*\\arp.exe" OR Image="*\\route.exe" OR Image="*\\hostname.exe")
| bin _time span=5m
| stats dc(process_name) as distinct_tools values(process_name) as tools values(cmdline) as commands by _time ComputerName User
| where distinct_tools>=4
```

## D09 - Scheduled task created from the command line

**ATT&CK:** T1053.005 (Persistence) | **Severity:** medium

schtasks.exe /create (Sysmon 1) or a task registration (Security 4698).

```spl
(index=sysmon EventCode=1 Image="*\\schtasks.exe" CommandLine="*/create*") OR (index=wineventlog EventCode=4698)
| eval detail=coalesce(CommandLine, "task registered: ".TaskName), who=coalesce(User, SubjectUserName)
| table _time ComputerName who EventCode detail
```

## D10 - Registry Run key persistence

**ATT&CK:** T1547.001 (Persistence) | **Severity:** high

A value was written under ...\CurrentVersion\Run or RunOnce (Sysmon 13).

```spl
index=sysmon EventCode=13 TargetObject="*\\CurrentVersion\\Run*"
| table _time ComputerName User Image TargetObject Details
```

## D11 - LSASS memory access

**ATT&CK:** T1003.001 (Credential Access) | **Severity:** critical

A process opened lsass.exe with memory-read rights (Sysmon 10, custom rule added to the config). Not simulated: real credential dumping is out of scope.

```spl
index=sysmon EventCode=10 TargetImage="*\\lsass.exe"
| search NOT SourceImage IN ("*\\MsMpEng.exe", "*\\wininit.exe", "*\\csrss.exe", "*\\svchost.exe", "*\\lsm.exe", "*\\MsSense.exe", "*\\Sysmon64.exe")
| table _time ComputerName SourceImage GrantedAccess CallTrace
```

## D12 - Security or System log cleared

**ATT&CK:** T1070.001 (Defense Evasion) | **Severity:** critical

Audit log cleared (Security 1102 / System 104). Not simulated: clearing real logs destroys evidence.

```spl
index=wineventlog EventCode IN (1102, 104)
| table _time ComputerName Channel SubjectUserName
```

## D13 - New service installed

**ATT&CK:** T1543.003 (Persistence) | **Severity:** medium

A service was installed (System 7045), common for persistence and remote-execution tools.

```spl
index=wineventlog EventCode=7045
| table _time ComputerName ServiceName ImagePath ServiceType StartType AccountName
```
