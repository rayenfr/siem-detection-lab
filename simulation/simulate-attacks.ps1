<#
  SIEM Detection Lab - benign attack simulation (runs as a normal user, no admin needed).

  Every step is harmless and confined to THIS computer. It only reproduces the telemetry
  that real attacker behaviour leaves behind, so the Splunk detections have something to catch.

    Step  ATT&CK       What happens                                         Detection
    1     T1087/T1082  Burst of recon commands (whoami, net, systeminfo...)  D08
    2     T1059.001    PowerShell with -EncodedCommand (prints a message)     D06
    3     T1059.001    Script block with a download cradle to 127.0.0.1:9     D07
                       (nothing listens there) + base64 decode
    4     T1053.005    schtasks /create of a task that never runs, then delete D09
    5     T1547.001    HKCU Run value pointing to notepad.exe, then delete     D10
    6     T1110.001    8 wrong passwords for local test account "labuser"     D01
          T1110        ... then the right one                                 D03
    7     T1110.003    1 wrong password each for 4 non-existent accounts      D02
    8     T1110        11 more wrong passwords -> labuser locked 10 min       D04

  Usage:  powershell -ExecutionPolicy Bypass -File simulation\simulate-attacks.ps1 [-Steps 1,2,3]
#>
param([int[]]$Steps = 1..8)
$ErrorActionPreference = 'Continue'
$Root = Split-Path -Parent $PSScriptRoot
$Log  = Join-Path $PSScriptRoot 'last-run.log'
"=== simulation started $(Get-Date -Format o) on $env:COMPUTERNAME ===" | Set-Content $Log
function Step($n, $text) { $m = "[$(Get-Date -Format HH:mm:ss)] step $n - $text"; Write-Host $m -ForegroundColor Cyan; Add-Content $Log $m }

Add-Type -Namespace Lab -Name Auth -MemberDefinition @'
[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool LogonUser(string user, string domain, string password, int logonType, int provider, out IntPtr token);
[DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
'@
function Try-Logon([string]$user, [string]$password) {
    $tok = [IntPtr]::Zero
    $ok = [Lab.Auth]::LogonUser($user, '.', $password, 3, 0, [ref]$tok)   # 3 = network logon
    if ($ok) { [void][Lab.Auth]::CloseHandle($tok) }
    return $ok
}

if (1 -in $Steps) {
    Step 1 'Discovery burst (T1087, T1082, T1016, T1033)'
    $s32 = Join-Path $env:SystemRoot 'System32'   # full paths: avoid look-alike tools (e.g. Git's whoami) on PATH
    & "$s32\whoami.exe" /all | Out-Null; & "$s32\hostname.exe" | Out-Null; & "$s32\net.exe" user | Out-Null
    & "$s32\net.exe" localgroup | Out-Null; & "$s32\systeminfo.exe" | Out-Null; & "$s32\ipconfig.exe" /all | Out-Null
    & "$s32\tasklist.exe" | Out-Null; & "$s32\NETSTAT.EXE" -ano | Out-Null
}
if (2 -in $Steps) {
    Step 2 'Encoded PowerShell command (T1059.001, T1027)'
    $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'SIEM lab: benign encoded command'"))
    & "$PSHOME\powershell.exe" -NoProfile -NonInteractive -EncodedCommand $b64 | Out-Null
}
if (3 -in $Steps) {
    Step 3 'Suspicious script block: download cradle + base64 decode (T1059.001, T1105)'
    $sb = @'
$payload = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('U0lFTSBsYWIgdGVzdA=='))
try { (New-Object Net.WebClient).DownloadString('http://127.0.0.1:9/siem-lab.txt') } catch { 'download failed as expected' }
'@
    & "$PSHOME\powershell.exe" -NoProfile -NonInteractive -Command $sb | Out-Null
}
if (4 -in $Steps) {
    Step 4 'Scheduled task persistence (T1053.005)'
    & "$env:SystemRoot\System32\schtasks.exe" /create /tn 'SIEMLab-Persistence' /tr 'cmd.exe /c echo siem-lab' /sc once /st 23:59 /sd 01/01/2030 /f 2>&1 | Out-Null
    Start-Sleep 2
    & "$env:SystemRoot\System32\schtasks.exe" /delete /tn 'SIEMLab-Persistence' /f 2>&1 | Out-Null
}
if (5 -in $Steps) {
    Step 5 'Registry Run key persistence (T1547.001)'
    $run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    Set-ItemProperty -Path $run -Name 'SIEMLabTest' -Value 'C:\Windows\System32\notepad.exe'
    Start-Sleep 2
    Remove-ItemProperty -Path $run -Name 'SIEMLabTest'
}
$pwFile = Join-Path $Root 'lab-secrets\labuser.txt'
if ((6 -in $Steps -or 8 -in $Steps) -and -not (Test-Path $pwFile)) { Write-Warning 'lab-secrets\labuser.txt missing: run setup first'; $Steps = $Steps | Where-Object { $_ -notin 6, 8 } }
if (6 -in $Steps) {
    Step 6 'Brute force against labuser, then success (T1110.001)'
    $guesses = 'password','123456','Password1','labuser','qwerty','letmein','Welcome1','Winter2026!'
    foreach ($g in $guesses) { [void](Try-Logon 'labuser' $g); Start-Sleep -Milliseconds 400 }
    $ok = Try-Logon 'labuser' (Get-Content $pwFile -Raw)
    Add-Content $Log "  correct password accepted: $ok"
}
if (7 -in $Steps) {
    Step 7 'Password spray over several accounts (T1110.003)'
    foreach ($u in 'admin','backup','svc_sql','helpdesk') { [void](Try-Logon $u 'Spring2026!'); Start-Sleep -Milliseconds 400 }
}
if (8 -in $Steps) {
    Step 8 'Keep guessing until labuser is locked out (T1110) - auto-unlocks after 10 min'
    1..11 | ForEach-Object { [void](Try-Logon 'labuser' "wrong-$_"); Start-Sleep -Milliseconds 300 }
}
"=== simulation finished $(Get-Date -Format o) ===" | Add-Content $Log
Write-Host "Done. Detections run every 5 minutes; check Splunk > SIEM Detection Lab > SOC Overview." -ForegroundColor Green
