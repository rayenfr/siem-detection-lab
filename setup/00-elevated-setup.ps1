<#
  SIEM Detection Lab - one-time elevated setup (run as Administrator, once).

  What it does, in order:
    1. Installs Sysmon 15 with the SwiftOnSecurity config (accepts the Sysinternals EULA).
    2. Turns on Windows audit policies used by the detections (logon, lockout, account
       management, group management, scheduled tasks, process creation + command line).
    3. Turns on PowerShell Script Block Logging (event 4104).
    4. Installs Splunk Enterprise (60-day trial license, accepts the Splunk license) silently,
       links the lab's Splunk app into it, and starts Splunk.
    5. Creates a local, NON-admin test account "labuser" used only as a brute-force target.

  Generated passwords go to ..\lab-secrets\ (git-ignored). Nothing leaves this computer.
  Undo everything with setup\99-uninstall.ps1.
#>
$ErrorActionPreference = 'Stop'
$Root     = Split-Path -Parent $PSScriptRoot
$Dl       = Join-Path $Root '_downloads'
$Secrets  = Join-Path $Root 'lab-secrets'
Start-Transcript -Path (Join-Path $PSScriptRoot 'setup.log') -Append | Out-Null
Remove-Item (Join-Path $PSScriptRoot 'setup.failed'),(Join-Path $PSScriptRoot 'setup.done') -ErrorAction SilentlyContinue
try {

function New-LabPassword([int]$len = 20) {
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789-_'.ToCharArray()
    $bytes = New-Object byte[] $len
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
}
function Invoke-Native { $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; try { & $args[0] @($args | Select-Object -Skip 1) 2>&1 | ForEach-Object { "$_" } | Out-Host } finally { $ErrorActionPreference = $old } }
New-Item -ItemType Directory -Force $Secrets | Out-Null

# ---------------------------------------------------------------- 1. Sysmon
Write-Host "[1/5] Sysmon" -ForegroundColor Cyan
$srcExe = Join-Path $Dl 'sysmon\Sysmon64.exe'
if (-not (Test-Path $srcExe)) { throw "Sysmon64.exe not found: unzip Sysmon.zip into $Dl\sysmon (see INSTALLATION.md)" }
if ((Get-AuthenticodeSignature $srcExe).Status -ne 'Valid') { throw 'Sysmon64.exe signature is not valid' }
# Install from a path without spaces: on some builds the first install fails with
# "wevtutil.exe returned failure / Event manifest installation failed"; a forced uninstall + retry fixes it.
$sysDir = 'C:\ProgramData\SIEMLab'; New-Item -ItemType Directory -Force $sysDir | Out-Null
Copy-Item $srcExe $sysDir -Force; Copy-Item (Join-Path $PSScriptRoot 'sysmon\sysmonconfig.xml') $sysDir -Force
$sysmonExe = Join-Path $sysDir 'Sysmon64.exe'; $sysmonCfg = Join-Path $sysDir 'sysmonconfig.xml'
function Test-Sysmon { [bool](Get-Service Sysmon64, Sysmon -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running') -and [bool](Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue) }
if (Test-Sysmon) { Invoke-Native $sysmonExe -c $sysmonCfg }
for ($i = 1; $i -le 3 -and -not (Test-Sysmon); $i++) {
    Write-Host "  install attempt $i"
    Invoke-Native $sysmonExe -u force; Start-Sleep 3
    Invoke-Native $sysmonExe -accepteula -i $sysmonCfg; Start-Sleep 5
}
if (-not (Test-Sysmon)) {
    Write-Host '  standalone Sysmon failed, trying the built-in Windows Sysmon feature' -ForegroundColor Yellow
    Invoke-Native $sysmonExe -u force
    try { Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart -All | Out-Host } catch { Write-Host "  built-in feature not available: $_" }
    $builtin = Get-Command sysmon.exe -ErrorAction SilentlyContinue
    if ($builtin) { Invoke-Native $builtin.Source -accepteula -i $sysmonCfg }
}
Write-Host "  Sysmon running: $(Test-Sysmon)"
Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=(Get-Date).AddMinutes(-10)} -MaxEvents 30 -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'sysmon|wevt|manifest' } | Format-List TimeCreated, Id, ProviderName, Message | Out-Host

# ---------------------------------------------------------------- 2. Audit policy (GUIDs = language independent)
Write-Host "[2/5] Audit policy" -ForegroundColor Cyan
$sub = @{
    'Logon'                     = '{0CCE9215-69AE-11D9-BED3-505054503030}'
    'Special Logon'             = '{0CCE921B-69AE-11D9-BED3-505054503030}'
    'Account Lockout'           = '{0CCE9217-69AE-11D9-BED3-505054503030}'
    'User Account Management'   = '{0CCE9235-69AE-11D9-BED3-505054503030}'
    'Security Group Management' = '{0CCE9237-69AE-11D9-BED3-505054503030}'
    'Other Object Access'       = '{0CCE9227-69AE-11D9-BED3-505054503030}'
    'Process Creation'          = '{0CCE922B-69AE-11D9-BED3-505054503030}'
}
foreach ($k in $sub.Keys) { Invoke-Native auditpol /set "/subcategory:$($sub[$k])" /success:enable /failure:enable; Write-Host "  audit on: $k" }
New-Item -Force 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' | Out-Null
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' ProcessCreationIncludeCmdLine_Enabled 1 -Type DWord

# ---------------------------------------------------------------- 3. PowerShell Script Block Logging
Write-Host "[3/5] PowerShell Script Block Logging" -ForegroundColor Cyan
New-Item -Force 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' | Out-Null
Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' EnableScriptBlockLogging 1 -Type DWord

# ---------------------------------------------------------------- 4. Splunk Enterprise
Write-Host "[4/5] Splunk Enterprise" -ForegroundColor Cyan
$msi = Join-Path $Dl 'splunk\splunk.msi'
if (-not (Test-Path $msi)) { throw "Splunk installer not found: save the Splunk Enterprise .msi as $msi (see INSTALLATION.md)" }
# Any Splunk Enterprise version works: check the installer is genuinely signed by Splunk instead of pinning one hash
$sig = Get-AuthenticodeSignature $msi
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Splunk') { throw "Splunk MSI signature is not valid ($($sig.Status))" }
$SplunkHome = 'C:\Program Files\Splunk'
if (-not (Test-Path "$SplunkHome\bin\splunk.exe")) {
    $spw = New-LabPassword 20
    Set-Content -Path (Join-Path $Secrets 'splunk-admin.txt') -Value $spw -NoNewline
    $msiArgs = @('/i', "`"$msi`"", 'AGREETOLICENSE=Yes', 'SPLUNKUSERNAME=admin', "SPLUNKPASSWORD=$spw",
              'LAUNCHSPLUNK=0', 'SERVICESTARTTYPE=auto', '/quiet', '/norestart', '/L*v', "`"$PSScriptRoot\splunk-msi.log`"")
    $p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Splunk MSI failed with exit code $($p.ExitCode) (see setup\splunk-msi.log)" }
}
# Splunk 10 installs as the virtual account NT SERVICE\Splunkd. On this lab host that account could not read the
# event logs (Sysmon errorCode=5, and ingestion stopped after a restart) even as a member of Event Log Readers,
# so the service runs as LocalSystem. Trade-off: Splunk's KV store (PostgreSQL) refuses to run as an admin account,
# so the launcher home page (bookmarks, recent items) shows errors. Searches, alerts and dashboards are not affected.
Invoke-Native sc.exe config Splunkd 'obj=' LocalSystem
# Link the lab app (lives in this repo) into Splunk so it can be edited without admin rights
$appLink = "$SplunkHome\etc\apps\siem_lab"
if (-not (Test-Path $appLink)) { New-Item -ItemType Junction -Path $appLink -Target (Join-Path $Root 'splunk-app\siem_lab') | Out-Null }
# Disk on this PC is small: let Splunk keep indexing down to 1 GB free (default stops at 5 GB)
$srv = "$SplunkHome\etc\system\local\server.conf"
if (-not (Select-String -Path $srv -Pattern 'minFreeSpace' -Quiet -ErrorAction SilentlyContinue)) {
    Add-Content $srv "`r`n[diskUsage]`r`nminFreeSpace = 1000`r`n"
}
$svc = Get-Service -Name 'Splunkd' -ErrorAction SilentlyContinue
if (-not $svc) { throw 'Splunkd service not found after install' }
if ($svc.Status -eq 'Running') { Restart-Service Splunkd } else { Start-Service Splunkd }
Start-Sleep 45   # let Splunk open the event logs before the test account is created


# ---------------------------------------------------------------- 5. Test account (created after Splunk runs, so detection D05 sees it) (standard user, brute-force target)
Write-Host "[5/5] Test account labuser" -ForegroundColor Cyan
if (-not (Get-LocalUser -Name labuser -ErrorAction SilentlyContinue)) {
    $pw = New-LabPassword 16
    New-LocalUser -Name labuser -Password (ConvertTo-SecureString $pw -AsPlainText -Force) `
        -Description 'SIEM lab brute-force target (no admin rights)' -PasswordNeverExpires -UserMayNotChangePassword | Out-Null
    try { Add-LocalGroupMember -SID "S-1-5-32-545" -Member labuser } catch { Write-Host "  (group add skipped: $_)" }   # BUILTIN\Users
    Set-Content -Path (Join-Path $Secrets 'labuser.txt') -Value $pw -NoNewline
}

Write-Host "`nDone. Splunk: http://localhost:8000 (user admin, password in lab-secrets\splunk-admin.txt)" -ForegroundColor Green
Set-Content -Path (Join-Path $PSScriptRoot 'setup.done') -Value (Get-Date -Format o)
} catch {
    Write-Host "SETUP FAILED: $_" -ForegroundColor Red
    Set-Content -Path (Join-Path $PSScriptRoot 'setup.failed') -Value "$_`n$($_.ScriptStackTrace)"
    Read-Host 'Press Enter to close'
} finally { Stop-Transcript | Out-Null }
