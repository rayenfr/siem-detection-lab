<#
  SIEM Detection Lab - remove everything the setup added (run as Administrator).
  Keeps the project folder itself (scripts, docs, screenshots).
#>
$ErrorActionPreference = 'Continue'
$Root = Split-Path -Parent $PSScriptRoot

Write-Host 'Removing Splunk Enterprise...' -ForegroundColor Cyan
$app = "C:\Program Files\Splunk\etc\apps\siem_lab"
if (Test-Path $app) { (Get-Item $app).Delete() }   # removes the junction only, not the repo folder
$prod = Get-CimInstance Win32_Product -Filter "Name LIKE 'Splunk Enterprise%'" -ErrorAction SilentlyContinue
if ($prod) { Start-Process msiexec.exe -ArgumentList '/x', $prod.IdentifyingNumber, '/quiet', '/norestart' -Wait }

Write-Host 'Removing Sysmon...' -ForegroundColor Cyan
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { & 'C:\ProgramData\SIEMLab\Sysmon64.exe' -u force }
if (Get-Service Sysmon -ErrorAction SilentlyContinue) { & "$env:SystemRoot\System32\sysmon.exe" -u force }   # built-in Windows Sysmon
Remove-Item 'C:\ProgramData\SIEMLab' -Recurse -Force -ErrorAction SilentlyContinue

Write-Host 'Removing test account labuser...' -ForegroundColor Cyan
Remove-LocalUser -Name labuser -ErrorAction SilentlyContinue

Write-Host 'Restoring audit policy and PowerShell logging defaults...' -ForegroundColor Cyan
foreach ($g in '{0CCE9217-69AE-11D9-BED3-505054503030}','{0CCE9227-69AE-11D9-BED3-505054503030}','{0CCE922B-69AE-11D9-BED3-505054503030}','{0CCE9237-69AE-11D9-BED3-505054503030}') {
    auditpol /set /subcategory:"$g" /success:disable /failure:disable | Out-Null
}
Remove-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Recurse -ErrorAction SilentlyContinue
Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue
Remove-Item (Join-Path $Root 'lab-secrets') -Recurse -ErrorAction SilentlyContinue
Write-Host 'Done.' -ForegroundColor Green
