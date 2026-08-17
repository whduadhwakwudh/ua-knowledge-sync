#Requires -Version 5.1
<#
  uninstall-autostart.ps1 - remove the per-user scheduled task that
  auto-starts the knowledge API ('UA Knowledge API').

  Deletes EXACTLY this one task. No other scheduled task, process or
  configuration is touched. If the task does not exist, a message is printed
  and the script exits 0.

  ISOLATION BOUNDARY: DSH-owned resources (ports 8787 / 3080, cloudflared
  tunnels, remote-gateway processes and config) are never accessed by this
  script; it only manages the single task named 'UA Knowledge API'.

  Exit code 0 = clean (task deleted or absent), 1 = deletion failed.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$TaskName = 'UA Knowledge API'

$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($null -eq $existing) {
    Write-Output "No scheduled task named '$TaskName' exists; nothing to do."
    exit 0
}

& schtasks.exe /Delete /TN "UA Knowledge API" /F 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Output "[FAIL] Failed to delete scheduled task '$TaskName'."
    exit 1
}

$gone = (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) -eq $null
if ($gone) {
    Write-Output "[PASS] Scheduled task '$TaskName' deleted."
    exit 0
}
Write-Output "[FAIL] Scheduled task '$TaskName' still exists after deletion."
exit 1