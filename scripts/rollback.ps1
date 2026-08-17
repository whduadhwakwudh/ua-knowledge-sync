#Requires -Version 5.1
<#
  rollback.ps1 - stop the knowledge API service bound to local port 8790.

  Finds the process listening on port 8790 (State Listen) and, ONLY after
  verifying that its command line (Win32_Process CommandLine) contains
  'ua-knowledge-sync', stops exactly that PID. Any other owner - or an
  unreadable command line - is refused with a generic error (fail closed).
  With -RemoveTask, the scheduled task 'UA Knowledge API' is deleted
  afterwards.

  ISOLATION BOUNDARY: this script never touches DSH-owned infrastructure
  (its gateway and web ports, tunnel processes or remote-gateway
  configuration). Output is sanitized: only the service name, numeric pid and
  port are printed - never command lines, paths or tokens.

  Exit code 0 = clean, 1 = refused or failed.
#>

[CmdletBinding()]
param(
    [switch]$RemoveTask
)

$ErrorActionPreference = 'Stop'
$script:failed = $false

$ListenPort = 8790
$TaskName = 'UA Knowledge API'

# ---------------------------------------------------------------------------
# 1) Find the process owning the local service port.
# ---------------------------------------------------------------------------
$listener = Get-NetTCPConnection -LocalPort $ListenPort -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1

if ($null -eq $listener) {
    Write-Output "[INFO] No process is listening on port $ListenPort; nothing to stop."
}
else {
    $ownerPid = $listener.OwningProcess

    # 2) Fail-closed containment: only stop a process whose command line
    #    identifies it as this service.
    $procInfo = Get-CimInstance Win32_Process -Filter "ProcessId = $ownerPid"
    if ($null -eq $procInfo -or [string]::IsNullOrEmpty($procInfo.CommandLine) -or $procInfo.CommandLine -notlike '*ua-knowledge-sync*') {
        Write-Output '[FAIL] Refusing to stop the process on port 8790: its command line does not identify the knowledge-sync service.'
        $script:failed = $true
    }
    else {
        Write-Output "[PASS] Port $ListenPort is owned by the knowledge-sync service (pid $ownerPid)."

        # 3) Stop ONLY that pid.
        Stop-Process -Id $ownerPid
        Start-Sleep -Milliseconds 300
        $stillRunning = Get-Process -Id $ownerPid -ErrorAction SilentlyContinue
        if ($null -eq $stillRunning) {
            Write-Output "[PASS] Knowledge API process stopped (pid $ownerPid)."
        }
        else {
            Write-Output "[FAIL] Failed to stop the knowledge-sync service process (pid $ownerPid)."
            $script:failed = $true
        }
    }
}

# 4) Optionally remove the scheduled task as well.
if ($RemoveTask) {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        Write-Output "[INFO] No scheduled task named '$TaskName' exists; nothing to remove."
    }
    else {
        & schtasks.exe /Delete /TN "UA Knowledge API" /F 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Output "[PASS] Scheduled task '$TaskName' removed."
        }
        else {
            Write-Output "[FAIL] Failed to remove scheduled task '$TaskName'."
            $script:failed = $true
        }
    }
}

if ($script:failed) {
    Write-Output '[FAIL] rollback: one or more steps failed.'
    exit 1
}
Write-Output '[PASS] rollback: complete.'
exit 0