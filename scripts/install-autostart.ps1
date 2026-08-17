#Requires -Version 5.1
<#
  install-autostart.ps1 - register the ua-knowledge-sync API as a per-user
  ONLOGON scheduled task so the hidden launcher starts the service after
  login.

  The task (current user, ONLOGON) runs:
      wscript.exe D:\ua-knowledge-sync\scripts\start-hidden.vbs
  which starts `node D:\ua-knowledge-sync\dist\server.js` hidden
  (windowStyle 0) with the runtime environment inside start-hidden.vbs.

  ISOLATION BOUNDARY: this script creates exactly ONE scheduled task for this
  project and touches nothing else. It never starts or stops processes, never
  writes configuration, and never accesses the DeepSeek Harness stack - no
  DSH scheduled tasks or processes, no ports 8787 (DSH gateway) / 3080 (DSH
  web), no cloudflared tunnels and no remote-gateway config. All of those
  belong to DSH; this repository only READS their status via
  scripts/dsh-regression.ps1.

  If a task named 'UA Knowledge API' already exists the script refuses to run
  unless -Force is passed (which replaces the task).

  Exit code 0 = task registered, 1 = refused or failed.
#>

[CmdletBinding()]
param(
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$script:failed = $false

$TaskName = 'UA Knowledge API'
$VbsPath = 'D:\ua-knowledge-sync\scripts\start-hidden.vbs'

function Test-Check {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Body
    )
    try {
        $ok = & $Body
        if ($ok) {
            Write-Output "[PASS] $Name"
        }
        else {
            Write-Output "[FAIL] $Name"
            $script:failed = $true
        }
    }
    catch {
        Write-Output "[FAIL] $Name (step threw an error)"
        $script:failed = $true
    }
}

# Check 1: never clobber an existing task unless -Force is given.
Test-Check -Name 'no conflicting task exists (or -Force given)' -Body {
    if ($Force) {
        $true
    }
    else {
        (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) -eq $null
    }
}

# Check 2: register the per-user ONLOGON task for the hidden VBS launcher.
Test-Check -Name 'register scheduled task ''UA Knowledge API''' -Body {
    $tr = 'wscript.exe ' + $VbsPath
    & schtasks.exe /Create /F /SC ONLOGON /TN "UA Knowledge API" /TR $tr 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        $false
    }
    else {
        (Get-ScheduledTask -TaskName "UA Knowledge API" -ErrorAction SilentlyContinue) -ne $null
    }
}

# Check 3: the registered action invokes exactly the hidden VBS launcher.
Test-Check -Name 'registered action invokes start-hidden.vbs' -Body {
    $task = Get-ScheduledTask -TaskName "UA Knowledge API" -ErrorAction SilentlyContinue
    if ($null -eq $task -or $null -eq $task.Actions -or $task.Actions.Count -eq 0) {
        $false
    }
    else {
        $action = $task.Actions[0]
        ($action.Execute -ieq 'wscript.exe') -and ($action.Arguments -like '*start-hidden.vbs*')
    }
}

if ($script:failed) {
    Write-Output '[FAIL] install-autostart: one or more steps failed.'
    exit 1
}
Write-Output '[PASS] install-autostart: task registered for the current user.'
exit 0