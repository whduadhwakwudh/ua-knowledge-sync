#Requires -Version 5.1
<#
  dsh-regression.ps1 - read-only DSH no-regression guard for ua-knowledge-sync.

  Verifies that the DeepSeek Harness gateway is healthy both locally and via
  its public origin, and that the dsh-gateway cloudflared tunnel has at least
  one live connector. Run it BEFORE and AFTER touching this repository.

  READ-ONLY: this script never starts or stops processes, never writes
  configuration, never changes scheduled tasks and never restarts the tunnel.
  It only reads status. Exit code 0 = all checks passed, 1 = any check failed.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$script:failed = $false

# 公开仓库不含真实域名：从 <repo-root>/.env 读取 UA_DSH_ORIGIN（生产部署时
# 填入真实公网域名），缺省用示例占位。测试断言依赖默认占位值。
function Get-DotEnvValue([string]$key) {
    $envFile = Join-Path (Split-Path $PSScriptRoot -Parent) '.env'
    if (Test-Path $envFile) {
        foreach ($line in Get-Content $envFile) {
            if ($line -match "^$([regex]::Escape($key))=(.+)$") { return $Matches[1].Trim() }
        }
    }
    return $null
}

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
        Write-Output "[FAIL] $Name (check threw an error)"
        $script:failed = $true
    }
}

# Check 1: local DSH gateway health endpoint answers HTTP 200.
Test-Check -Name 'local DSH gateway health (http://127.0.0.1:8787/_gateway/health)' -Body {
    (Invoke-WebRequest 'http://127.0.0.1:8787/_gateway/health' -UseBasicParsing -TimeoutSec 10).StatusCode -eq 200
}

# Check 2: the public DSH gateway origin answers HTTP 200 to its login page.
$dshOrigin = Get-DotEnvValue 'UA_DSH_ORIGIN'
if (-not $dshOrigin) { $dshOrigin = 'https://dsh.example.com' }
Test-Check -Name "public DSH gateway origin ($dshOrigin/_gateway/login)" -Body {
    $code = (& curl.exe -sS --max-time 25 -o NUL -w '%{http_code}' "$dshOrigin/_gateway/login?next=%2F")
    $code -eq '200'
}

# Check 3: the dsh-gateway cloudflared tunnel has at least one live connector.
# `$null.Count` is 0 in PowerShell 3+, so a missing tunnel or an empty
# connections array fails the check (fail-closed, never a false PASS).
Test-Check -Name 'dsh-gateway cloudflared tunnel connectors >= 1' -Body {
    # Windows PowerShell 5.1 promotes native stderr to ErrorRecord objects when
    # ErrorActionPreference is Stop. cloudflared writes its harmless upgrade
    # notice to stderr, so capture its JSON with Continue and verify the native
    # exit code explicitly before restoring the fail-closed global preference.
    $previousErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $tunnelJson = & 'D:\remote-gateway\bin\cloudflared.exe' tunnel list --output json 2>$null
        $cloudflaredExitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }

    if ($cloudflaredExitCode -ne 0) { return $false }
    $tunnel = $tunnelJson | ConvertFrom-Json | Where-Object { $_.name -eq 'dsh-gateway' }
    $tunnel.connections.Count -ge 1
}

if ($script:failed) {
    Write-Output '[FAIL] DSH regression guard: one or more checks failed.'
    exit 1
}
Write-Output '[PASS] DSH regression guard: all checks passed.'
exit 0
