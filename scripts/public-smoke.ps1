#Requires -Version 5.1
<#
  public-smoke.ps1 - read-only end-to-end smoke test for the public knowledge
  API origin (default https://kb-api.example.com).

  Runs the DSH no-regression guard FIRST (scripts/dsh-regression.ps1), then
  verifies against the configured API base URL:

    1. unauthenticated GET /v1/manifest              -> HTTP 401
    2. GET /v1/manifest with an invalid bearer token -> HTTP 401
    3. GET /v1/health                                -> HTTP 200, body exactly {"ok":true}
    4. GET /v1/manifest with the real device token   -> HTTP 200, schemaVersion 1

  The device token is read EXCLUSIVELY from the environment variable
  UA_DEVICE_TOKEN. It is never accepted as a command-line parameter, never
  written to disk and never printed. Output is limited to the manifest
  revision prefix (first 12 chars), entry counts and elapsed milliseconds -
  never tokens, paths or entry contents.

  Exit code 0 = all checks passed, 1 = any check failed.
#>

[CmdletBinding()]
param(
    # 默认从 <repo-root>/.env 的 UA_API_ORIGIN 读取生产公网域名；缺省用示例占位。
    [string]$ApiBaseUrl = ''
)

$ErrorActionPreference = 'Stop'
$script:failed = $false
$script:checkDetail = ''

if (-not $ApiBaseUrl) {
    $envFile = Join-Path (Split-Path $PSScriptRoot -Parent) '.env'
    if (Test-Path $envFile) {
        foreach ($line in Get-Content $envFile) {
            if ($line -match '^UA_API_ORIGIN=(.+)$') { $ApiBaseUrl = $Matches[1].Trim(); break }
        }
    }
}
if (-not $ApiBaseUrl) { $ApiBaseUrl = 'https://kb-api.example.com' }

# ---------------------------------------------------------------------------
# Check 0: DSH no-regression guard FIRST. The guard is read-only; the actual
# DSH status checks (local gateway health, public origin, tunnel connectors)
# live inside dsh-regression.ps1 and are only invoked here.
# ---------------------------------------------------------------------------
& (Join-Path $PSScriptRoot 'dsh-regression.ps1')
if ($LASTEXITCODE -ne 0) {
    Write-Output '[FAIL] DSH regression guard failed; aborting public smoke test.'
    exit 1
}
Write-Output '[PASS] DSH regression guard (local + public gateway, tunnel connectors)'

function Test-Check {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Body
    )
    try {
        $ok = & $Body
        if ($ok) {
            $detail = $script:checkDetail
            $script:checkDetail = ''
            if ($detail.Length -gt 0) {
                Write-Output "[PASS] $Name ($detail)"
            }
            else {
                Write-Output "[PASS] $Name"
            }
        }
        else {
            $script:checkDetail = ''
            Write-Output "[FAIL] $Name"
            $script:failed = $true
        }
    }
    catch {
        $script:checkDetail = ''
        Write-Output "[FAIL] $Name (check threw an error)"
        $script:failed = $true
    }
}

$base = $ApiBaseUrl.TrimEnd('/')

# Check 1: an unauthenticated manifest request must be rejected with 401.
Test-Check -Name 'unauthenticated /v1/manifest -> 401' -Body {
    try {
        $null = Invoke-WebRequest "$base/v1/manifest" -UseBasicParsing -TimeoutSec 15
        $false
    }
    catch {
        $_.Exception.Response.StatusCode.value__ -eq 401
    }
}

# Check 2: a manifest request with an invalid token must also be rejected 401.
Test-Check -Name 'invalid-token /v1/manifest -> 401' -Body {
    try {
        $null = Invoke-WebRequest "$base/v1/manifest" -UseBasicParsing -Headers @{ Authorization = 'Bearer invalid-token-smoke-check' } -TimeoutSec 15
        $false
    }
    catch {
        $_.Exception.Response.StatusCode.value__ -eq 401
    }
}

# Check 3: the public health endpoint answers 200 with exactly {"ok":true}.
Test-Check -Name '/v1/health -> 200 {"ok":true}' -Body {
    $r = Invoke-WebRequest "$base/v1/health" -UseBasicParsing -TimeoutSec 15
    ($r.StatusCode -eq 200) -and ($r.Content.Trim() -eq '{"ok":true}')
}

# Check 4: the authenticated manifest request succeeds. The token comes ONLY
# from the UA_DEVICE_TOKEN environment variable - never a parameter, never
# printed. Success prints just the revision prefix (12 chars), entry counts
# and elapsed ms.
Test-Check -Name 'authenticated /v1/manifest -> 200' -Body {
    $tokenMissing = [string]::IsNullOrWhiteSpace($env:UA_DEVICE_TOKEN)
    if ($tokenMissing) {
        Write-Output '      note: device token is not set - treating as FAIL'
        $false
    }
    else {
        $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $r = Invoke-WebRequest "$base/v1/manifest" -UseBasicParsing -Headers @{ Authorization = "Bearer $env:UA_DEVICE_TOKEN" } -TimeoutSec 30
            $json = $r.Content | ConvertFrom-Json
            $ok = ($r.StatusCode -eq 200) -and ($json.schemaVersion -eq 1) -and ($null -ne $json.entries)
            if ($ok) {
                $stopwatch.Stop()
                $revisionPrefix = if ($json.revision -and $json.revision.Length -ge 12) { $json.revision.Substring(0, 12) } else { '<unknown>' }
                $documents = @($json.entries | Where-Object { $_.kind -eq 'document' }).Count
                $artifacts = @($json.entries | Where-Object { $_.kind -eq 'artifact' }).Count
                $script:checkDetail = "schemaVersion $($json.schemaVersion), revision $revisionPrefix, entries $($json.entries.Count) ($documents documents / $artifacts artifacts), $($stopwatch.ElapsedMilliseconds)ms"
            }
            $ok
        }
        catch {
            $false
        }
    }
}

if ($script:failed) {
    Write-Output '[FAIL] public smoke test: one or more checks failed.'
    exit 1
}
Write-Output '[PASS] public smoke test: all checks passed.'
exit 0
