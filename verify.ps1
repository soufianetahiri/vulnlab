<#
.SYNOPSIS
  Run every reference solution / regression suite against the running stack.

.DESCRIPTION
  - backend: pytest (registry contract + all exploit integration tests)
  - desync:  self-hosting rig check (request smuggling + cache poisoning/deception)
  - node:    prototype-pollution exploit

  Requires the stack to be up (.\start.ps1). Exits non-zero on the first failure.
#>
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

function Invoke-Suite($name, [string[]]$composeArgs) {
    Write-Host ""
    Write-Host "==> $name" -ForegroundColor Cyan
    # Docker writes progress/logs to stderr. Capture both streams without
    # turning them into PowerShell errors, then replay as normal output.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'SilentlyContinue'
    $output = & docker @composeArgs 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = $previous
    $output | ForEach-Object { Write-Host $_ }
    if ($code -ne 0) {
        Write-Host "FAILED: $name" -ForegroundColor Red
        exit 1
    }
    Write-Host "PASS: $name" -ForegroundColor Green
}

docker compose ps --status running | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Start the stack first: .\start.ps1' }

Invoke-Suite 'backend: registry + exploit integration tests' @(
    'compose', 'exec', '-T', '-e', 'VULNLAB_URL=http://127.0.0.1:8000',
    'backend', 'python', '-m', 'pytest', '-q', '-p', 'no:cacheprovider', 'tests'
)

# The desync rig self-hosts a throwaway copy on its own internal ports, so this
# does not disturb the running service.
Invoke-Suite 'desync: request smuggling + cache labs' @(
    'compose', 'run', '--rm', '--no-deps', '--entrypoint', 'python',
    'desync', 'verify_desync.py'
)

Invoke-Suite 'node: prototype pollution' @(
    'compose', 'exec', '-T', 'protopollution', 'node', 'exploit.js'
)

Write-Host ""
Write-Host 'All reference solutions passed.' -ForegroundColor Green
exit 0
