#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Build and start the whole VULNLAB stack, then wait until it is healthy.

.DESCRIPTION
  One command to bring up every service (Postgres, Redis, FastAPI backend,
  Nginx edge, desync rig, Node prototype-pollution service). Copies
  .env.example to .env on first run, builds images, waits for the health
  endpoint, prints the lab URLs and optionally opens the dashboard.

.EXAMPLE
  .\start.ps1
  .\start.ps1 -NoBuild -NoBrowser
#>
[CmdletBinding()]
param(
    [switch]$NoBuild,
    [switch]$NoBrowser,
    [int]$TimeoutSeconds = 240
)

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

function Write-Step($message) { Write-Host "==> $message" -ForegroundColor Cyan }
function Write-Ok($message)   { Write-Host "    $message" -ForegroundColor Green }
function Write-Warn($message) { Write-Host "    $message" -ForegroundColor Yellow }

Write-Step 'Checking Docker'
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'Docker is not installed or not on PATH. Install Docker Desktop, then retry.'
}
docker info *> $null
if ($LASTEXITCODE -ne 0) {
    throw 'The Docker daemon is not running. Start Docker Desktop, then retry.'
}
docker compose version *> $null
if ($LASTEXITCODE -ne 0) {
    throw 'Docker Compose v2 is required (the `docker compose` plugin).'
}
Write-Ok 'Docker is ready'

if (-not (Test-Path -LiteralPath '.env')) {
    Copy-Item -LiteralPath '.env.example' -Destination '.env'
    Write-Ok 'Created .env from .env.example'
}

Write-Step 'Building and starting the stack'
$upArgs = @('compose', 'up', '-d')
if (-not $NoBuild) { $upArgs += '--build' }
$previous = $ErrorActionPreference
$ErrorActionPreference = 'SilentlyContinue'
$upOutput = & docker @upArgs 2>&1
$upCode = $LASTEXITCODE
$ErrorActionPreference = $previous
$upOutput | ForEach-Object { Write-Host $_ }
if ($upCode -ne 0) { throw 'docker compose up failed (see output above).' }

Write-Step 'Waiting for http://127.0.0.1:8080/healthz'
$healthUrl = 'http://127.0.0.1:8080/healthz'
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
$ready = $false
while ((Get-Date) -lt $deadline) {
    try {
        $response = Invoke-WebRequest -Uri $healthUrl -UseBasicParsing -TimeoutSec 3
        if ($response.StatusCode -eq 200) { $ready = $true; break }
    } catch { }
    Start-Sleep -Seconds 2
}

if (-not $ready) {
    Write-Warn 'The stack did not become healthy in time. Recent logs:'
    & docker compose ps
    & docker compose logs --tail 80
    throw "Timed out after ${TimeoutSeconds}s waiting for $healthUrl"
}

Write-Host ''
Write-Ok 'VULNLAB is up.'
Write-Host ''
Write-Host '  Entry points' -ForegroundColor White
Write-Host '  ---------------------------------------------------------------'
Write-Host '  Dashboard       http://127.0.0.1:8080/ui/'
Write-Host '  Landing page    http://127.0.0.1:8080/'
Write-Host '  OpenAPI / docs  http://127.0.0.1:8080/docs'
Write-Host '  Lab catalogue   http://127.0.0.1:8080/api/labs'
Write-Host '  Desync rig      http://127.0.0.1:9000  (smuggling)'
Write-Host '                  http://127.0.0.1:9010  (cache)'
Write-Host '  Prototype poll. http://127.0.0.1:9020  (Node)'
Write-Host ''
Write-Host '  Stop:   .\stop.ps1        Logs: docker compose logs -f'
Write-Host '  Verify: .\verify.ps1'
Write-Host ''

if (-not $NoBrowser) {
    try { Start-Process 'http://127.0.0.1:8080/ui/' } catch { }
}
exit 0
