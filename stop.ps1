param(
    [switch]$Volumes
)

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

if ($Volumes) {
    Write-Host '==> Stopping VULNLAB and deleting lab data (Postgres volume)' -ForegroundColor Yellow
    docker compose down --volumes --remove-orphans
} else {
    Write-Host '==> Stopping VULNLAB (data volume is kept)' -ForegroundColor Cyan
    docker compose down --remove-orphans
}

if ($LASTEXITCODE -ne 0) { throw 'docker compose down failed.' }
Write-Host 'Stopped.' -ForegroundColor Green
