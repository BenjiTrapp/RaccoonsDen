param(
    [int]$Port = 4001,
    [switch]$Relay,
    [string]$OS = "windows",
    [string]$Arch = "amd64",
    [switch]$NoDoh,
    [switch]$NoTls
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root

Write-Host ""
Write-Host "  +================================================+" -ForegroundColor DarkGray
Write-Host "  |  " -NoNewline -ForegroundColor DarkGray
Write-Host "RACCOON'S DEN" -NoNewline -ForegroundColor Cyan
Write-Host "  -  " -NoNewline -ForegroundColor DarkGray
Write-Host "Rascal" -NoNewline -ForegroundColor Yellow
Write-Host "                     |" -ForegroundColor DarkGray
Write-Host "  +================================================+" -ForegroundColor DarkGray
Write-Host ""

$env:GOOS = $OS
$env:GOARCH = $Arch
Write-Host "  Building rascal ($OS/$Arch)..." -ForegroundColor DarkGray

# Optional operator pubkey baking (fail-closed signing) — mirrors start-agent.sh.
$ldflags = "-s -w"
if ($env:RD_OPERATOR_PUBKEY) {
    $ldflags += " -X internal/sync-mesh/pkg/signing.publicKeyB64=$env:RD_OPERATOR_PUBKEY"
}
go build -trimpath -ldflags="$ldflags" -o bin\rascal.exe ./rascal/
$env:GOOS = ""
$env:GOARCH = ""

if ($LASTEXITCODE -ne 0) {
    Write-Host "  [x] Build failed" -ForegroundColor Red
    exit 1
}
Write-Host "  [ok] Build complete" -ForegroundColor Green
Write-Host ""

$rascalArgs = @("--port", "$Port")
if ($Relay) { $rascalArgs += "--relay" }
if ($NoDoh) { $rascalArgs += "--doh"; $rascalArgs += "" }
if ($NoTls) { $rascalArgs += "--tls-mimic"; $rascalArgs += "" }

Write-Host "  Port       $Port" -ForegroundColor Cyan
Write-Host "  Relay      $($Relay.IsPresent)" -ForegroundColor Cyan
if (-not $NoTls) {
    Write-Host "  TLS Mimic  www.google.com " -NoNewline -ForegroundColor Cyan
    Write-Host "(default)" -ForegroundColor DarkGray
} else {
    Write-Host "  TLS Mimic  disabled" -ForegroundColor Yellow
}
if (-not $NoDoh) {
    Write-Host "  DoH        cloudflare-dns.com " -NoNewline -ForegroundColor Cyan
    Write-Host "(default)" -ForegroundColor DarkGray
} else {
    Write-Host "  DoH        disabled" -ForegroundColor Yellow
}
if ($env:MESH_PSK) {
    Write-Host "  PSK        " -NoNewline -ForegroundColor Cyan
    Write-Host "set via `$MESH_PSK" -ForegroundColor Green
} else {
    Write-Host "  PSK        " -NoNewline -ForegroundColor Cyan
    Write-Host "not set " -NoNewline -ForegroundColor Yellow
    Write-Host '($env:MESH_PSK to enable)' -ForegroundColor DarkGray
}
Write-Host ""

& "$Root\bin\rascal.exe" @rascalArgs
