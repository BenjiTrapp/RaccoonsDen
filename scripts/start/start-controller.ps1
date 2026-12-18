param(
    [string]$Key,
    [string]$KeyFile
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root

Write-Host ""
Write-Host "  +================================================+" -ForegroundColor DarkGray
Write-Host "  |  " -NoNewline -ForegroundColor DarkGray
Write-Host "RACCOON'S DEN" -NoNewline -ForegroundColor Cyan
Write-Host "  -  " -NoNewline -ForegroundColor DarkGray
Write-Host "Controller" -NoNewline -ForegroundColor Magenta
Write-Host "                |" -ForegroundColor DarkGray
Write-Host "  +================================================+" -ForegroundColor DarkGray
Write-Host ""
Write-Host "  Building controller..." -ForegroundColor DarkGray

$ld = "-s -w"
if ($env:RD_OPERATOR_PUBKEY) {
    $ld += " -X internal/sync-mesh/pkg/signing.publicKeyB64=$($env:RD_OPERATOR_PUBKEY)"
}
go build -trimpath -ldflags="$ld" -o bin\controller.exe ./controller/
if ($LASTEXITCODE -ne 0) {
    Write-Host "  [x] Build failed" -ForegroundColor Red
    exit 1
}
Write-Host "  [ok] Build complete" -ForegroundColor Green
Write-Host ""

# The operator private key goes through $APP_SYNC_KEY, never on argv (visible in
# process listings). -Key is accepted for convenience but is forwarded via env.
$ctrlArgs = @()
if ($Key) {
    $env:APP_SYNC_KEY = $Key
    Write-Host "  Key    provided (via APP_SYNC_KEY env, not argv)" -ForegroundColor Cyan
}
if ($KeyFile) {
    $ctrlArgs += "--key-file"
    $ctrlArgs += $KeyFile
    Write-Host "  Key    from $KeyFile" -ForegroundColor Cyan
}
Write-Host "  Audit  " -NoNewline -ForegroundColor Cyan
Write-Host "audit.jsonl " -NoNewline
Write-Host "(--audit `"`" to disable)" -ForegroundColor DarkGray
Write-Host ""

& "$Root\bin\controller.exe" @ctrlArgs
