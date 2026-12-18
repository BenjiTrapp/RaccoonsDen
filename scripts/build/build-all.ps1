# Build all binaries for the current platform
param(
    [string]$OS = "windows",
    [string]$Arch = "amd64"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root

Write-Host ""
Write-Host "  +================================================+" -ForegroundColor DarkGray
Write-Host "  |  " -NoNewline -ForegroundColor DarkGray
Write-Host "RACCOON'S DEN" -NoNewline -ForegroundColor Cyan
Write-Host "  -  " -NoNewline -ForegroundColor DarkGray
Write-Host "Build All" -NoNewline -ForegroundColor White
Write-Host "                 |" -ForegroundColor DarkGray
Write-Host "  +================================================+" -ForegroundColor DarkGray
Write-Host ""
Write-Host "  Target: $OS/$Arch" -ForegroundColor DarkGray
Write-Host ""

$env:CGO_ENABLED = "0"
$env:GOOS = $OS
$env:GOARCH = $Arch

$ext = if ($OS -eq "windows") { ".exe" } else { "" }
$outDir = "bin\$OS"

if (-not (Test-Path $outDir)) { New-Item -ItemType Directory $outDir -Force | Out-Null }

$targets = @(
    @{ Name = "rascal";     Path = "./rascal/" },
    @{ Name = "controller"; Path = "./controller/" },
    @{ Name = "demo";        Path = "./cmd/demo/" }
)

foreach ($t in $targets) {
    $out = "$outDir\$($t.Name)$ext"
    Write-Host "  Building $($t.Name)..." -NoNewline -ForegroundColor DarkGray
    go build -trimpath -ldflags="-s -w" -o $out $t.Path
    if ($LASTEXITCODE -ne 0) {
        Write-Host " [x]" -ForegroundColor Red
        exit 1
    }
    $size = [math]::Round((Get-Item $out).Length / 1MB, 1)
    Write-Host " [ok] " -NoNewline -ForegroundColor Green
    Write-Host "($size MB)" -ForegroundColor DarkGray
}

$env:GOOS = ""
$env:GOARCH = ""
$env:CGO_ENABLED = ""

Write-Host ""
Write-Host "  All binaries in $outDir\" -ForegroundColor Green
Write-Host ""
