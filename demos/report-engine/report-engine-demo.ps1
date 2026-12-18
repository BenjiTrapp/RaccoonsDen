# ──────────────────────────────────────────────────────────────────────────
#  report-engine-demo.ps1 — thin wrapper around report-engine-demo.sh
#
#  WHY A WRAPPER, NOT A NATIVE PORT (honest note):
#  the bash script's work is 90% capture orchestration — a headless Chrome on a
#  CDP port, `uishot` and `uifilm` driving the card through -js steps, and a
#  controller whose graph port must be read back out of its log. A native
#  PowerShell reimplementation could not be tested from the reference host
#  (darwin/arm64), and this project does not ship untested "native" PowerShell.
#  On Windows we therefore run the SAME bash script through WSL or Git-Bash.
#
#  The parts that are NOT Linux-specific run fine natively if you prefer: the
#  seeder and the engine itself are plain `go run` / `go build`, so
#
#      $env:MESH_PSK = "demo-engagement-psk-2026"
#      go run ./cmd/seeddemo -engagement demo-nordbruecke
#      go run ./controller --graph -engagement demo-nordbruecke
#
#  gets you the console and the Report Writer card on Windows with no WSL at
#  all. What the wrapper adds is the automated capture.
#
#  Requires ONE of: WSL (wsl.exe) — recommended — or Git-Bash (bash.exe).
#
#  Usage:
#     .\demos\report-engine\report-engine-demo.ps1 [start|shots|prose|pages|facts|status|stop]
# ──────────────────────────────────────────────────────────────────────────

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('start', 'shots', 'prose', 'pages', 'facts', 'status', 'stop', 'help')]
    [string]$Action = 'start'
)

$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$relScript = 'demos/report-engine/report-engine-demo.sh'

function Convert-ToWslPath([string]$winPath) {
    # C:\src\raccoons-den → /mnt/c/src/raccoons-den
    $p = $winPath -replace '\\', '/'
    if ($p -match '^([A-Za-z]):(.*)$') {
        return "/mnt/$($Matches[1].ToLower())$($Matches[2])"
    }
    return $p
}

# Pass the environment the bash script reads, so a PowerShell operator can
# override it the PowerShell way ($env:MESH_PSK = '…') and have it take effect.
$envPrefix = ''
foreach ($name in @('MESH_PSK', 'ENGAGEMENT', 'CDP_PORT', 'CHROME')) {
    $val = [Environment]::GetEnvironmentVariable($name)
    if ($val) { $envPrefix += "$name='$val' " }
}

$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if ($wsl) {
    Write-Host "▸ running through WSL" -ForegroundColor Cyan
    $wslRoot = Convert-ToWslPath $repoRoot
    & wsl.exe -- bash -lc "cd '$wslRoot' && $envPrefix./$relScript $Action"
    exit $LASTEXITCODE
}

$bash = Get-Command bash.exe -ErrorAction SilentlyContinue
if ($bash) {
    Write-Host "▸ running through Git-Bash" -ForegroundColor Cyan
    Write-Host "  note: the capture needs a Chrome reachable on the CDP port;" -ForegroundColor DarkGray
    Write-Host "        set \$env:CHROME to your chrome.exe if it is not found." -ForegroundColor DarkGray
    Push-Location $repoRoot
    try {
        & bash.exe -lc "$envPrefix./$relScript $Action"
        exit $LASTEXITCODE
    }
    finally { Pop-Location }
}

Write-Host "✗ neither wsl.exe nor bash.exe found." -ForegroundColor Red
Write-Host ""
Write-Host "  Install WSL (recommended) or Git for Windows, or run the engine" -ForegroundColor Yellow
Write-Host "  natively without the automated capture:" -ForegroundColor Yellow
Write-Host ""
Write-Host '      $env:MESH_PSK = "demo-engagement-psk-2026"' -ForegroundColor Gray
Write-Host '      go run ./cmd/seeddemo -engagement demo-nordbruecke' -ForegroundColor Gray
Write-Host '      go run ./controller --graph -engagement demo-nordbruecke' -ForegroundColor Gray
Write-Host ''
Write-Host '  then: Engagement ▾ → 📄 Report Writer' -ForegroundColor Gray
exit 1
