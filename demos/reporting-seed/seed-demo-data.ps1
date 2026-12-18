# ──────────────────────────────────────────────────────────────────────────
#  seed-demo-data.ps1 — PowerShell twin of seed-demo-data.sh
#
#  Populate an engagement's encrypted store with a realistic demo dossier
#  (client, plan/timeline, report findings, harvest findings, CTI threat group,
#  threat-actor personas, attack-flow graph, audit trail) so the graph UI's
#  Engagement / Report / Threat Profile / Attack Flow tabs have something to
#  render.
#
#  Unlike docker-live-demo (which seeds a live mesh), this seeds the offline,
#  adiantum-encrypted store DIRECTLY via cmd/seeddemo — no rascal/controller
#  needed to write it. The store key is derived from $env:MESH_PSK, so you MUST
#  later launch the controller with the SAME PSK to read it back.
#
#     .\demos\reporting-seed\seed-demo-data.ps1                       # engagement "demo-nordbruecke"
#     .\demos\reporting-seed\seed-demo-data.ps1 -Engagement my-engmt  # custom name
#     .\demos\reporting-seed\seed-demo-data.ps1 -View                 # seed, then launch the graph UI
#     .\demos\reporting-seed\seed-demo-data.ps1 -SeedOnly             # seed only, no prompt (headless / CI)
#
#  With neither -View nor -SeedOnly on a TTY, the script ASKS whether to also open
#  the graph UI. The store's PSK ("login" key to read it back) is printed.
#
#  Env: $env:MESH_PSK (default: a fixed demo PSK, printed so you can reuse it).
#
#  This is a REAL port (not a bash wrapper): the whole flow is `go run` /
#  `go build`, which behaves identically on Windows.
# ──────────────────────────────────────────────────────────────────────────
[CmdletBinding()]
param(
    [Alias('n')][string]$Engagement = 'demo-nordbruecke',
    [switch]$View,
    [switch]$SeedOnly
)

$ErrorActionPreference = 'Stop'

# No explicit choice and a TTY → ask headless (seed only) vs interactive (open UI).
if (-not $PSBoundParameters.ContainsKey('View') -and -not $SeedOnly -and -not [Console]::IsInputRedirected) {
    Write-Host "▸ After seeding, what next?"
    Write-Host "  1) seed only    — write the store and exit (default)"
    Write-Host "  2) open the UI  — seed, then launch the graph UI to view the dossier"
    $ans = Read-Host '  choice [1]'
    if ($ans -match '^(2|v|view)$') { $View = $true }
}

# Repo root = two levels up from this script (demos/reporting-seed/).
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $Root

if (-not $env:MESH_PSK) { $env:MESH_PSK = 'demo-engagement-psk-2026' }  # fixed demo default; override by setting $env:MESH_PSK

Write-Host "▶ seeding demo dossier into engagement '$Engagement'"
Write-Host "  MESH_PSK = $($env:MESH_PSK)   (the store key is derived from this — reuse it to view)"
Write-Host ""

# The store package needs the default (non-'nosqlite') build; `go run` uses it.
go run ./cmd/seeddemo -engagement $Engagement
if ($LASTEXITCODE -ne 0) { throw "seeddemo failed (exit $LASTEXITCODE)" }

if ($View) {
    Write-Host ""
    Write-Host "▶ launching the graph UI (Ctrl-C to stop)…"
    Write-Host "  note: the controller needs a local rascal running for the full REPL;"
    Write-Host "        the read-only graph tabs render the seeded store regardless."
    Write-Host ""
    $ctl = Join-Path ([System.IO.Path]::GetTempPath()) 'seeddemo-controller.exe'
    go build -o $ctl ./controller/
    if ($LASTEXITCODE -ne 0) { throw "controller build failed (exit $LASTEXITCODE)" }
    & $ctl --graph -engagement $Engagement
} else {
    Write-Host ""
    Write-Host "next: view it with the SAME PSK —"
    Write-Host "  `$env:MESH_PSK='$($env:MESH_PSK)'; go run ./controller --graph -engagement $Engagement"
    Write-Host "  (or re-run this script with -View)"
}
