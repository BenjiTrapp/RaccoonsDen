# ──────────────────────────────────────────────────────────────────────────
#  demo_multiplayer.ps1 — thin wrapper around demo_multiplayer.sh
#
#  WHY A WRAPPER, NOT A NATIVE PORT (honest note):
#  demo_multiplayer.sh is ~500 lines of Docker + buildx + multi-arch +
#  DHT-bootstrap + two-operator keypair orchestration. A hand-written native
#  PowerShell reimplementation could not be tested here (the reference host is
#  darwin/arm64) and this project's rule is: nothing untested ships as "native"
#  PowerShell. So on Windows we run the SAME battle-tested bash script through
#  WSL or Git-Bash — the Docker daemon is shared, so containers come up
#  identically. All args ([start|stop|status|keys]) and env vars pass straight
#  through.
#
#  Requires ONE of:
#     • WSL           (wsl.exe on PATH)              — recommended
#     • Git for Windows / Git-Bash  (bash.exe on PATH)
#  …plus a working Docker (Docker Desktop is fine — WSL & Git-Bash both reach it).
#
#  Usage:
#     .\demos\multi-operator\demo_multiplayer.ps1 [start|stop|status|keys]
#
#  Env overrides are read by the bash script; set them the PowerShell way and
#  they are forwarded, e.g.:
#     $env:SEED_ENGAGEMENT = 'demo-nordbruecke'
#     .\demos\multi-operator\demo_multiplayer.ps1 start
# ──────────────────────────────────────────────────────────────────────────
[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Args
)

$ErrorActionPreference = 'Stop'
$ScriptDir = $PSScriptRoot
$Sh = Join-Path $ScriptDir 'demo_multiplayer.sh'

# Forward the caller's env vars the bash script honours.
$forwardEnv = @('SEED_ENGAGEMENT', 'DOCKER', 'NODES', 'PORT', 'PSK', 'MESH_PSK', 'AMD64_NODES') |
    Where-Object { Test-Path "env:$_" } |
    ForEach-Object { "$_=$([System.Environment]::GetEnvironmentVariable($_))" }

function Invoke-ViaWsl {
    # Translate the Windows path to a WSL path and exec bash there.
    $wslPath = (& wsl.exe wslpath -a "$Sh").Trim()
    $envPrefix = if ($forwardEnv) { ($forwardEnv -join ' ') + ' ' } else { '' }
    $cmd = "$envPrefix bash '$wslPath' $($Args -join ' ')"
    Write-Host "→ WSL: $cmd" -ForegroundColor DarkGray
    & wsl.exe bash -lc $cmd
    exit $LASTEXITCODE
}

function Invoke-ViaGitBash {
    param([string]$BashExe)
    foreach ($kv in $forwardEnv) {
        $k, $v = $kv -split '=', 2
        Set-Item -Path "env:$k" -Value $v
    }
    Write-Host "→ Git-Bash: $BashExe $Sh $($Args -join ' ')" -ForegroundColor DarkGray
    & $BashExe $Sh @Args
    exit $LASTEXITCODE
}

if (Get-Command wsl.exe -ErrorAction SilentlyContinue) {
    Invoke-ViaWsl
}

$bash = Get-Command bash.exe -ErrorAction SilentlyContinue
if ($bash) {
    Invoke-ViaGitBash -BashExe $bash.Source
}

Write-Error @"
No bash runtime found. This demo forwards to the Linux orchestration script.
Install ONE of:
  • WSL:        wsl --install            (then a distro, e.g. Ubuntu)
  • Git-Bash:   https://git-scm.com/download/win   (provides bash.exe)
Then re-run:   .\demos\multi-operator\demo_multiplayer.ps1 $($Args -join ' ')
"@
exit 1
