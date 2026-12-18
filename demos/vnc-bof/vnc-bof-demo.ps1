# ──────────────────────────────────────────────────────────────────────────
#  vnc-bof-demo.ps1 — thin wrapper around vnc-bof-demo.sh
#
#  WHY A WRAPPER, NOT A NATIVE PORT (honest note):
#  vnc-bof-demo.sh is ~340 lines of Docker + cgo cross-compilation (zig / GNU
#  cross-gcc) + Xvfb headless-X orchestration — all Linux-container specific.
#  The in-memory ELF VNC BOF loader is `linux && cgo`, so the whole demo only
#  makes sense against Linux containers. A native PowerShell reimplementation
#  could not be tested from the reference host (darwin/arm64), and this project
#  does not ship untested "native" PowerShell. On Windows we therefore run the
#  SAME bash script through WSL or Git-Bash; Docker Desktop is shared, so the
#  operator + Xvfb target containers come up identically and the graph UI is
#  reachable at http://127.0.0.1:$PORT in your Windows browser.
#
#  Requires ONE of: WSL (wsl.exe) — recommended — or Git-Bash (bash.exe),
#  plus a working Docker Desktop.
#
#  Usage:
#     .\demos\vnc-bof\vnc-bof-demo.ps1 [start|stop|status]
#
#  Env overrides are read by the bash script (DOCKER, ARCH, PORT, VNC_GEOMETRY,
#  CC, MORPH_PUB/MORPH_PRIV); set them the PowerShell way and they forward:
#     $env:ARCH = 'arm64'
#     .\demos\vnc-bof\vnc-bof-demo.ps1 start
# ──────────────────────────────────────────────────────────────────────────
[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Args
)

$ErrorActionPreference = 'Stop'
$ScriptDir = $PSScriptRoot
$Sh = Join-Path $ScriptDir 'vnc-bof-demo.sh'

$forwardEnv = @('DOCKER', 'NETWORK', 'IMAGE_REPO', 'ARCH', 'PORT', 'VNC_GEOMETRY', 'CC', 'MORPH_PUB', 'MORPH_PRIV') |
    Where-Object { Test-Path "env:$_" } |
    ForEach-Object { "$_=$([System.Environment]::GetEnvironmentVariable($_))" }

function Invoke-ViaWsl {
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
  • WSL:        wsl --install
  • Git-Bash:   https://git-scm.com/download/win
Then re-run:   .\demos\vnc-bof\vnc-bof-demo.ps1 $($Args -join ' ')
"@
exit 1
