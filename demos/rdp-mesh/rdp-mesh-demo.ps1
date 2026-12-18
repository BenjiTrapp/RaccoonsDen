# ──────────────────────────────────────────────────────────────────────────
#  rdp-mesh-demo.ps1 — thin wrapper around rdp-mesh-demo.sh
#
#  WHY A WRAPPER, NOT A NATIVE PORT (honest note):
#  rdp-mesh-demo.sh orchestrates two Docker networks, three containers, an Xvfb
#  desktop, xrdp + x11vnc, and a mesh forward driven through the controller's
#  REPL — all Linux-container specific. A native PowerShell reimplementation
#  could not be tested from the reference host (darwin/arm64), and this project
#  does not ship untested "native" PowerShell. On Windows we therefore run the
#  SAME bash script through WSL or Git-Bash; Docker Desktop is shared, so the
#  containers come up identically and the console is reachable at
#  http://127.0.0.1:$PORT in your Windows browser.
#
#  A Windows operator has one genuine advantage here: mstsc.exe. `forward` opens
#  a plain local listener, so instead of the in-browser viewer you can point
#  Windows' own RDP client at it and get full NLA, clipboard and drive
#  redirection — see the README's note and `forward -h`.
#
#  Requires ONE of: WSL (wsl.exe) — recommended — or Git-Bash (bash.exe),
#  plus a working Docker Desktop.
#
#  Usage:
#     .\demos\rdp-mesh\rdp-mesh-demo.ps1 [start|smoke|status|urls|stop]
#
#  Env overrides are read by the bash script; set them the PowerShell way and
#  they forward:
#     $env:PORT = '8669'
#     .\demos\rdp-mesh\rdp-mesh-demo.ps1 start
# ──────────────────────────────────────────────────────────────────────────
[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Args
)

$ErrorActionPreference = 'Stop'
$ScriptDir = $PSScriptRoot
$Sh = Join-Path $ScriptDir 'rdp-mesh-demo.sh'

$forwardEnv = @('DOCKER', 'NET_OPS', 'NET_SEG', 'IMAGE_REPO', 'ARCH', 'PORT',
                'RDP_USER', 'RDP_PASS', 'GEOMETRY', 'MORPH_PUB', 'MORPH_PRIV') |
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
Then re-run:   .\demos\rdp-mesh\rdp-mesh-demo.ps1 $($Args -join ' ')
"@
exit 1
