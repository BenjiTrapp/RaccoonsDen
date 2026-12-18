# ──────────────────────────────────────────────────────────────────────────
#  smb-demo.ps1 — thin wrapper around smb-demo.sh
#
#  WHY A WRAPPER, NOT A NATIVE PORT (honest note):
#  smb-demo.sh is Docker + buildx + DHT-bootstrap + keypair orchestration that
#  is exercised on the reference host (darwin/arm64). This project's rule is:
#  nothing untested ships as "native" PowerShell. So on Windows we run the SAME
#  battle-tested bash script through WSL or Git-Bash — the Docker daemon is
#  shared, so the Samba target + operator + pivot come up identically. All args
#  ([start|stop|status|creds]) and env vars pass straight through.
#
#  Requires ONE of:
#     • WSL           (wsl.exe on PATH)              — recommended
#     • Git for Windows / Git-Bash  (bash.exe on PATH)
#  …plus a working Docker (Docker Desktop is fine — WSL & Git-Bash both reach it).
#
#  Usage:
#     .\demos\smb-browser\smb-demo.ps1 [start|stop|status|creds]
#
#  Env overrides are read by the bash script; set them the PowerShell way and
#  they are forwarded, e.g.:
#     $env:PIVOT = '0'
#     .\demos\smb-browser\smb-demo.ps1 start
# ──────────────────────────────────────────────────────────────────────────
[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Args
)

$ErrorActionPreference = 'Stop'
$ScriptDir = $PSScriptRoot
$Sh = Join-Path $ScriptDir 'smb-demo.sh'

# Forward the caller's env vars the bash script honours.
$forwardEnv = @('DOCKER', 'PORT', 'PIVOT', 'SMB_USER', 'SMB_PASS', 'ARCH', 'NETWORK', 'IMAGE_REPO') |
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
  • WSL:        wsl --install            (then a distro, e.g. Ubuntu)
  • Git-Bash:   https://git-scm.com/download/win   (provides bash.exe)
Then re-run:   .\demos\smb-browser\smb-demo.ps1 $($Args -join ' ')
"@
exit 1
