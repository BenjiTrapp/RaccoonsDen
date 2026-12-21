# scripts/init.ps1 — prepare a Windows workstation for Raccoon's Den.
#
# Detects the OS/architecture, installs missing prerequisites via winget/choco/
# scoop when available (or a local Go download), downloads the pinned Go
# toolchain, fetches Go modules, sets up the Python detection venv, checks for
# Docker, and generates an operator keypair + mesh PSK in bin\operator-key.env.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\init.ps1
#   make init
#
# Environment overrides:
#   INIT_SKIP_PACKAGES=1       # never call winget/choco/scoop
#   INIT_SKIP_MODULES=1        # skip `go mod download`
#   INIT_SKIP_DETECTION=1      # skip detection\.venv setup
#   INIT_SKIP_GARBLE=1         # skip installing garble
#   INIT_SKIP_KEYS=1           # do not generate bin\operator-key.env
#   INIT_SKIP_DOCKER=1         # never install Docker
#   INIT_INSTALL_DOCKER=1      # install Docker Desktop (large download)
#   INIT_NO_PATH_EDIT=1        # do not persist PATH changes for the user
#   GO_INSTALL_DIR=...         # where to install a missing Go (default: %LOCALAPPDATA%\Programs\RaccoonsDen)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root

$SkipPackages  = ($env:INIT_SKIP_PACKAGES  -eq "1")
$SkipModules   = ($env:INIT_SKIP_MODULES   -eq "1")
$SkipDetection = ($env:INIT_SKIP_DETECTION -eq "1")
$SkipGarble    = ($env:INIT_SKIP_GARBLE    -eq "1")
$SkipKeys      = ($env:INIT_SKIP_KEYS      -eq "1")
$SkipDocker    = ($env:INIT_SKIP_DOCKER    -eq "1")
$InstallDocker = if ($env:INIT_INSTALL_DOCKER) { $env:INIT_INSTALL_DOCKER } else { "auto" }
$NoPathEdit    = ($env:INIT_NO_PATH_EDIT   -eq "1")
$PsLoadSnippet = 'Get-Content bin/operator-key.env | ForEach-Object { if ($_ -match ''^([A-Z_]+)=(.*)$'') { Set-Item "Env:$($Matches[1])" $Matches[2] } }'

function Write-Step($msg) { Write-Host ""; Write-Host "-- $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "  [ok] $msg" -ForegroundColor Green }
function Write-Info($msg) { Write-Host "  [..] $msg" -ForegroundColor DarkGray }
function Write-Warn($msg) { Write-Host "  [!]  $msg" -ForegroundColor Yellow }
function Write-Fail($msg) { Write-Host "  [x]  $msg" -ForegroundColor Red }

function Have($name) {
    return [bool](Get-Command $name -ErrorAction SilentlyContinue)
}

function Parse-Version($text) {
    if ($text -match 'go(\d+)\.(\d+)(?:\.(\d+))?') {
        $patch = if ($Matches[3]) { $Matches[3] } else { "0" }
        return [version]("{0}.{1}.{2}" -f $Matches[1], $Matches[2], $patch)
    }
    return $null
}

function Ver-Ge($have, $required) {
    $a = Parse-Version $have
    $b = Parse-Version $required
    if ($null -eq $a -or $null -eq $b) { return $false }
    return ($a -ge $b)
}

function Add-PathEntry($dir) {
    if (-not $dir) { return }
    $parts = $env:Path -split ';'
    if ($parts -notcontains $dir) {
        $env:Path = "$dir;$env:Path"
    }
    if (-not $NoPathEdit) {
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        if (-not $userPath) { $userPath = "" }
        $userParts = $userPath -split ';'
        if ($userParts -notcontains $dir) {
            $newPath = if ($userPath) { "$userPath;$dir" } else { $dir }
            [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
            Write-Info "Added $dir to the user PATH"
        }
    }
}

function Install-ViaPackageManager($id, $chocoName, $scoopName) {
    if ($SkipPackages) { return $false }
    if (Have "winget") {
        Write-Info "winget install $id"
        & winget install --id $id -e --silent --accept-package-agreements --accept-source-agreements | Out-Null
        if ($LASTEXITCODE -eq 0) { return $true }
    }
    if (Have "choco") {
        Write-Info "choco install $chocoName"
        & choco install -y $chocoName | Out-Null
        if ($LASTEXITCODE -eq 0) { return $true }
    }
    if (Have "scoop") {
        Write-Info "scoop install $scoopName"
        & scoop install $scoopName | Out-Null
        if ($LASTEXITCODE -eq 0) { return $true }
    }
    return $false
}

# ── OS / arch / Go pin ──────────────────────────────────────────────────────

if (-not [Environment]::Is64BitOperatingSystem) {
    Write-Fail "32-bit Windows is not supported"
    exit 1
}

$ArchRaw = $env:PROCESSOR_ARCHITECTURE
if (-not $ArchRaw) { $ArchRaw = "AMD64" }
switch ($ArchRaw.ToUpper()) {
    "AMD64" { $Arch = "amd64" }
    "ARM64" { $Arch = "arm64" }
    default {
        Write-Fail "unsupported architecture: $ArchRaw"
        exit 1
    }
}

$GoReq = ""
foreach ($line in Get-Content (Join-Path $Root "go.mod")) {
    if ($line -match '^go\s+(\S+)') { $GoReq = $Matches[1]; break }
}
if (-not $GoReq) {
    Write-Fail "could not read the Go version from go.mod"
    exit 1
}

Write-Host ""
Write-Host "Raccoon's Den - init  (windows/$Arch, Go $GoReq)" -ForegroundColor White

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch { }

# ── 1. system packages ──────────────────────────────────────────────────────

Write-Step "System prerequisites"
if ($SkipPackages) {
    Write-Warn "package installation skipped (INIT_SKIP_PACKAGES=1)"
} else {
    if (-not (Have "git")) {
        if (Install-ViaPackageManager "Git.Git" "git" "git") { Write-Ok "git installed" } else { Write-Warn "git missing - install Git manually" }
    }
    if (-not (Have "make")) {
        if (Install-ViaPackageManager "GnuWin32.Make" "make" "make") { Write-Ok "make installed" } else { Write-Warn "make missing - install GNU make manually" }
    }
    if (-not (Have "python") -and -not (Have "py")) {
        if (Install-ViaPackageManager "Python.Python.3.12" "python312" "python") { Write-Ok "Python installed" } else { Write-Warn "Python 3 missing - install it manually" }
    }
    if (-not (Have "curl.exe") -and -not (Have "curl")) {
        Write-Warn "curl not found - Windows 10/11 normally ships curl.exe"
    }
    if (-not (Have "gcc") -and -not (Have "clang")) {
        Write-Warn "no C compiler found - needed for cgo rascals/BOFs (install mingw-w64 or use zig)"
    }
    Write-Ok "core tools checked"
}

# ── 2. Go toolchain ─────────────────────────────────────────────────────────

Write-Step "Go toolchain ($GoReq)"

function Install-GoLocal {
    $base = if ($env:GO_INSTALL_DIR) { $env:GO_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\RaccoonsDen" }
    $dest = Join-Path $base "go"
    $goExe = Join-Path $dest "bin\go.exe"
    if (Test-Path $goExe) {
        $old = $env:GOTOOLCHAIN
        $env:GOTOOLCHAIN = "local"
        try { $existing = (& $goExe version 2>$null | Out-String) } finally { $env:GOTOOLCHAIN = $old }
        if (Ver-Ge $existing $GoReq) {
            Add-PathEntry (Join-Path $dest "bin")
            Write-Ok "using local Go at $dest"
            return $true
        }
    }

    $url = "https://go.dev/dl/go$GoReq.windows-$Arch.zip"
    $cache = Join-Path $env:LOCALAPPDATA "RaccoonsDen\cache"
    New-Item -ItemType Directory -Force -Path $cache | Out-Null
    $archive = Join-Path $cache "go$GoReq.windows-$Arch.zip"
    if (-not (Test-Path $archive) -or (Get-Item $archive).Length -eq 0) {
        Write-Info "downloading $url"
        try {
            Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile "$archive.part"
            Move-Item -Force "$archive.part" $archive
        } catch {
            Remove-Item -Force "$archive.part" -ErrorAction SilentlyContinue
            Write-Fail "Go download failed: $($_.Exception.Message)"
            return $false
        }
    }

    Write-Info "extracting Go to $base"
    New-Item -ItemType Directory -Force -Path $base | Out-Null
    if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
    Expand-Archive -Path $archive -DestinationPath $base -Force
    Add-PathEntry (Join-Path $dest "bin")
    Write-Ok "installed Go $GoReq to $dest"
    return $true
}

$goReady = $false
if (Have "go") {
    $oldToolchain = $env:GOTOOLCHAIN
    $env:GOTOOLCHAIN = "local"
    try { $curOut = (& go version 2>$null | Out-String) } finally { $env:GOTOOLCHAIN = $oldToolchain }
    if (Ver-Ge $curOut $GoReq) {
        Write-Ok "Go $($curOut.Trim())"
        $goReady = $true
    } else {
        Write-Info "installed Go is older than $GoReq; fetching the pinned toolchain via GOTOOLCHAIN=auto"
        $oldToolchain = $env:GOTOOLCHAIN
        $env:GOTOOLCHAIN = "auto"
        try { & go version | Out-Null } catch { }
        if ($LASTEXITCODE -eq 0) {
            Write-Ok "Go $GoReq available via GOTOOLCHAIN=auto"
            $goReady = $true
        } else {
            $env:GOTOOLCHAIN = $oldToolchain
            $goReady = Install-GoLocal
        }
    }
} else {
    $goReady = Install-GoLocal
}

if (-not $goReady) {
    Write-Fail "Go is not available"
    exit 1
}
if (-not (Have "go")) {
    $goBin = if ($env:GO_INSTALL_DIR) { Join-Path $env:GO_INSTALL_DIR "go\bin" } else { Join-Path $env:LOCALAPPDATA "Programs\RaccoonsDen\go\bin" }
    Add-PathEntry $goBin
}
Write-Ok "go: $(& go version)"

# ── 3. Go modules ───────────────────────────────────────────────────────────

Write-Step "Go module dependencies"
if ($SkipModules) {
    Write-Warn "module download skipped (INIT_SKIP_MODULES=1)"
} else {
    & go mod download
    if ($LASTEXITCODE -ne 0) {
        Write-Fail "go mod download failed"
        exit 1
    }
    Write-Ok "Go module cache ready"
}

# ── 4. optional: garble ─────────────────────────────────────────────────────

Write-Step "Obfuscation tool (optional)"
if ($SkipGarble) {
    Write-Warn "garble installation skipped (INIT_SKIP_GARBLE=1)"
} elseif (Have "garble") {
    Write-Ok "garble already installed"
} else {
    $pin = "garble@latest"
    $ci = Join-Path $Root ".github\workflows\ci.yml"
    if (Test-Path $ci) {
        $m = Select-String -Path $ci -Pattern 'garble@v[0-9.]+' | Select-Object -First 1
        if ($m) { $pin = $m.Matches[0].Value }
    }
    Write-Info "installing mvdan.cc/$pin..."
    & go install "mvdan.cc/$pin"
    if ($LASTEXITCODE -eq 0) {
        $goPathBin = Join-Path (& go env GOPATH) "bin"
        Add-PathEntry $goPathBin
        Write-Ok "garble installed"
    } else {
        Write-Warn "garble install failed (optional - only needed for GARBLE=1)"
    }
}

# ── 5. optional: Docker ─────────────────────────────────────────────────────

Write-Step "Docker (for the demos)"
if (Have "docker") {
    Write-Ok "docker present"
} elseif ($SkipDocker) {
    Write-Warn "docker missing (installation skipped)"
} else {
    if ($InstallDocker -eq "1") {
        if (Install-ViaPackageManager "Docker.DockerDesktop" "docker-desktop" "docker") {
            Write-Ok "Docker Desktop installed (start it once and sign in/re-login)"
        } else {
            Write-Warn "Docker Desktop install failed - install it manually"
        }
    } else {
        Write-Warn "docker not found - needed for the local demos; install Docker Desktop (or rerun with INIT_INSTALL_DOCKER=1)"
    }
}

# ── 6. Python / detection environment ───────────────────────────────────────

Write-Step "Detection rule dependencies (Python venv)"
if ($SkipDetection) {
    Write-Warn "detection environment skipped (INIT_SKIP_DETECTION=1)"
} else {
    $envdir = Join-Path $Root "detection\.venv"
    $python = Join-Path $envdir "Scripts\python.exe"
    if (-not (Test-Path $python)) {
        if (Have "uv") {
            & uv venv --python 3.12 $envdir
        } elseif (Have "python") {
            & python -m venv $envdir
        } elseif (Have "py") {
            & py -3 -m venv $envdir
        } else {
            Write-Fail "install Python 3 (with venv) or uv and run make init again"
            exit 1
        }
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $python)) {
            Write-Fail "could not create detection\.venv"
            exit 1
        }
    }

    $missing = @()
    & $python -c "import yaml" 2>$null
    if ($LASTEXITCODE -ne 0) { $missing += "PyYAML" }
    & $python -c "import yara; yara.compile(source='rule smoke { condition: true }')" 2>$null
    if ($LASTEXITCODE -ne 0) { $missing += "yara-python" }

    if ($missing.Count -gt 0) {
        & $python -m pip install $missing
        if ($LASTEXITCODE -ne 0) {
            & $python -m ensurepip --upgrade | Out-Null
            & $python -m pip install $missing
            if ($LASTEXITCODE -ne 0) {
                Write-Fail "could not install detection dependencies: $($missing -join ', ')"
                exit 1
            }
        }
    }

    & $python -c "import yaml, yara; yaml.safe_load('ok: true'); yara.compile(source='rule smoke { condition: true }'); print('Detection dependencies ready')"
    if ($LASTEXITCODE -ne 0) {
        Write-Fail "detection dependency verification failed"
        exit 1
    }
    Write-Ok "detection environment ready"
}

# ── 7. operator keypair + mesh PSK ──────────────────────────────────────────

Write-Step "Operator keypair + mesh PSK"
$keyfile = Join-Path $Root "bin\operator-key.env"
if (Test-Path $keyfile) {
    Write-Ok "keeping existing bin\operator-key.env"
} elseif ($SkipKeys) {
    Write-Warn "key generation skipped (INIT_SKIP_KEYS=1)"
} elseif ($env:APP_SYNC_KEY -and $env:RD_OPERATOR_PUBKEY) {
    Write-Ok "operator keys supplied via environment; not generating bin\operator-key.env"
} else {
    New-Item -ItemType Directory -Force -Path (Join-Path $Root "bin") | Out-Null
    $out = & go run ./cmd/morphkey gen 2>$null
    $pub = ($out | Where-Object { $_ -match '^PUB ' } | Select-Object -First 1) -replace '^PUB ', ''
    $priv = ($out | Where-Object { $_ -match '^PRIV ' } | Select-Object -First 1) -replace '^PRIV ', ''
    if ($LASTEXITCODE -eq 0 -and $pub -and $priv) {
        $bytes = New-Object byte[] 32
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($bytes)
        $rng.Dispose()
        $psk = [Convert]::ToBase64String($bytes)
        $content = @(
            "# Generated by make init - keep private, never commit (bin/ is gitignored)."
            "# bash:       set -a; . bin/operator-key.env; set +a"
            "# PowerShell: $PsLoadSnippet"
            "RD_OPERATOR_PUBKEY=$pub"
            "APP_SYNC_KEY=$priv"
            "MESH_PSK=$psk"
        ) -join "`n"
        [System.IO.File]::WriteAllText($keyfile, $content + "`n", (New-Object System.Text.UTF8Encoding($false)))
        Write-Ok "generated operator keypair + mesh PSK in bin\operator-key.env"
        Write-Info "public key: $pub"
    } else {
        Write-Warn "could not generate operator keys with go run ./cmd/morphkey gen"
    }
}

# ── summary ─────────────────────────────────────────────────────────────────

Write-Host ""
Write-Host "Prerequisites ready  (windows/$Arch)" -ForegroundColor Green
Write-Host "  Next steps:"
Write-Host "    make controller                       # build the controller"
Write-Host "    make kitgen                           # build kitgen (embeds Go + sources)"
if (Test-Path $keyfile) {
    Write-Host "    $PsLoadSnippet"
    Write-Host "    .\scripts\start\start-controller.ps1"
} else {
    Write-Host "    `$env:RD_OPERATOR_PUBKEY='...'; `$env:APP_SYNC_KEY='...'; `$env:MESH_PSK='...'"
    Write-Host "    .\scripts\start\start-controller.ps1"
}
Write-Host ""
