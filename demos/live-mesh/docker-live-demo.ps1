# ──────────────────────────────────────────────────────────────────────────
#  docker-live-demo.ps1 — Full Raccoon's Den live demo on Docker (PowerShell)
#
#  PowerShell twin of demos/live-mesh/docker-live-demo.sh. Brings up an operator node
#  (rascal + controller graph UI + socat) plus N rascal peers on a shared
#  network, using DHT bootstrap discovery (no mDNS — multicast is unreliable
#  inside Docker).
#
#  On every start it generates a fresh Ed25519 operator signing keypair, bakes
#  the PUBLIC key into the rascal/controller binaries (runtime
#  morphing), and DISPLAYS the keypair + a ready-to-paste `morph verify`
#  command so the morph demo keeps working without relying on any key baked
#  into source.
#
#  Usage:
#     .\demos\live-mesh\docker-live-demo.ps1 [-Action start|stop|status|sign]
#
#  Env overrides (same names as the bash twin):
#     $env:DOCKER      = "docker"        # docker CLI path/name
#     $env:NODES       = 4               # number of rascal peers (default 4)
#     $env:AMD64_NODES = 2               # how many of NODES run linux/amd64 rather
#                                        #   than the host arch (default 2). Lets you
#                                        #   test NATIVE linux/amd64 BOFs on an ARM
#                                        #   host. On a non-amd64 host these run under
#                                        #   Docker's amd64 emulation; a preflight
#                                        #   verifies the Go runtime survives it and,
#                                        #   if not, falls back to all-native.
#                                        #   Ignored when the host is already amd64.
#     $env:PORT        = 8666            # host port published for the graph UI
#     $env:MESH_PSK                      # mesh PSK (same default as the bash twin)
#     $env:MORPH_PUB / $env:MORPH_PRIV   # reuse a fixed keypair instead of gen
#     $env:BUSYBOF     = 1               # build rascal WITH cgo + embed BusyBOF .o
#                                        #   objects. HONEST WINDOWS NOTE: the object
#                                        #   build (scripts/build/build-busybof.sh) is a
#                                        #   bash script and needs a Linux cross-cc
#                                        #   (zig / gnu cross-gcc). This script will
#                                        #   attempt it via `bash` if present, else it
#                                        #   warns and falls back to the static build
#                                        #   — exactly like the bash twin's fallback.
# ──────────────────────────────────────────────────────────────────────────
param(
    [ValidateSet("start", "stop", "status", "sign")]
    [string]$Action = "start"
)

$ErrorActionPreference = "Stop"

# ── Config (env overrides mirror docker-live-demo.sh) ──
$Docker    = if ($env:DOCKER) { $env:DOCKER } else { "docker" }
$Nodes     = if ($env:NODES) { [int]$env:NODES } else { 4 }
$Network   = if ($env:NETWORK) { $env:NETWORK } else { "raccoon-mesh" }
$ImageRepo = if ($env:IMAGE_REPO) { $env:IMAGE_REPO } else { "raccoon-demo" }
$BusyBof   = if ($env:BUSYBOF -eq "1") { $true } else { $false }
$Port      = if ($env:PORT) { [int]$env:PORT } else { 8666 }
# One PSK for the whole mesh: rascal uses $MESH_PSK as the libp2p pnet swarm
# key and for PSK-derived topics/rendezvous, and the controller uses it for the
# encrypted store. Every container MUST get the same value — an operator with a
# PSK and peers without one cannot complete the libp2p handshake.
$Psk       = if ($env:MESH_PSK) { $env:MESH_PSK } else { "demo-mesh-psk-for-store-encryption-32b" }

$Root    = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path))
$DemoDir = Join-Path $Root "bin\docker-demo"
$KeyEnv  = Join-Path $DemoDir "demo-key.env"
$SignPkg = "internal/sync-mesh/pkg/signing"
Set-Location $Root

# ── Host arch (Go's own view; override with $env:ARCH). Accept amd64/arm64. ──
$rawArch = if ($env:ARCH) { $env:ARCH } else { (go env GOHOSTARCH) }
switch ($rawArch) {
    { $_ -in @("x86_64", "amd64") } { $HostArch = "amd64" }
    { $_ -in @("aarch64", "arm64") } { $HostArch = "arm64" }
    default { Write-Host "unsupported ARCH '$rawArch' (want amd64|arm64)" -ForegroundColor Red; exit 1 }
}

# How many of NODES run linux/amd64 instead of HostArch (clamped to NODES).
# Moot when the host is already amd64 (every node is amd64 then).
$Amd64Nodes = if ($env:AMD64_NODES) { [int]$env:AMD64_NODES } else { 2 }
if ($Amd64Nodes -gt $Nodes) { $Amd64Nodes = $Nodes }
if ($Amd64Nodes -lt 0) { $Amd64Nodes = 0 }

# Signing keypair (populated by Resolve-Keypair).
$script:Pub = ""
$script:Priv = ""
# Per-arch build outputs (set by Prepare-BusyBof).
$script:Cgo = $false
$script:Cc = ""
$script:BaseImage = "alpine"

function Write-Banner {
    Write-Host ""
    Write-Host "  +==================================================+" -ForegroundColor DarkGray
    Write-Host "  |  " -NoNewline -ForegroundColor DarkGray
    Write-Host "RACCOON'S DEN" -NoNewline -ForegroundColor Cyan
    Write-Host "  -  " -NoNewline -ForegroundColor DarkGray
    Write-Host "Live Demo (operator + $Nodes)" -NoNewline -ForegroundColor Yellow
    Write-Host "   |" -ForegroundColor DarkGray
    Write-Host "  +==================================================+" -ForegroundColor DarkGray
    Write-Host ""
}

function Image-For-Arch([string]$arch) { return "${ImageRepo}:$arch" }

function Have-Buildx {
    & $Docker buildx version 2>&1 | Out-Null
    return ($LASTEXITCODE -eq 0)
}

# ── Resolve the signing keypair: env override, or freshly generated ──
function Resolve-Keypair {
    if ($env:MORPH_PUB -and $env:MORPH_PRIV) {
        $script:Pub = $env:MORPH_PUB
        $script:Priv = $env:MORPH_PRIV
        Write-Host "  Using keypair from environment." -ForegroundColor DarkGray
        return
    }
    Write-Host "  [keys] Generating fresh Ed25519 operator keypair..." -ForegroundColor DarkGray
    go build -o "$DemoDir\morphkey.exe" ./cmd/morphkey/
    if ($LASTEXITCODE -ne 0) { Write-Host "  [x] morphkey build failed" -ForegroundColor Red; exit 1 }
    $kp = & "$DemoDir\morphkey.exe" gen
    foreach ($line in $kp) {
        if ($line -match '^PUB\s+(\S+)')  { $script:Pub = $Matches[1] }
        if ($line -match '^PRIV\s+(\S+)') { $script:Priv = $Matches[1] }
    }
    if (-not $script:Pub -or -not $script:Priv) {
        Write-Host "  [x] could not parse keypair from morphkey output" -ForegroundColor Red; exit 1
    }
    "MORPH_PUB=$($script:Pub)`nMORPH_PRIV=$($script:Priv)" | Out-File -Encoding ascii -FilePath $KeyEnv
    Write-Host "  [ok] keypair saved to $KeyEnv (gitignored)" -ForegroundColor Green
}

function Show-Keypair {
    Write-Host ""
    Write-Host "  Operator Signing Keypair (morph + web-UI login)" -ForegroundColor Cyan
    Write-Host "    | Public  (baked into binaries)  $($script:Pub)" -ForegroundColor Cyan
    Write-Host "    | Private (operator secret)      $($script:Priv)" -ForegroundColor Cyan
    Write-Host "    | the demo auto-signs the graph UI in with this key; it is ALSO your" -ForegroundColor DarkGray
    Write-Host "    | web-UI / REPL login - paste it into the UI's sign-in (or 'sign <b64>')" -ForegroundColor DarkGray
    Write-Host "    +- keep it safe - anyone holding it can sign morph variants and sign in" -ForegroundColor DarkGray
    Write-Host ""
}

# ── Optionally build the BusyBOF .o objects for a cgo-enabled rascal ──
# Sets $script:Cgo / $script:Cc / $script:BaseImage. On any problem it warns and
# reverts to the static build so the demo never hard-fails just because BusyBOF
# is missing. On Windows this requires `bash` + a Linux cross-compiler.
function Prepare-BusyBof([string]$arch) {
    $script:Cgo = $false; $script:Cc = ""; $script:BaseImage = "alpine"
    if (-not $BusyBof) { return }

    $bash = Get-Command bash -ErrorAction SilentlyContinue
    if (-not $bash) {
        Write-Host "  [busybof/$arch] no 'bash' on PATH - scripts/build/build-busybof.sh cannot run on this host." -ForegroundColor Yellow
        Write-Host "            Install Git-Bash/WSL + a Linux cross-cc (zig, or gnu cross-gcc), or unset BUSYBOF." -ForegroundColor DarkGray
        Write-Host "            Falling back to the static build." -ForegroundColor DarkGray
        return
    }

    if ($arch -eq "arm64") { $flag = "--arm64"; $gnu = "aarch64-linux-gnu-gcc" }
    else                   { $flag = "--x64";   $gnu = "x86_64-linux-gnu-gcc" }

    $cc = ""; $bbflag = ""
    if (Get-Command $gnu -ErrorAction SilentlyContinue) {
        $cc = $gnu; $bbflag = "--native"
    } elseif ($arch -eq "amd64" -and $HostArch -eq "amd64" -and (Get-Command gcc -ErrorAction SilentlyContinue)) {
        $cc = "gcc"; $bbflag = "--native"
    } elseif (Get-Command zig -ErrorAction SilentlyContinue) {
        if ($arch -eq "arm64") { $cc = "zig cc -target aarch64-linux-gnu" }
        else                   { $cc = "zig cc -target x86_64-linux-gnu" }
        $bbflag = "--zig"
    } else {
        Write-Host "  [busybof/$arch] no cgo cross-compiler ($gnu / zig) found - skipping BusyBOF for $arch, static build." -ForegroundColor Yellow
        Write-Host "            install one: 'brew install zig' (or a gnu cross-gcc) reachable from your bash." -ForegroundColor DarkGray
        return
    }

    Write-Host "  [busybof/$arch] Building BOF objects via build-busybof.sh $flag $bbflag (CC=$cc)..." -ForegroundColor DarkGray
    $env:CC_AARCH64 = $cc; $env:CC_X64 = $cc
    & $bash.Source "$Root/scripts/build/build-busybof.sh" $flag $bbflag 2>&1 | Out-Null
    $ok = ($LASTEXITCODE -eq 0)
    Remove-Item Env:\CC_AARCH64 -ErrorAction SilentlyContinue
    Remove-Item Env:\CC_X64 -ErrorAction SilentlyContinue
    if (-not $ok) {
        Write-Host "  [busybof/$arch] build-busybof.sh failed (network/toolchain?) - falling back to the static build." -ForegroundColor Yellow
        return
    }

    $dir = if ($arch -eq "arm64") { "arm64" } else { "x64" }
    if (-not (Test-Path "$Root/pkg/bof/busybof/bofs/$dir/*.o")) {
        Write-Host "  [busybof/$arch] no .o objects produced for $dir - falling back to the static build." -ForegroundColor Yellow
        return
    }

    $script:Cgo = $true; $script:Cc = $cc; $script:BaseImage = "debian"
    Write-Host "  [ok] BusyBOF objects ready - building $arch rascal with cgo (CC=$cc, glibc/debian base)" -ForegroundColor Green
}

# ── Cross-compile rascal + controller for one arch and build its image ──
function Build-Image-For-Arch([string]$arch) {
    $outdir = Join-Path $DemoDir $arch
    $img = Image-For-Arch $arch
    New-Item -ItemType Directory -Path $outdir -Force | Out-Null
    Prepare-BusyBof $arch

    Write-Host "  [build] Cross-compiling rascal + controller (linux/$arch) with baked pubkey..." -ForegroundColor DarkGray
    $ld = "-s -w -X $SignPkg.publicKeyB64=$($script:Pub)"

    $env:GOOS = "linux"; $env:GOARCH = $arch
    # rascal: cgo when BusyBOF is enabled (needed for the ELF loader), else static.
    if ($script:Cgo) {
        $env:CGO_ENABLED = "1"; $env:CC = $script:Cc
        go build -trimpath -ldflags="$ld" -o "$outdir\rascal" ./rascal/
        $rascalOk = ($LASTEXITCODE -eq 0)
        Remove-Item Env:\CC -ErrorAction SilentlyContinue
    } else {
        $env:CGO_ENABLED = "0"
        go build -trimpath -ldflags="$ld" -o "$outdir\rascal" ./rascal/
        $rascalOk = ($LASTEXITCODE -eq 0)
    }
    # controller never needs the loader → always static, portable.
    $env:CGO_ENABLED = "0"
    go build -trimpath -ldflags="$ld" -o "$outdir\controller" ./controller/
    $ctlOk = ($LASTEXITCODE -eq 0)
    Remove-Item Env:\GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:\GOARCH -ErrorAction SilentlyContinue
    Remove-Item Env:\CGO_ENABLED -ErrorAction SilentlyContinue
    if (-not $rascalOk -or -not $ctlOk) {
        Write-Host "  [x] $arch build failed" -ForegroundColor Red
        return $false
    }
    Write-Host "  [ok] $arch binaries ready" -ForegroundColor Green

    if ($script:BaseImage -eq "debian") {
        $dockerfile = @"
FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates socat \
    && rm -rf /var/lib/apt/lists/*
COPY rascal /usr/local/bin/rascal
COPY controller /usr/local/bin/controller
RUN chmod +x /usr/local/bin/rascal /usr/local/bin/controller
ENTRYPOINT ["rascal"]
"@
    } else {
        $dockerfile = @"
FROM alpine:3.20
RUN apk add --no-cache ca-certificates socat
COPY rascal /usr/local/bin/rascal
COPY controller /usr/local/bin/controller
RUN chmod +x /usr/local/bin/rascal /usr/local/bin/controller
ENTRYPOINT ["rascal"]
"@
    }
    $dockerfile | Out-File -Encoding ascii -FilePath "$outdir\Dockerfile"

    Write-Host "  [build] Building image $img (linux/$arch, $($script:BaseImage) base)..." -ForegroundColor DarkGray
    # Native build uses the classic builder; a foreign-arch build needs buildx.
    if ($arch -eq $HostArch) {
        & $Docker build -q --platform "linux/$arch" -t $img $outdir | Out-Null
    } else {
        & $Docker buildx build --load --quiet --platform "linux/$arch" -t $img $outdir | Out-Null
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Host "  [x] $arch image build failed" -ForegroundColor Red
        return $false
    }
    Write-Host "  [ok] $arch image built" -ForegroundColor Green
    return $true
}

# ── Preflight: verify the Go runtime survives amd64 emulation on this host ──
function Smoke-Test-Amd64 {
    if ($HostArch -eq "amd64") { return }
    Write-Host "  [preflight] Verifying the Go runtime survives amd64 emulation..." -ForegroundColor DarkGray
    $img = Image-For-Arch "amd64"
    $cid = (& $Docker run -d --platform linux/amd64 $img --discovery dht --debug 2>$null)
    if (-not $cid) {
        Write-Host "  [preflight] could not start an amd64 container - falling back to all-$HostArch." -ForegroundColor Yellow
        $script:Amd64Nodes = 0; return
    }
    Start-Sleep -Seconds 4
    $out = (& $Docker logs $cid 2>&1) -join "`n"
    & $Docker rm -f $cid 2>$null | Out-Null
    if ($out -match "inconsistent mutex state") {
        Write-Host "  [preflight] amd64 emulation crashes the Go runtime (qemu too old)." -ForegroundColor Yellow
        Write-Host "          Enable Docker Desktop Rosetta, install newer qemu-user-static, or set AMD64_NODES=0." -ForegroundColor DarkGray
        Write-Host "          Falling back to all-$HostArch." -ForegroundColor DarkGray
        $script:Amd64Nodes = 0; return
    }
    Write-Host "  [ok] amd64 emulation runs the runtime cleanly" -ForegroundColor Green
}

# ── Build every image the mesh needs ──
function Build-Binaries {
    if (-not (Build-Image-For-Arch $HostArch)) {
        Write-Host "  [x] host-arch build failed - cannot continue" -ForegroundColor Red; exit 1
    }
    if ($script:Amd64Nodes -gt 0 -and $HostArch -ne "amd64") {
        if (-not (Have-Buildx)) {
            Write-Host "  [amd64] docker buildx not available - cannot cross-build linux/amd64 on a $HostArch host." -ForegroundColor Yellow
            Write-Host "          Install the buildx plugin (Docker Desktop bundles it) or set AMD64_NODES=0. All-$HostArch." -ForegroundColor DarkGray
            $script:Amd64Nodes = 0
        } elseif (-not (Build-Image-For-Arch "amd64")) {
            Write-Host "  [amd64] image build failed - falling back to all-$HostArch." -ForegroundColor Yellow
            $script:Amd64Nodes = 0
        } else {
            Smoke-Test-Amd64
        }
    }
}

function Teardown {
    $names = @("operator")
    for ($i = 1; $i -le $Nodes; $i++) { $names += "rascal-$i" }
    foreach ($c in $names) { & $Docker rm -f $c 2>$null | Out-Null }
}

function Start-Mesh {
    Teardown
    & $Docker network create $Network 2>$null | Out-Null

    $opImg = Image-For-Arch $HostArch
    Write-Host "  [mesh] Starting operator (native linux/$HostArch, DHT bootstrap, fixed identity)..." -ForegroundColor DarkGray
    & $Docker run -d --name operator --network $Network --restart unless-stopped `
        --platform "linux/$HostArch" `
        -p "127.0.0.1:${Port}:${Port}" `
        -e "MESH_PSK=$Psk" `
        $opImg --discovery dht --port 4001 --identity /identity.key --relay --debug | Out-Null

    # Wait for the operator to announce its peer ID.
    $peerid = ""
    for ($i = 1; $i -le 30; $i++) {
        $logs = & $Docker logs operator 2>&1
        $m = $logs | Select-String "Node started: (\S+)"
        if ($m) { $peerid = $m.Matches[0].Groups[1].Value; break }
        Start-Sleep -Seconds 1
    }
    if (-not $peerid) {
        Write-Host "  [x] operator failed to start - logs:" -ForegroundColor Red
        & $Docker logs operator 2>&1 | Select-Object -Last 8
        exit 1
    }
    Write-Host "  [ok] operator peer ID: $peerid" -ForegroundColor Green

    $boot = "/dns4/operator/tcp/4001/p2p/$peerid"
    if ($script:Amd64Nodes -gt 0 -and $HostArch -ne "amd64") {
        Write-Host "  [mesh] Starting $Nodes rascal peers ($($script:Amd64Nodes)x linux/amd64 emulated, $($Nodes - $script:Amd64Nodes)x native linux/$HostArch)..." -ForegroundColor DarkGray
    } else {
        Write-Host "  [mesh] Starting $Nodes rascal peers (native linux/$HostArch, bootstrap -> operator)..." -ForegroundColor DarkGray
    }
    for ($i = 1; $i -le $Nodes; $i++) {
        $rarch = $HostArch
        if ($i -le $script:Amd64Nodes) { $rarch = "amd64" }
        $rimg = Image-For-Arch $rarch
        & $Docker run -d --name "rascal-$i" --network $Network --restart unless-stopped `
            --platform "linux/$rarch" `
            -e "MESH_PSK=$Psk" `
            $rimg --discovery dht --bootstrap $boot --relay --debug | Out-Null
        if ($rarch -eq "amd64" -and $HostArch -ne "amd64") {
            Write-Host "  [ok] rascal-$i up (linux/amd64, emulated)" -ForegroundColor Green
        } else {
            Write-Host "  [ok] rascal-$i up (linux/$rarch)" -ForegroundColor Green
        }
    }
}

function Start-Graph {
    Write-Host "  [graph] Launching controller graph UI + auto sign-in + socat inside operator..." -ForegroundColor DarkGray
    # Write the operator private key to a file over STDIN (kept off the process argv),
    # mode 600. Its public half is baked into the binaries, so signing in here
    # authenticates the whole controller - REPL and graph UI alike.
    $script:Priv | & $Docker exec -i operator sh -c 'umask 077; cat > /op.key'
    # The 4s pause lets the controller attach to the local rascal IPC before `sign`
    # runs; then sleep infinity holds the REPL's stdin open so the controller (and
    # its web server) stays alive and signed in.
    & $Docker exec -d operator sh -c '{ sleep 4; echo "sign -path /op.key"; sleep infinity; } | controller --graph --audit /tmp/audit.jsonl > /tmp/controller.log 2>&1'

    # Poll for the graph URL the controller logs once it connects to the local rascal IPC.
    $gport = ""
    for ($i = 1; $i -le 60; $i++) {
        $log = (& $Docker exec operator sh -c 'cat /tmp/controller.log 2>/dev/null') -join "`n"
        $clean = [regex]::Replace($log, "\x1b\[[0-9;]*m", "")
        $m = [regex]::Match($clean, '127\.0\.0\.1:(\d+)')
        if ($m.Success) { $gport = $m.Groups[1].Value; break }
        Start-Sleep -Seconds 1
    }
    if (-not $gport) {
        Write-Host "  [x] controller graph UI did not report a port" -ForegroundColor Red
        & $Docker exec operator sh -c 'cat /tmp/controller.log 2>/dev/null' | Select-Object -Last 8
        return
    }
    & $Docker exec -d operator sh -c "socat TCP-LISTEN:${Port},fork,reuseaddr TCP:127.0.0.1:${gport}"
    Write-Host "  [ok] graph UI bridged: host 127.0.0.1:$Port -> operator :$gport" -ForegroundColor Green
    # Best-effort sign-in confirmation (the fallback REPL echoes "Signed in as operator").
    $signed = $false
    for ($j = 1; $j -le 15; $j++) {
        $log = (& $Docker exec operator sh -c 'cat /tmp/controller.log 2>/dev/null') -join "`n"
        if ($log -match 'Signed in as operator') { $signed = $true; break }
        Start-Sleep -Seconds 1
    }
    if ($signed) {
        Write-Host "  [ok] signed in as operator - the graph UI is authenticated (OpSec-gated actions unlocked)" -ForegroundColor Green
    } else {
        Write-Host "  [!] sign-in not yet confirmed - check '$Docker exec operator cat /tmp/controller.log', or paste the private key above into the UI's sign-in" -ForegroundColor Yellow
    }
}

# ── Sign the deployed rascal binary and print a ready morph command ──
function Print-Morph-Recipe {
    $out = & "$DemoDir\morphkey.exe" sign "$DemoDir\$HostArch\rascal" $script:Priv
    $sig = ""; $sha = ""
    foreach ($line in $out) {
        if ($line -match '^SIG\s+(\S+)')    { $sig = $Matches[1] }
        if ($line -match '^SHA256\s+(\S+)') { $sha = $Matches[1] }
    }
    Write-Host ""
    Write-Host "  Try morph against a peer" -ForegroundColor Cyan
    Write-Host "    The deployed /usr/local/bin/rascal is signed by the generated key." -ForegroundColor DarkGray
    Write-Host "    sha256=$sha" -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "    # open the interactive controller in the operator:" -ForegroundColor DarkGray
    Write-Host "    $Docker exec -it operator controller"
    Write-Host "    # then, in the REPL (pick a peer id from 'peers'):" -ForegroundColor DarkGray
    Write-Host "    use <peer-id>"
    Write-Host "    morph verify /usr/local/bin/rascal $sig"
    Write-Host ""
}

function Do-Start {
    Write-Banner
    New-Item -ItemType Directory -Path $DemoDir -Force | Out-Null
    Resolve-Keypair
    Show-Keypair
    Build-Binaries
    Start-Mesh
    Start-Graph
    Print-Morph-Recipe
    Write-Host "  Graph UI   http://127.0.0.1:$Port" -ForegroundColor Cyan
    Write-Host "  Topology   http://127.0.0.1:$Port/topology" -ForegroundColor Cyan
    if ($script:Amd64Nodes -gt 0 -and $HostArch -ne "amd64") {
        Write-Host "  Nodes      operator + $($script:Amd64Nodes)x linux/amd64 + $($Nodes - $script:Amd64Nodes)x linux/$HostArch rascals" -ForegroundColor Cyan
        Write-Host "             test native amd64 BOFs on an amd64 rascal: $Docker exec -it operator controller" -ForegroundColor DarkGray
        Write-Host "             then in the REPL:  use <amd64-peer>  ->  bof list" -ForegroundColor DarkGray
    } else {
        Write-Host "  Nodes      operator + $($Nodes)x linux/$HostArch rascals (all native)" -ForegroundColor Cyan
    }
    Write-Host "  Stop with: .\demos\live-mesh\docker-live-demo.ps1 -Action stop" -ForegroundColor DarkGray
    Write-Host ""
}

function Do-Stop {
    Write-Banner
    Write-Host "  Tearing down containers + network..." -ForegroundColor DarkGray
    Teardown
    & $Docker network rm $Network 2>$null | Out-Null
    Write-Host "  [x] demo stopped" -ForegroundColor Red
    Write-Host ""
}

function Do-Status {
    Write-Banner
    & $Docker ps --filter "name=operator" --filter "name=rascal-" `
        --format "  {{.Names}}`t{{.Status}}`t{{.Ports}}" 2>$null
    Write-Host ""
    if (Test-Path $KeyEnv) {
        Write-Host "  Signing key (cached): $KeyEnv" -ForegroundColor DarkGray
    }
    Write-Host ""
}

# Re-sign the currently deployed binary with the cached key (handy after a rebuild).
function Do-Sign {
    if (-not (Test-Path $KeyEnv)) {
        Write-Host "no cached key at $KeyEnv - run 'start' first" -ForegroundColor Red; exit 1
    }
    foreach ($line in (Get-Content $KeyEnv)) {
        if ($line -match '^MORPH_PUB=(\S+)')  { $script:Pub = $Matches[1] }
        if ($line -match '^MORPH_PRIV=(\S+)') { $script:Priv = $Matches[1] }
    }
    go build -o "$DemoDir\morphkey.exe" ./cmd/morphkey/
    if ($LASTEXITCODE -ne 0) { Write-Host "  [x] morphkey build failed" -ForegroundColor Red; exit 1 }
    Print-Morph-Recipe
}

# ── Main dispatch ──
switch ($Action) {
    "start"  { Do-Start }
    "stop"   { Do-Stop }
    "status" { Do-Status }
    "sign"   { Do-Sign }
}
