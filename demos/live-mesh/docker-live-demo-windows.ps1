# ──────────────────────────────────────────────────────────────────────────
#  docker-live-demo-windows.ps1 — Raccoon's Den live demo (Windows-native)
#
#  Windows-hardened variant of docker-live-demo.ps1.  Handles Hyper-V
#  excluded port ranges, uses an alpine sidecar for graph UI forwarding,
#  auto-signs the operator key, and opens the browser automatically.
#
#  Usage:
#     .\scripts\docker-live-demo-windows.ps1 [-Action start|stop|status|sign]
#
#  Env overrides (same as the cross-platform twin):
#     $env:DOCKER      = "docker"
#     $env:NODES       = 4
#     $env:PORT        = 0               # 0 = auto-detect a free port (default)
#     $env:MESH_PSK                      # mesh PSK (same default as the bash twin)
#     $env:MORPH_PUB / $env:MORPH_PRIV   # reuse a fixed keypair
#     $env:BUSYBOF     = 1               # cgo + BusyBOF (needs bash + cross-cc)
#     $env:NOBROWSER   = 1               # skip auto-opening the browser
# ──────────────────────────────────────────────────────────────────────────
param(
    [ValidateSet("start", "stop", "status", "sign")]
    [string]$Action = "start"
)

$ErrorActionPreference = "Stop"

# ── Config ──
$Docker    = if ($env:DOCKER)     { $env:DOCKER }     else { "docker" }
$Nodes     = if ($env:NODES)      { [int]$env:NODES } else { 4 }
$Network   = if ($env:NETWORK)    { $env:NETWORK }    else { "raccoon-mesh" }
$ImageRepo = if ($env:IMAGE_REPO) { $env:IMAGE_REPO } else { "raccoon-demo" }
$BusyBof   = ($env:BUSYBOF -eq "1")
$ReqPort   = if ($env:PORT)       { [int]$env:PORT }  else { 0 }
$NoBrowser = ($env:NOBROWSER -eq "1")
# One PSK for the whole mesh (pnet swarm key + PSK-derived topics/rendezvous +
# encrypted controller store). Every container MUST get the same value — an
# operator with a PSK and peers without one cannot complete the handshake.
$Psk       = if ($env:MESH_PSK) { $env:MESH_PSK } else { "demo-mesh-psk-for-store-encryption-32b" }

$Root    = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path))
$DemoDir = Join-Path $Root "bin\docker-demo"
$KeyEnv  = Join-Path $DemoDir "demo-key.env"
$SignPkg = "internal/sync-mesh/pkg/signing"
Set-Location $Root

# ── Host arch ──
$rawArch = if ($env:ARCH) { $env:ARCH } else { (go env GOHOSTARCH) }
switch ($rawArch) {
    { $_ -in @("x86_64", "amd64") } { $HostArch = "amd64" }
    { $_ -in @("aarch64", "arm64") } { $HostArch = "arm64" }
    default { Write-Host "  [x] unsupported ARCH '$rawArch'" -ForegroundColor Red; exit 1 }
}

$Amd64Nodes = if ($env:AMD64_NODES) { [int]$env:AMD64_NODES } else { 0 }
if ($Amd64Nodes -gt $Nodes) { $Amd64Nodes = $Nodes }
if ($Amd64Nodes -lt 0) { $Amd64Nodes = 0 }

$script:Pub  = ""
$script:Priv = ""
$script:Cgo  = $false
$script:Cc   = ""
$script:BaseImage = "alpine"
$script:GraphPort = 0

# ═══════════════════════════════════════════════════════════════════════════
#  Windows-specific: find a host port outside Hyper-V excluded ranges
# ═══════════════════════════════════════════════════════════════════════════
function Find-FreePort {
    param([int]$Preferred = 0, [int]$RangeStart = 9090, [int]$RangeEnd = 9200)

    $excluded = @()
    try {
        $raw = netsh interface ipv4 show excludedportrange protocol=tcp 2>&1
        foreach ($line in $raw) {
            if ($line -match '^\s+(\d+)\s+(\d+)') {
                $excluded += @{ Start = [int]$Matches[1]; End = [int]$Matches[2] }
            }
        }
    } catch {}

    $isExcluded = {
        param([int]$p)
        foreach ($r in $excluded) {
            if ($p -ge $r.Start -and $p -le $r.End) { return $true }
        }
        return $false
    }

    if ($Preferred -gt 0 -and -not (& $isExcluded $Preferred)) {
        try {
            $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Preferred)
            $listener.Start(); $listener.Stop()
            return $Preferred
        } catch {}
    }

    for ($p = $RangeStart; $p -le $RangeEnd; $p++) {
        if (& $isExcluded $p) { continue }
        try {
            $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $p)
            $listener.Start(); $listener.Stop()
            return $p
        } catch { continue }
    }
    Write-Host "  [x] no free port in $RangeStart-$RangeEnd" -ForegroundColor Red; exit 1
}

# ═══════════════════════════════════════════════════════════════════════════
#  UI helpers
# ═══════════════════════════════════════════════════════════════════════════
function Write-Banner {
    Write-Host ""
    Write-Host "  +==================================================+" -ForegroundColor DarkGray
    Write-Host "  |  " -NoNewline -ForegroundColor DarkGray
    Write-Host "RACCOON'S DEN" -NoNewline -ForegroundColor Cyan
    Write-Host "  -  " -NoNewline -ForegroundColor DarkGray
    Write-Host "Live Demo (operator + $Nodes)" -NoNewline -ForegroundColor Yellow
    Write-Host "   |" -ForegroundColor DarkGray
    Write-Host "  +==================================================+" -ForegroundColor DarkGray
    Write-Host "  |  Windows-native  |  Port: auto-detect  |  socat  |" -ForegroundColor DarkGray
    Write-Host "  +==================================================+" -ForegroundColor DarkGray
    Write-Host ""
}

function Image-For-Arch([string]$arch) { return "${ImageRepo}:$arch" }

function Have-Buildx {
    & $Docker buildx version 2>&1 | Out-Null
    return ($LASTEXITCODE -eq 0)
}

# ── Keypair ──
function Resolve-Keypair {
    if ($env:MORPH_PUB -and $env:MORPH_PRIV) {
        $script:Pub = $env:MORPH_PUB; $script:Priv = $env:MORPH_PRIV
        Write-Host "  [keys] Using keypair from environment." -ForegroundColor DarkGray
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

# ── BusyBOF (identical to cross-platform twin) ──
function Prepare-BusyBof([string]$arch) {
    $script:Cgo = $false; $script:Cc = ""; $script:BaseImage = "alpine"
    if (-not $BusyBof) { return }
    $bash = Get-Command bash -ErrorAction SilentlyContinue
    if (-not $bash) {
        Write-Host "  [busybof/$arch] no 'bash' on PATH - falling back to static build." -ForegroundColor Yellow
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
        Write-Host "  [busybof/$arch] no cross-compiler found - falling back to static build." -ForegroundColor Yellow
        return
    }
    Write-Host "  [busybof/$arch] Building BOF objects (CC=$cc)..." -ForegroundColor DarkGray
    $env:CC_AARCH64 = $cc; $env:CC_X64 = $cc
    & $bash.Source "$Root/scripts/build/build-busybof.sh" $flag $bbflag 2>&1 | Out-Null
    $ok = ($LASTEXITCODE -eq 0)
    Remove-Item Env:\CC_AARCH64 -ErrorAction SilentlyContinue
    Remove-Item Env:\CC_X64 -ErrorAction SilentlyContinue
    if (-not $ok) {
        Write-Host "  [busybof/$arch] build failed - falling back to static build." -ForegroundColor Yellow
        return
    }
    $dir = if ($arch -eq "arm64") { "arm64" } else { "x64" }
    if (-not (Test-Path "$Root/pkg/bof/busybof/bofs/$dir/*.o")) {
        Write-Host "  [busybof/$arch] no .o objects produced - falling back to static build." -ForegroundColor Yellow
        return
    }
    $script:Cgo = $true; $script:Cc = $cc; $script:BaseImage = "debian"
    Write-Host "  [ok] BusyBOF objects ready (CC=$cc, glibc/debian base)" -ForegroundColor Green
}

# ── Build image for one arch ──
function Build-Image-For-Arch([string]$arch) {
    $outdir = Join-Path $DemoDir $arch
    $img = Image-For-Arch $arch
    New-Item -ItemType Directory -Path $outdir -Force | Out-Null
    Prepare-BusyBof $arch

    Write-Host "  [build] Cross-compiling rascal + controller (linux/$arch) with baked pubkey..." -ForegroundColor DarkGray
    $ld = "-s -w -X $SignPkg.publicKeyB64=$($script:Pub)"

    $env:GOOS = "linux"; $env:GOARCH = $arch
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

function Build-Binaries {
    if (-not (Build-Image-For-Arch $HostArch)) {
        Write-Host "  [x] host-arch build failed - cannot continue" -ForegroundColor Red; exit 1
    }
    if ($Amd64Nodes -gt 0 -and $HostArch -ne "amd64") {
        if (-not (Have-Buildx)) {
            Write-Host "  [amd64] docker buildx not available - falling back to all-$HostArch." -ForegroundColor Yellow
            $script:Amd64Nodes = 0
        } elseif (-not (Build-Image-For-Arch "amd64")) {
            Write-Host "  [amd64] image build failed - falling back to all-$HostArch." -ForegroundColor Yellow
            $script:Amd64Nodes = 0
        }
    }
}

# ═══════════════════════════════════════════════════════════════════════════
#  Teardown — includes graph-proxy sidecar
# ═══════════════════════════════════════════════════════════════════════════
function Teardown {
    $names = @("operator", "graph-proxy")
    for ($i = 1; $i -le $Nodes; $i++) { $names += "rascal-$i" }
    foreach ($c in $names) { & $Docker rm -f $c 2>$null | Out-Null }
}

# ═══════════════════════════════════════════════════════════════════════════
#  Start mesh — operator publishes only the p2p port; graph uses a sidecar
# ═══════════════════════════════════════════════════════════════════════════
function Start-Mesh {
    Teardown
    & $Docker network create $Network 2>$null | Out-Null

    $opImg = Image-For-Arch $HostArch
    Write-Host "  [mesh] Starting operator (linux/$HostArch, DHT bootstrap, fixed identity)..." -ForegroundColor DarkGray
    & $Docker run -d --name operator --network $Network --restart unless-stopped `
        --platform "linux/$HostArch" `
        -p "127.0.0.1:4001:4001" `
        -e "MESH_PSK=$Psk" `
        $opImg --discovery dht --port 4001 --identity /identity.key --relay --debug | Out-Null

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
    Write-Host "  [mesh] Starting $Nodes rascal peers (bootstrap -> operator)..." -ForegroundColor DarkGray
    for ($i = 1; $i -le $Nodes; $i++) {
        $rarch = $HostArch
        if ($i -le $Amd64Nodes) { $rarch = "amd64" }
        $rimg = Image-For-Arch $rarch
        & $Docker run -d --name "rascal-$i" --network $Network --restart unless-stopped `
            --platform "linux/$rarch" `
            -e "MESH_PSK=$Psk" `
            $rimg --discovery dht --bootstrap $boot --relay --debug | Out-Null
        Write-Host "  [ok] rascal-$i up (linux/$rarch)" -ForegroundColor Green
    }
}

# ═══════════════════════════════════════════════════════════════════════════
#  Start graph — socat inside operator + alpine sidecar for host port
# ═══════════════════════════════════════════════════════════════════════════
function Start-Graph {
    Write-Host "  [graph] Launching controller graph UI + auto sign-in inside operator..." -ForegroundColor DarkGray

    # Write the operator private key to a file over STDIN (off the process argv),
    # mode 600. Its public half is baked in, so signing in here authenticates the
    # whole controller - REPL and graph UI alike.
    $script:Priv | & $Docker exec -i operator sh -c 'umask 077; cat > /op.key'
    & $Docker exec -d operator sh -c `
        '{ sleep 4; echo "sign -path /op.key"; sleep infinity; } | controller --graph --audit /tmp/audit.jsonl > /tmp/controller.log 2>&1'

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
    Write-Host "  [ok] graph UI internal port: $gport" -ForegroundColor Green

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
        Write-Host "  [!] sign-in not yet confirmed - paste the private key above into the UI's sign-in" -ForegroundColor Yellow
    }

    # Bridge: socat inside operator listens on a fixed port, forwarding to the
    # ephemeral graph port.  An alpine sidecar publishes that to the Windows host.
    $bridgePort = 18666
    & $Docker exec -d operator sh -c "socat TCP-LISTEN:${bridgePort},fork,reuseaddr TCP:127.0.0.1:${gport}"

    # Get operator container IP on the mesh network.
    $opIp = (& $Docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' operator).Trim()
    if (-not $opIp) {
        Write-Host "  [x] could not determine operator IP" -ForegroundColor Red; return
    }

    # Find a host port that Windows doesn't block (Hyper-V excluded ranges).
    $hostPort = Find-FreePort -Preferred $ReqPort -RangeStart 9090 -RangeEnd 9200
    $script:GraphPort = $hostPort

    Write-Host "  [graph] Starting sidecar proxy (host :$hostPort -> operator :$bridgePort)..." -ForegroundColor DarkGray
    & $Docker run -d --name graph-proxy --network $Network `
        -p "127.0.0.1:${hostPort}:${hostPort}" `
        --entrypoint sh alpine -c "apk add --no-cache socat >/dev/null 2>&1 && exec socat TCP-LISTEN:${hostPort},fork,reuseaddr TCP:${opIp}:${bridgePort}" | Out-Null

    # Verify the sidecar started.
    Start-Sleep -Seconds 3
    $proxyUp = (& $Docker ps --filter name=graph-proxy --format "{{.Status}}" 2>$null)
    if (-not $proxyUp) {
        Write-Host "  [x] graph-proxy sidecar failed to start" -ForegroundColor Red
        & $Docker logs graph-proxy 2>&1 | Select-Object -Last 5
        return
    }
    Write-Host "  [ok] graph UI bridged: http://127.0.0.1:$hostPort -> operator :$gport" -ForegroundColor Green
}

# ═══════════════════════════════════════════════════════════════════════════
#  Auto-sign the operator key
# ═══════════════════════════════════════════════════════════════════════════
function Sign-Operator {
    Write-Host "  [sign] Authenticating operator key..." -ForegroundColor DarkGray
    $out = & $Docker exec operator sh -c "echo 'sign $($script:Priv)' | controller" 2>&1
    $clean = $out -replace "\x1b\[[0-9;]*m",""
    if ($clean -match "Signed in as operator") {
        Write-Host "  [ok] operator signed in" -ForegroundColor Green
    } else {
        Write-Host "  [!] sign-in may have failed (check controller)" -ForegroundColor Yellow
    }
}

# ── Morph recipe ──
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

# ═══════════════════════════════════════════════════════════════════════════
#  Actions
# ═══════════════════════════════════════════════════════════════════════════
function Do-Start {
    Write-Banner
    New-Item -ItemType Directory -Path $DemoDir -Force | Out-Null
    Resolve-Keypair
    Show-Keypair
    Build-Binaries
    Start-Mesh
    Start-Graph
    Sign-Operator
    Print-Morph-Recipe

    Write-Host "  ────────────────────────────────────────────────────" -ForegroundColor DarkGray
    Write-Host "  Graph UI   http://127.0.0.1:$($script:GraphPort)" -ForegroundColor Cyan
    Write-Host "  Topology   http://127.0.0.1:$($script:GraphPort)/topology" -ForegroundColor Cyan
    Write-Host "  Files      http://127.0.0.1:$($script:GraphPort)/files" -ForegroundColor Cyan
    Write-Host "  Nodes      operator + ${Nodes}x linux/$HostArch rascals" -ForegroundColor Cyan
    Write-Host "  Controller $Docker exec -it operator controller" -ForegroundColor Cyan
    Write-Host "  ────────────────────────────────────────────────────" -ForegroundColor DarkGray
    Write-Host "  Stop with: .\scripts\docker-live-demo-windows.ps1 -Action stop" -ForegroundColor DarkGray
    Write-Host ""

    if (-not $NoBrowser -and $script:GraphPort -gt 0) {
        Write-Host "  [browser] Opening graph UI..." -ForegroundColor DarkGray
        Start-Process "http://127.0.0.1:$($script:GraphPort)"
    }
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
    & $Docker ps --filter "name=operator" --filter "name=rascal-" --filter "name=graph-proxy" `
        --format "  {{.Names}}`t{{.Status}}`t{{.Ports}}" 2>$null
    Write-Host ""

    # Show peer count from operator.
    $peerLine = & $Docker exec operator sh -c 'echo peers | controller 2>/dev/null' 2>$null `
        | Select-String "Connected peers"
    if ($peerLine) {
        $clean = "$peerLine" -replace "\x1b\[[0-9;]*m",""
        Write-Host "  $clean" -ForegroundColor Cyan
    }

    if (Test-Path $KeyEnv) {
        Write-Host ""
        foreach ($line in (Get-Content $KeyEnv)) {
            if ($line -match '^MORPH_PUB=(\S+)')  { Write-Host "  Public key:  $($Matches[1])" -ForegroundColor DarkGray }
            if ($line -match '^MORPH_PRIV=(\S+)') { Write-Host "  Private key: $($Matches[1])" -ForegroundColor DarkGray }
        }
        Write-Host "  Key file:    $KeyEnv" -ForegroundColor DarkGray
    }

    # Detect graph port from running proxy.
    $ports = & $Docker port graph-proxy 2>$null
    if ($ports) {
        $m = [regex]::Match("$ports", ':(\d+)$')
        if ($m.Success) {
            Write-Host "  Graph UI:    http://127.0.0.1:$($m.Groups[1].Value)" -ForegroundColor Cyan
        }
    }
    Write-Host ""
}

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
    Sign-Operator
    Print-Morph-Recipe
}

# ── Main dispatch ──
switch ($Action) {
    "start"  { Do-Start }
    "stop"   { Do-Stop }
    "status" { Do-Status }
    "sign"   { Do-Sign }
}
