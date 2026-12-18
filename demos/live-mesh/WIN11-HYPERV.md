# Raccoon's Den — Windows 11 / Hyper-V Demo Setup

Deploy a rascal to a local Hyper-V VM and connect via the controller.

## Prerequisites

- Windows 11 with Hyper-V enabled
- Go toolchain installed
- A running Hyper-V VM with PowerShell remoting (Integration Services)

## 1. Generate an operator key (required — signing is fail-closed)

The source ships with **no default signing key** (`pkg/signing/signing.go` bakes an empty
`publicKeyB64`), and command verification is **fail-closed**: a rascal built without an
operator public key rejects *every* remote command. So before building, generate a keypair
and note both halves:

```powershell
cd X:\GitHub\raccoons-den
go run ./cmd/morphkey gen       # prints an Ed25519 PUBLIC key and PRIVATE key (base64)
```

Keep the **public** key for the build below and the **private** key for step 8. Never commit
the private key or put it on a process argv.

> The old baked default key was burned (commit `9d78c50`) but is still recoverable from git
> history — do **not** rely on a keyless build "just working" like older demos did.

## 2. Build the Rascal (bake the operator public key)

Both the VM rascal **and** the local rascal (step 5) must be built with the **same** public
key so they share one trust anchor:

```powershell
cd X:\GitHub\raccoons-den
$env:GOOS="windows"
$env:GOARCH="amd64"
$PUB="<PUBLIC-key-from-step-1>"
go build -ldflags "-X internal/sync-mesh/pkg/signing.publicKeyB64=$PUB" -o rascal.exe ./rascal/
$env:GOOS=""
$env:GOARCH=""
```

## 2. Deploy to VM (Admin PowerShell)

Open an **elevated** PowerShell and create a session to the VM:

```powershell
$cred = New-Object PSCredential("vagrant", (ConvertTo-SecureString "vagrant" -AsPlainText -Force))
$s = New-PSSession -VMName "DetonationChamber" -Credential $cred
```

Copy the rascal binary via the PSSession (bypasses Integration Services file copy issues):

```powershell
$bytes = [IO.File]::ReadAllBytes("X:\GitHub\raccoons-den\rascal.exe")
Invoke-Command -Session $s -ScriptBlock { param($b) [IO.File]::WriteAllBytes("C:\Users\vagrant\Desktop\rascal.exe", $b) } -ArgumentList (,$bytes)
```

## 3. Start the Rascal on the VM

```powershell
Invoke-Command -Session $s -ScriptBlock {
    Stop-Process -Name rascal -Force -ErrorAction SilentlyContinue
    Start-Sleep 1
    $p = Start-Process "C:\Users\vagrant\Desktop\rascal.exe" `
        -ArgumentList "--port","4001","--relay" `
        -RedirectStandardError "C:\Users\vagrant\Desktop\rascal.log" `
        -PassThru
    Start-Sleep 2
    Get-Content "C:\Users\vagrant\Desktop\rascal.log"
    "PID: $($p.Id)"
}
```

Note the **Peer ID** from the output (starts with `12D3KooW...`).

Get the VM's IP address:

```powershell
Invoke-Command -Session $s -ScriptBlock {
    Get-NetIPAddress -AddressFamily IPv4 |
        Where-Object { $_.IPAddress -notlike "127.*" } |
        Select-Object IPAddress, InterfaceAlias
}
```

## 4. Start the Local Rascal

In a new terminal. Bake the **same** operator public key from step 1 so the local rascal
shares the trust anchor with the VM rascal (a keyless `go run` is fail-closed and rejects
every command):

```powershell
cd X:\GitHub\raccoons-den
$PUB="<PUBLIC-key-from-step-1>"
go run -ldflags "-X internal/sync-mesh/pkg/signing.publicKeyB64=$PUB" ./rascal/ --port 4002 --relay
```

## 5. Start the Controller

In another terminal:

```powershell
cd X:\GitHub\raccoons-den
go run ./controller/
```

## 6. Connect to the VM

In the controller prompt, connect using the VM's IP and Peer ID:

```
connect /ip4/<VM-IP>/tcp/4001/p2p/<PEER-ID>
```

Example:

```
connect /ip4/172.24.21.185/tcp/4001/p2p/12D3KooWCwrG6mZvzgUQsWoVdcjGkgBSJfs42qnAJrZrPgUdB5RF
```

## 7. Open the Graph View

```
graph on
```

The topology view opens in the browser. Right-click on the VM node for System Info, Processes, RDP Connect, etc.

## 8. Sign In (for remote commands)

To execute commands on the VM node, sign in with the **private** key that matches the public
key you baked in steps 1–4. Commands are Ed25519-signed and verified fail-closed against that
baked key; a mismatched or missing key means every command is rejected.

```
sign <PRIVATE-key-from-step-1>
```

Prefer a key file over pasting the raw private key (`sign -path <keyfile>`), or export it as
`$APP_SYNC_KEY` before starting the controller so it never appears on a command line.

## Docker mesh demo (alternative)

`docker-live-demo-windows.ps1` is a Windows-native variant of the Docker mesh demo that
handles Hyper-V port exclusions, graph UI proxying, and operator auto-sign — it
lives right next to this file.

```powershell
.\docker-live-demo-windows.ps1 -Action start   # build + mesh + graph + browser
.\docker-live-demo-windows.ps1 -Action status   # peers, keys, graph URL
.\docker-live-demo-windows.ps1 -Action stop     # teardown
```

### Windows-specific workarounds baked in

| Issue | Workaround |
|---|---|
| **Hyper-V excluded port ranges** | `Find-FreePort` probes `netsh interface ipv4 show excludedportrange` and finds a port outside all reserved ranges (default scan 9090–9200) |
| **Graph UI ephemeral port** | The controller graph UI binds to a random port inside the operator container. A socat bridge (port 18666) inside the operator + an alpine sidecar container publishes the chosen host port |
| **IPC socket stale state** | On container restart `/tmp/dbus-0` persists from the old process. The image includes both rascal and controller, so no `docker cp` is needed; a fresh start avoids the stale PID race |
| **PSK on cmdline** | **Known gap (O-1)** — demo passes `--psk` on argv, visible in `/proc/1/cmdline`. Production deployments should use `-e MESH_PSK=…` instead |

## Container OPSEC audit

A live audit of the rascal container (2026-09-09) found 10 passing checks and 7 open findings.
See [OpSec and Honesty Contract — container audit](../../docs/wiki/OpSec-and-Honesty-Contract.md#live-container-audit-2026-09-09) for the full results.

Key open items: PSK visible in cmdline (O-1), process name not disguised (O-2), Go import paths
in binary (O-4). The disguise module exists but is not wired into the rascal startup.

## Troubleshooting

- **Copy-VMFile fails**: Use the PSSession byte-copy method from step 2 instead.
- **`&&` syntax error**: PowerShell 5.1 does not support `&&`. Run commands on separate lines.
- **Rascal not visible**: Ensure both rascals can reach each other on the network (check firewall for TCP 4001/4002).
- **No peer after connect**: Verify the VM's IP is reachable with `Test-NetConnection <VM-IP> -Port 4001`.
- **Port 8666 blocked**: Hyper-V excludes large port ranges. Use `docker-live-demo-windows.ps1` which auto-detects a free port, or check ranges manually with `netsh interface ipv4 show excludedportrange protocol=tcp`.
- **Graph UI empty page**: The alpine proxy sidecar needs a few seconds to install socat. If the page is blank, wait 3–5 seconds and reload.
