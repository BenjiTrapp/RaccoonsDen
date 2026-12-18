// Package rlysibling launches the relay-capable SIBLING KIT on the host the
// running agent is already on, and reaps it again.
//
// WHY A SIBLING EXISTS AT ALL. The transport set is fixed at process start —
// rascal/transport_flags.go parses -transport once, and pkg/node builds its
// listen addresses from it once — so a rascal that came up on tcp can never be
// made to open a relay tunnel later. Nothing short of a new process changes
// that. The alternative, baking the relay into every kit, is the one this
// project refuses: the relay front end's hostname and the two API paths are the
// strongest YARA material the feature produces, and the relayalt build tag
// exists precisely so they are ABSENT from artefacts that never use them.
//
// So the capability is DELIVERED. The running agent launches a second rascal,
// built -tags relayalt and started -transport rly+tcp, and the two meet on the
// local mesh over 127.0.0.1. That is not a new bridging concept: rly+tcp is the
// bridge posture that already shipped, applied on one host. The parent needs no
// relay capability and no change — see TestParentNeedsNoRelayCapability, which
// is half proved by this package compiling untagged at all.
//
// IT IS A PROCESS, NOT AN IN-MEMORY LOAD, and that is a decision rather than an
// implementation detail. pkg/bof's loaders share ONE execution slot
// (pkg/bof/inflight.go; CLAUDE.md pitfall 14) because the Beacon API's output
// buffer, data parser and format buffer are all process-global, and every
// long-running load therefore needs a bounded wait. A tunnel is long-running BY
// DEFINITION, so routing it through that slot would block every other in-memory
// capability for the length of the engagement — the exact failure the VNC BOF's
// bounded accept() was added to prevent, with no bound that could help here. A
// separate process also keeps the relay's crash domain off the implant: a
// sibling that dies takes its own allocation with it and nothing else.
//
// THE THREE HONEST COSTS, none of which this package can remove:
//
//  1. A SECOND PROCESS IS A BEHAVIOURAL SIGNATURE, and it is the loudest thing
//     this whole feature produces — louder than the transport's traffic and
//     louder than the credential pair, because it is a process RELATIONSHIP and
//     EDR telemetry reads those well. ProcessShape is the description written
//     for the author of the paired rule, deliberately in one place so the rule
//     and the launcher cannot describe different shapes.
//  2. THE SIBLING BINARY IS ITS OWN ARTEFACT, carrying the relay strings by
//     necessity — it exists to carry them. That is why Capset is the narrowest
//     profile there is: the sibling must carry the relay strings and nothing
//     else, since on two of three target OSes it is a file a defender can find.
//  3. DELIVERY IS OS-ASYMMETRIC. Fileless launch is memfd, a Linux facility.
//     On Windows and macOS the image is written to a file, the Handle NAMES
//     that file so the operator can clean up, and Close removes it. The
//     asymmetry is a property of the platform and is reported rather than
//     averaged away.
package rlysibling

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Transport is the mode the sibling is ALWAYS started in, and it is passed
// explicitly rather than left to the kit's baked profile.
//
// The explicit flag is load-bearing, not belt-and-braces: a kit baked
// `-transport rly` is relay-ONLY, has no TCP leg, and could therefore never
// dial 127.0.0.1 to meet its parent. An explicit -transport overrides the
// profile's transport and leaves the profile's rly_* settings in force (the
// rascal's resolve/fillRly do exactly that), so forcing the bridge posture
// costs the operator none of the posture they baked.
const Transport = "rly+tcp"

// BuildTag is the tag the sibling kit is compiled with. It is named here for
// the operator-facing recipe only; kitgen DERIVES it from --transport
// (kitgen/transport.go meshTags), which is why BuildRecipe does not pass it by
// hand — a hand-passed tag that disagreed with the transport is the one kind of
// relay kit that compiles and cannot run.
const BuildTag = "relayalt"

// Capset is the capability profile the sibling kit is built with: the narrowest
// one pkg/capset has, keeping `core` and no gateable group at all.
//
// THE REASONING, since this is the task's re-homed requirement and a bare name
// would not carry it. pkg/capset's own doc for this profile already names the
// case — "a pure relay/forward node" — and `core` is not empty: the mesh and
// its transports, the bridge, the IPC plane, the lifecycle verbs and the
// forwarding commands (socks, forward, tunnel, exfil, the --via plumbing) are
// all ungated. A route needs exactly those and nothing more, which is why the
// answer to "what does it keep" is `core` and the justification is per DROPPED
// group rather than per kept one:
//
//   - lateral, because `rly deliver` ITSELF lives in that group, so a sibling
//     BUILT TO BuildRecipe cannot deliver a sibling — the autonomous-propagation
//     shape P5 forbids. THE HONEST SCOPE OF THAT CLAIM, because an earlier
//     version of this comment overstated it: it is a property of the BUILD and
//     not an enforced check. CheckImage reads the image's magic bytes and
//     nothing else — a launcher cannot read the capset of an image it is handed
//     — so a `full`-capset kit passed to `rly deliver --kit` comes up with
//     `rly deliver` and the inherited $MESH_PSK and can deliver again. What
//     bounds propagation is therefore build discipline PLUS the mandatory
//     default-deny --scope allowlist on every hop: no hop happens without an
//     operator naming the host it lands on, which is the autonomy property P5
//     actually asks for. It is not a structural absence and must not be
//     described as one.
//   - bof, because it is the one group whose whole purpose is to re-widen a
//     narrow build at runtime. Keeping it would make "narrow" a claim about the
//     string table only — and dropping it is what removes CreateRemoteThread
//     and VirtualAllocEx from the artefact (scripts/check-profiles.sh asserts
//     exactly that for this profile). Since cost 2 above is unavoidable, every
//     API string the sibling does NOT carry is one fewer reason for that file
//     to be classified.
//   - tap/media, because a node that exists to be a route has no business
//     holding a capture plane.
//   - creds, because nothing on the sibling should be able to read a secret.
//   - recon/netintel/cloud/vmloot/mail/ioring/privesc/relay, because a bridge
//     does not enumerate, loot, phish or relay authentication.
//
// The price is stated rather than hidden: the sibling is a CLOSED BOX. It
// cannot be extended on target, and anything the operator wants done on that
// host is done through the parent — or `--via` the sibling, which is what a
// route is for. pkg/rlysibling/capset_test.go turns each clause above into an
// assertion, including one that fails if a fourteenth capability group is ever
// added without a decision about it.
const Capset = "sleeper"

// DefaultName is argv[0] as the sibling sees it, the memfd label on Linux, and
// the temp-file base name elsewhere.
//
// IT IS DELIBERATELY NOT A PLAUSIBLE SYSTEM NAME, and that is the opposite of
// the intuition. A fake `systemd-udevd` on a host whose distro has no such unit
// — or two of them in the process table — is a SHARPER signal than an
// obviously-temporary name, because it invites a comparison with the real thing
// and loses. Only the operator knows what is plausible on the host, so the
// default is the repo's existing fileless placeholder and `rly deliver --as`
// is how a better one gets chosen.
const DefaultName = "a.out"

// MaxKitSize caps the image this package will stage. A rascal kit measures tens
// of megabytes and is held in memory for the length of the launch, so the cap
// is generous; its job is to turn "the operator pointed --from at a 40 GB disk
// image" into a refusal instead of an OOM on the target.
const MaxKitSize = 128 << 20

// CloseGrace is how long Close waits after signalling before it kills.
//
// IT EXISTS FOR THE ALLOCATION, not for tidiness. A sibling asked to stop
// releases its relay allocation on the way out, which is the whole point of the
// burst posture; killed outright it leaves the allocation to lapse on the
// server's own schedule, which is a live relay reservation with no process
// behind it. Five seconds is the same order as pkg/bof's slot deadline.
const CloseGrace = 5 * time.Second

// diagBytes is how much of the sibling's own output is kept so `rly status` can
// answer "it died, and here is what it said". The FIRST bytes are kept rather
// than the last, because a kit that refuses to start says so immediately (a bad
// -rly-signal, a missing PSK) and anything later is ordinary logging.
const diagBytes = 8 << 10

// Handle is a launched sibling. One sibling per host is the intended shape; the
// caller enforces that, because "who is in the way" is an operator-facing
// question and this package has no voice.
type Handle struct {
	// PID is the child's process id. It is the first thing a detection rule
	// keys on and the first thing an operator needs, so it is a plain field.
	PID int
	// Name is argv[0] as the sibling sees it (and the memfd label / temp-file
	// base name).
	Name string
	// Path is the file this launch WROTE, or "" when the image never touched
	// disk. It is reported rather than kept private: on Windows and macOS there
	// is an executable in a temp directory, and an operator who is not told
	// about it cannot clean it up.
	Path string
	// Fileless reports whether the image is an anonymous in-memory inode
	// (Linux memfd) rather than a file.
	Fileless bool
	// Started is when the child was execed, so `rly status` can report an
	// uptime rather than a timestamp nobody can place.
	Started time.Time

	cmd  *exec.Cmd
	dir  string // the temp directory to remove with Path, if any
	done chan struct{}

	mu      sync.Mutex
	waitErr error
	reaped  bool
	closed  bool
	diag    *capWriter
}

// CheckImage refuses an image that is not a native executable for goos, before
// anything is staged or executed.
//
// It is a separate, OS-PARAMETERISED function rather than a check inside the
// platform launcher so that every target's answer is reachable from one host —
// a kit built for the wrong OS otherwise fails at exec with a message about a
// path, which tells the operator nothing about the actual mistake.
//
// WHAT IT DOES NOT CHECK, because the Capset comment above depends on it: the
// image's CAPABILITY SET. These are magic bytes and a size cap. Nothing here
// can tell a `sleeper` kit from a `full` one, so "a sibling cannot deliver a
// sibling" is a property of a kit built to BuildRecipe and not something this
// function enforces.
func CheckImage(bin []byte, goos string) error {
	if len(bin) == 0 {
		return fmt.Errorf("sibling: empty image")
	}
	if len(bin) > MaxKitSize {
		return fmt.Errorf("sibling: image is %d MiB, over the %d MiB cap", len(bin)>>20, MaxKitSize>>20)
	}
	if len(bin) < 4 {
		return fmt.Errorf("sibling: image is %d bytes, too short to be an executable", len(bin))
	}
	switch goos {
	case "windows":
		if bin[0] == 'M' && bin[1] == 'Z' {
			return nil
		}
		return fmt.Errorf("sibling: image is not a PE (no MZ magic) — a kit for %s is needed here", goos)
	case "darwin":
		// Both Mach-O byte orders, 64- and 32-bit. A FAT/universal image is
		// accepted too: the kernel picks the slice, and refusing one would
		// refuse a perfectly launchable kit.
		switch {
		case bytes.Equal(bin[:4], []byte{0xcf, 0xfa, 0xed, 0xfe}), // MH_MAGIC_64 LE
			bytes.Equal(bin[:4], []byte{0xce, 0xfa, 0xed, 0xfe}), // MH_MAGIC LE
			bytes.Equal(bin[:4], []byte{0xfe, 0xed, 0xfa, 0xcf}), // MH_CIGAM_64
			bytes.Equal(bin[:4], []byte{0xfe, 0xed, 0xfa, 0xce}), // MH_CIGAM
			bytes.Equal(bin[:4], []byte{0xca, 0xfe, 0xba, 0xbe}): // FAT_MAGIC
			return nil
		}
		return fmt.Errorf("sibling: image is not a Mach-O — a kit for %s is needed here", goos)
	default:
		if bytes.Equal(bin[:4], []byte{0x7f, 'E', 'L', 'F'}) {
			return nil
		}
		return fmt.Errorf("sibling: image is not an ELF — a kit for %s is needed here", goos)
	}
}

// forbiddenExtraArgs are the sibling flags an operator may NOT pass through
// `rly deliver --arg`, each with the reason it is refused — a refusal that only
// says "no" leaves the operator guessing at a workaround, and two of these have
// a workaround that is worse than the flag.
//
// The map is keyed by the flag's NAME with leading dashes stripped and folded
// to lower case, so `-psk`, `--psk`, `-PSK` and `-psk=value` are all one entry.
// Env-variable spellings are keys too: a token like `MESH_PSK=…` on a child's
// argv is the same disclosure as the flag.
var forbiddenExtraArgs = map[string]string{
	"psk": "the mesh PSK must never reach a child's argv — `ps` shows argv to every user on " +
		"the host and the controller records the command line it sent. The sibling inherits " +
		"$MESH_PSK from this process instead, which is the whole mechanism; a parent that " +
		"cannot do that is refused outright rather than having its secret copied onto argv",
	"mesh_psk":   "the mesh PSK must never reach a child's argv; it travels in the inherited environment",
	"lots-token": "a credential must never reach a child's argv, where `ps` shows it to every user on the host",
	"lots_token": "a credential must never reach a child's argv, where `ps` shows it to every user on the host",
	"token":      "a credential must never reach a child's argv, where `ps` shows it to every user on the host",
	"transport": "SiblingArgs already forces `-transport " + Transport + "`, and Go's flag package lets " +
		"a LATER occurrence win — so a second -transport would produce a sibling with no relay " +
		"leg that still reported as delivered, which is the exact failure the explicit flag " +
		"exists to prevent. The posture is not negotiable per launch; build a different kit",
	"bootstrap": "SiblingArgs already hands the sibling this agent's own loopback address, and a " +
		"later occurrence would win — so a second -bootstrap would send the sibling to meet " +
		"somebody else, or nobody, while this command reported a successful pairing",
}

// RejectExtraArg returns a refusal for an operator-supplied sibling flag that
// must not reach the child's argv, or nil when the flag is the operator's
// business.
//
// It is exported because the check has to happen TWICE and must not be two
// tables: once in `rly deliver`'s flag parser, so the operator gets the refusal
// before tens of megabytes cross the mesh, and once inside SiblingArgs, so the
// property is enforced at the boundary where argv is actually built rather than
// relying on every caller remembering. The second is the one that holds.
//
// IT MATCHES ON THE FLAG NAME AND NOT ON A SUBSTRING, because `--arg` is a list
// of flags AND their values: a bare `transport` arriving as the value of some
// other flag is the operator's business, and a substring check would refuse it.
// So a token with no `=` and no leading dash is a VALUE and passes; a token with
// either is read as a flag and its name is compared.
func RejectExtraArg(tok string) error {
	name := strings.TrimSpace(tok)
	eq := strings.IndexByte(name, '=')
	if eq >= 0 {
		name = name[:eq]
	} else if !strings.HasPrefix(name, "-") {
		return nil // a value, not a flag
	}
	name = strings.ToLower(strings.TrimLeft(name, "-"))
	if why, bad := forbiddenExtraArgs[name]; bad {
		return fmt.Errorf("sibling: --arg %s is refused: %s", name, why)
	}
	return nil
}

// SiblingArgs is the argv tail the sibling is started with: the bridge posture
// it must have, the loopback rendezvous it cannot know by itself, and whatever
// else the operator asked for.
//
// WHAT IS NOT HERE IS THE POINT. No -psk, and no token of any kind. The PSK
// seals every signaling frame, derives both rendezvous labels and names the
// multiaddr protocol, so the sibling needs it — and it arrives through the
// INHERITED ENVIRONMENT ($MESH_PSK), never on argv, which `ps` shows to every
// user on the host and which this project's own rule puts off limits. Launch
// does not set the child's environment at all; it inherits, which is the whole
// mechanism. The honest limit: an inherited environment is readable at
// /proc/<pid>/environ by the same user and by root, so this keeps the secret
// off the process LIST and out of every log and artefact — it does not hide it
// from someone who already owns the host.
//
// WHICH IS WHY `extra` IS FILTERED AND NOT APPENDED VERBATIM, and why this
// function returns an error at all. The extras are OPERATOR-controlled and land
// AFTER the forced flags, so without the filter `--arg -psk --arg <secret>`
// would put the PSK on the child's argv — breaking the rule two paragraphs up
// from the one place that is supposed to guarantee it — and `--arg -transport
// --arg tcp` would win on Go's last-occurrence rule and produce a sibling with
// no relay leg that still reported as delivered. RejectExtraArg holds both.
//
// Everything ELSE the sibling needs is baked into the kit by kitgen, which is
// why the forced list is two flags long: the posture, the lifetime, the
// signaling channel and the relay host were all decided at build time by the
// operator (see the gjallarhorn-burst preset). The two exceptions are here
// because neither can be known before the parent is running: its listen port is
// random and its peer id is its own.
func SiblingArgs(bootstrap string, extra []string) ([]string, error) {
	for _, e := range extra {
		if err := RejectExtraArg(e); err != nil {
			return nil, err
		}
	}
	args := []string{"-transport", Transport}
	if strings.TrimSpace(bootstrap) != "" {
		args = append(args, "-bootstrap", bootstrap)
	}
	return append(args, extra...), nil
}

// BuildRecipe is the kitgen command line that produces the sibling, for the
// operator-facing help and the task report. It is a string and not a builder:
// the kit is built on the operator's host, by hand, with keys and a PSK this
// process has no business templating into a shell line.
func BuildRecipe() string {
	return "kitgen generate --transport " + Transport + " --capset " + Capset +
		" --profile gjallarhorn-burst --os <goos> --arch <goarch> …\n" +
		"  (kitgen derives -tags " + BuildTag + " from the transport; the PSK comes from " +
		"$MESH_PSK in the builder's environment, never from a flag)"
}

// ProcessShape describes the parent/child process relationship a launch
// creates, per target OS.
//
// IT IS WRITTEN FOR THE AUTHOR OF THE PAIRED DETECTION RULE, which now exists
// (detection/sigma/teams_relay_sibling_process.yml, with the artefact's own
// strings in detection/yara/rly_artefact.yar). It lives next to the launcher
// so the rule and the thing it detects cannot drift into describing different
// shapes, and it is per-OS because the image's provenance — the one field a
// rule keys on hardest — differs by OS and by nothing else. Changing what the
// launcher does to a process means changing this text and then the rule; the
// rule names this function in its references for that reason.
//
// WHAT THE RULE DOES NOT HAVE is a measured false-positive rate: it has been
// run against this artefact and against no estate's telemetry at all, which is
// stated in its own falsepositives block and must not be rounded up here
// either.
//
// The shape, in the order a rule would ask for it:
//
//   - a DIRECT CHILD of the implant process, same user, same session, no shell
//     in between (os/exec, no intermediate interpreter);
//   - whose argv contains `-transport rly+tcp` and a LOOPBACK `-bootstrap`
//     multiaddr — `/ip4/127.0.0.1/tcp/…`, or `/ip6/::1/tcp/…` on a parent
//     whose loopback mesh leg is v6-only — a process being told to dial the
//     loopback address of the process that started it. BOTH FAMILIES, because
//     pkg/command/rly.go pickLoopbackAddr accepts either prefix and returns
//     whichever the parent is actually listening on: an earlier version of
//     this comment named only 127.0.0.1, the rule written from it keyed only
//     on /ip4/, and on a v6-only loopback listen set that rule was silent;
//   - which then holds a LOOPBACK TCP connection to its own parent (two local
//     processes peered over 127.0.0.1) and, at the same time, a SUSTAINED TLS
//     session to a conferencing relay on 443 while no conferencing client runs
//     on the host;
//   - with no window manager, no user session and no browser anywhere in its
//     ancestry.
//
// The pair — loopback peer plus long-lived TLS to a relay — is the part that
// does not occur by accident, and it is a stronger signal than anything on the
// wire, because it is readable from process and socket telemetry alone with no
// inspection of the relay traffic at all.
func ProcessShape(goos string) string {
	s := "PARENT/CHILD SHAPE (the loudest artefact this feature produces, and the one a " +
		"paired rule should key on): the sibling is a DIRECT child of the implant process — " +
		"same user, same session, no shell or interpreter in between — whose argv carries " +
		"`-transport " + Transport + "` and a LOOPBACK `-bootstrap` multiaddr — " +
		"`/ip4/127.0.0.1/tcp/…`, or `/ip6/::1/tcp/…` where the parent's loopback mesh leg " +
		"is v6-only; a rule that keys on only one family is silent on the other — i.e. a process " +
		"told to dial the loopback address of the process that spawned it. It then holds TWO " +
		"sockets at once: a loopback TCP connection to its own parent, and a sustained TLS " +
		"session to a conferencing relay on 443 while no conferencing client is running on " +
		"the host and nothing in its ancestry is a user session or a browser. That PAIR does " +
		"not occur by accident, and it is readable from process and socket telemetry with no " +
		"inspection of the relay traffic at all — which is why it is a stronger signal than " +
		"the transport's own traffic or even the credential fetch. "
	switch goos {
	case "linux":
		s += "On linux the image is an anonymous in-memory inode: /proc/<pid>/exe resolves to " +
			"`memfd:<label> (deleted)` and never to a file, the execve argument is the literal " +
			"path /proc/self/fd/3, and comm ends up as the fd NUMBER (\"3\") because the kernel " +
			"derives comm from the basename of the exec path — a task whose comm is a bare " +
			"integer is itself anomalous. argv[0] and the memfd label ARE operator-chosen; comm " +
			"is not."
	case "windows":
		s += "On windows there is no memfd, so the image is written to a file under the user's " +
			"temp directory and executed from there: the child has an ordinary on-disk image " +
			"path, in a temp directory, with a parent that is not an installer. That file is a " +
			"stronger and simpler artefact than anything on the network, and it is also the one " +
			"a rule can hash."
	case "darwin":
		s += "On darwin there is no memfd either, so the image is written to a file under the " +
			"temp directory and executed from there: the child has an ordinary on-disk image " +
			"path, in a temp directory, with a parent that is not an installer. Note that an " +
			"image copied byte-for-byte from a system binary is SIGKILLed by code signing, so " +
			"the file on disk is necessarily the operator's own kit and not a borrowed host " +
			"binary."
	default:
		s += "On " + goos + " fileless launch is not implemented — memfd is a Linux facility — so " +
			"assume the image lands on disk in a temp directory and is executed from there."
	}
	return s
}

// Launch stages bin and starts it as a child process.
//
// THE CONTEXT BOUNDS THE LAUNCH, NOT THE SIBLING'S LIFE. This is the one trap
// worth stating out loud: exec.CommandContext would kill the child when ctx is
// cancelled, and ctx here is a PEER COMMAND's context, which dies the moment
// `rly deliver` returns its output. A tunnel has to outlive the command that
// asked for it, so the child is started with exec.Command and the context is
// honoured only up to the exec. TestLaunchDoesNotBindTheSiblingToTheLaunchContext
// is the guard.
//
// THE CHILD INHERITS THE ENVIRONMENT, deliberately and without being given one:
// that is how $MESH_PSK reaches it without any secret touching argv. See
// SiblingArgs for the reasoning and the honest limit.
//
// args is the argv TAIL (the sibling's flags); argv[0] is DefaultName, or the
// name the caller set through LaunchAs.
func Launch(ctx context.Context, bin []byte, args []string) (*Handle, error) {
	return LaunchAs(ctx, bin, args, DefaultName)
}

// LaunchAs is Launch with an operator-chosen argv[0] / memfd label / temp-file
// base name. Launch is the shape the rest of the tree calls; this is the one
// `rly deliver --as` reaches, kept separate so the common signature stays short.
func LaunchAs(ctx context.Context, bin []byte, args []string, name string) (*Handle, error) {
	if err := CheckImage(bin, runtime.GOOS); err != nil {
		return nil, err
	}
	name = sanitizeName(name)
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("sibling: launch cancelled before staging: %w", err)
	}

	st, err := stageImage(bin, name)
	if err != nil {
		return nil, err
	}

	cmd := exec.Command(st.execPath, args...)
	// argv[0] as the payload sees it. The exec PATH stays st.execPath; only
	// what the process reports about itself changes.
	cmd.Args = append([]string{name}, args...)
	if st.file != nil {
		// ExtraFiles pins the backing fd at the child's fd 3 with CLOEXEC
		// cleared, so /proc/self/fd/3 resolves to the anonymous image at
		// execve time.
		cmd.ExtraFiles = []*os.File{st.file}
	}
	diag := &capWriter{n: diagBytes}
	cmd.Stdout = diag
	cmd.Stderr = diag

	startErr := cmd.Start()
	// The backing fd is the parent's; the child has its own copy after exec.
	// Closing it here on the memfd path is what makes the inode's only
	// remaining reference the running child's.
	if st.file != nil {
		_ = st.file.Close()
	}
	if startErr != nil {
		st.cleanup()
		return nil, fmt.Errorf("sibling: start %s: %w", st.describe(), startErr)
	}

	h := &Handle{
		PID:      cmd.Process.Pid,
		Name:     name,
		Path:     st.onDisk,
		Fileless: st.fileless,
		Started:  time.Now(),
		cmd:      cmd,
		dir:      st.dir,
		done:     make(chan struct{}),
		diag:     diag,
	}
	// One owner for Wait, for the life of the handle: calling it twice is an
	// error, and not calling it at all leaves a zombie in the process table —
	// which is exactly what TestCloseReapsTheSibling checks for.
	go func() {
		err := cmd.Wait()
		h.mu.Lock()
		h.waitErr = err
		h.reaped = true
		h.mu.Unlock()
		close(h.done)
	}()
	return h, nil
}

// Running reports whether the sibling is still alive.
func (h *Handle) Running() bool {
	select {
	case <-h.done:
		return false
	default:
		return true
	}
}

// Reaped reports whether the child has been waited for, i.e. whether it is gone
// from the process table rather than merely signalled. It is a separate question
// from Running on purpose: a killed-but-unwaited child is a zombie, still
// present to every process probe, and a Close that only signalled would pass a
// liveness test while leaving one behind.
func (h *Handle) Reaped() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.reaped
}

// Err is the sibling's exit error once it has ended, or nil while it runs or if
// it exited cleanly.
func (h *Handle) Err() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.waitErr
}

// Output is the first diagBytes the sibling wrote to stdout/stderr, so a
// sibling that refused to start can say why.
func (h *Handle) Output() string {
	if h.diag == nil {
		return ""
	}
	return strings.TrimSpace(h.diag.String())
}

// Close stops the sibling, reaps it, and removes the image it wrote.
//
// It signals first and kills only after CloseGrace, because a sibling asked to
// stop releases its relay allocation on the way out and one that is killed does
// not — see CloseGrace. It is IDEMPOTENT: `rly close` twice must not error, and
// must not signal a PID the OS has since recycled, which is why the kill path
// is skipped entirely once the child has been reaped.
func (h *Handle) Close() error {
	h.mu.Lock()
	first := !h.closed
	h.closed = true
	h.mu.Unlock()

	if first && h.cmd != nil && h.cmd.Process != nil {
		if h.Running() {
			// Signal may be unsupported (Windows has no SIGTERM); fall
			// straight through to the kill in that case.
			if err := h.signalStop(); err != nil {
				_ = h.cmd.Process.Kill()
			}
		}
		select {
		case <-h.done:
		case <-time.After(CloseGrace):
			_ = h.cmd.Process.Kill()
			<-h.done
		}
	} else if h.cmd != nil {
		// A second Close, or a handle whose child already ended: just make
		// sure the reaper has finished before we report.
		<-h.done
	}

	var err error
	if h.Path != "" {
		if rmErr := os.Remove(h.Path); rmErr != nil && !os.IsNotExist(rmErr) {
			err = fmt.Errorf("sibling: remove %s: %w", h.Path, rmErr)
		}
	}
	if h.dir != "" {
		if rmErr := os.RemoveAll(h.dir); rmErr != nil && !os.IsNotExist(rmErr) && err == nil {
			err = fmt.Errorf("sibling: remove %s: %w", h.dir, rmErr)
		}
	}
	return err
}

// Describe is the operator-facing report `rly status` prints. It names the
// image's provenance in both directions — the anonymous inode on Linux, the
// FILE PATH everywhere else — because the path is the artefact the operator has
// to clean up and a report that omitted it would be the OS asymmetry hidden
// rather than stated.
func (h *Handle) Describe() string {
	var b strings.Builder
	state := "running"
	if !h.Running() {
		state = "exited"
		if err := h.Err(); err != nil {
			state += " (" + err.Error() + ")"
		}
	}
	fmt.Fprintf(&b, "relay sibling: %s\n", state)
	fmt.Fprintf(&b, "  pid       : %d\n", h.PID)
	fmt.Fprintf(&b, "  argv[0]   : %s\n", h.Name)
	fmt.Fprintf(&b, "  transport : %s (bridge: relay leg + a TCP leg for the loopback pairing)\n", Transport)
	fmt.Fprintf(&b, "  uptime    : %s (started %s)\n", time.Since(h.Started).Round(time.Second), h.Started.Format(time.RFC3339))
	if h.Fileless {
		fmt.Fprintf(&b, "  image     : anonymous in-memory inode (memfd) — nothing to clean up on disk\n")
	} else {
		fmt.Fprintf(&b, "  image     : %s  ⚠ ON DISK — `rly close` removes it; a crashed parent does not\n", h.Path)
	}
	if out := h.Output(); out != "" {
		fmt.Fprintf(&b, "  said      : %s\n", strings.ReplaceAll(out, "\n", "\n              "))
	}
	fmt.Fprintf(&b, "  %s\n", ProcessShape(runtime.GOOS))
	return strings.TrimRight(b.String(), "\n")
}

// sanitizeName keeps a caller-supplied name usable as a memfd label, an argv[0]
// and a path component. A NUL byte is illegal in all three; the kernel caps a
// memfd name at MFD_NAME_MAX_LEN (249), so an over-long name degrades softly
// rather than failing the whole launch with EINVAL.
func sanitizeName(name string) string {
	name = strings.ReplaceAll(strings.TrimSpace(name), "\x00", "")
	// A path separator is fine in a memfd label (it makes a path-like
	// masquerade possible) but not in the temp-file base name the non-Linux
	// path builds, so it is dropped for both — one name, one meaning.
	name = strings.ReplaceAll(name, "/", "")
	name = strings.ReplaceAll(name, "\\", "")
	if name == "" {
		name = DefaultName
	}
	if len(name) > 249 {
		name = name[:249]
	}
	return name
}

// capWriter keeps the FIRST n bytes written to it and discards the rest. It is
// mutex-guarded because os/exec copies stdout and stderr from two goroutines
// into the same writer here, and the reader is whichever goroutine ran
// `rly status`.
type capWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
	n   int
}

func (w *capWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if room := w.n - w.buf.Len(); room > 0 {
		if len(p) < room {
			room = len(p)
		}
		w.buf.Write(p[:room])
	}
	return len(p), nil // never short-write: a full buffer must not stall the child
}

func (w *capWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// staged is the result of putting an image somewhere executable. The platform
// halves (launch_linux.go, launch_other.go) differ ONLY in this; the exec
// harness above is identical, which is what keeps the OS asymmetry to one
// function and one sentence in ProcessShape.
type staged struct {
	execPath string   // what exec is handed
	file     *os.File // the backing fd to pin at the child's fd 3, or nil
	onDisk   string   // the file written, or "" when fileless
	dir      string   // a temp directory to remove with it, or ""
	fileless bool
}

func (s staged) describe() string {
	if s.fileless {
		return "anonymous in-memory image"
	}
	return s.onDisk
}

func (s staged) cleanup() {
	if s.file != nil {
		_ = s.file.Close()
	}
	if s.dir != "" {
		_ = os.RemoveAll(s.dir)
	} else if s.onDisk != "" {
		_ = os.Remove(s.onDisk)
	}
}
