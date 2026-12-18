package capmod_test

// The conformance vectors: the module plane's wire contract, written down as
// data. Everything built in this package — the frame codec, the host-service
// envelopes, the baked table, the task/result encoding and the module envelope —
// is a contract that a second implementation (the Rust core) must honour byte
// for byte. "Do what the Go source does" is not a specification a second
// implementation can be tested against, so this file turns the Go behaviour
// into testdata/vectors.json, and BOTH implementations are checked against that
// file. It follows the precedent of pkg/keyderiv/golden_test.go.
//
// The emitter lives in a test, not in a cmd/, on purpose, and the reason is
// stated here rather than behind a reference. This comment used to cite a
// numbered ruling from a plan ledger under .superpowers/, which is gitignored:
// the number resolved nowhere for any reader of the shipped tree, which is what
// docs' ruling-register contract objects to. The
// byte-comparable module envelope needs a caller-chosen AES-GCM nonce, and a
// nonce reused under one key breaks the cipher, so that path is unexported and
// reachable only through export_test.go. Keeping the emitter in a _test.go file
// is what keeps it that way: no production package can call it by accident, and
// none of this ships in an implant.
//
// Regenerate with:
//
//	go test ./pkg/capmod/ -run TestVectorsFileIsCurrent -update
//
// Do not "fix" a red conformance test by regenerating. A red
// TestGoCodecMatchesTheCommittedVectors means the Go codec no longer speaks the
// contract the other implementation was built against; regenerate only for a
// deliberate, versioned change to the contract.
//
// Determinism: nothing here reads a clock or a random source, and no output
// depends on map iteration order (the one map, HostCall.Args, is sorted by
// encoding/json). Ed25519
// signatures are deterministic, AES-GCM is deterministic for a fixed nonce,
// argon2id is deterministic, and every list is built in source order. The output
// of two runs on unchanged code is byte-identical.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"internal/sync-mesh/pkg/capmod"
	"internal/sync-mesh/pkg/keyderiv"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json from the current codec")

const vectorsPath = "testdata/vectors.json"

// Vectors is the whole file.
type Vectors struct {
	Note       string      `json:"note"`
	WireShapes []WireShape `json:"wire_shapes"`
	Constants  Constants   `json:"constants"`
	Frames     []FrameVec  `json:"frames"`
	Svc        []SvcVec    `json:"svc"`
	Dial       []DialVec   `json:"dial"`
	Baked      []BakedVec  `json:"baked"`
	Tasks      []TaskVec   `json:"tasks"`
	// Invocations pin the transport: which channel the task and the result
	// travel on, in what order relative to host-service traffic, and what the
	// agent concludes. Without them "task" and "result" are shapes with no
	// stated way to move.
	Invocations []InvocationVec `json:"invocations"`
	Envelopes   []EnvelopeVec   `json:"envelopes"`
}

// Constants are the numbers and names the vectors rely on. They are in the file
// so an implementer does not have to read Go to learn them.
type Constants struct {
	MaxFrame       int      `json:"max_frame"`
	FrameHeader    string   `json:"frame_header"`
	ModuleMagicHex string   `json:"module_magic_hex"`
	SealKeyLabel   string   `json:"seal_key_label"`
	NonceBytes     int      `json:"nonce_bytes"`
	TagBytes       int      `json:"tag_bytes"`
	SignatureBytes int      `json:"signature_bytes"`
	ClassNone      int      `json:"class_none"`
	ClassI         int      `json:"class_i"`
	ClassII        int      `json:"class_ii"`
	Verdicts       []string `json:"verdicts"`
	Services       []string `json:"services"`
	// MaxDialHops is the longest hop chain mesh.dial accepts, inclusive.
	MaxDialHops int `json:"max_dial_hops"`
	// PSKEnv names the environment variable that carries the pre-shared key to
	// a module. It is the only way the key reaches one: never argv.
	PSKEnv string `json:"psk_env"`
	// TrustedSignerSeedHex / UntrustedSignerSeedHex are Ed25519 seeds (RFC 8032).
	// They are PUBLISHED, throw-away test keys. A real build must never trust
	// the public key of either.
	TrustedSignerSeedHex     string `json:"trusted_signer_seed_hex"`
	TrustedSignerPublicHex   string `json:"trusted_signer_public_hex"`
	UntrustedSignerSeedHex   string `json:"untrusted_signer_seed_hex"`
	UntrustedSignerPublicHex string `json:"untrusted_signer_public_hex"`
}

// FrameVec is one frame-codec case.
//
//	op "roundtrip": writing body_hex yields exactly wire_hex, and reading wire_hex yields body_hex.
//	op "stream":    wire_hex holds several frames back to back; reading yields bodies_hex in order, then a clean end of stream.
//	op "read-fail": reading wire_hex fails with error.
//	op "write-fail": writing body_len zero bytes must fail with error and put NO byte on the wire.
//	op "at-cap-ok":  the inclusive boundary. Writing body_len (= max_frame) zero bytes succeeds and puts exactly
//	                 wire_header_hex followed by body_len zero bytes on the wire; reading that back yields body_len zero bytes.
//	                 An implementation that refuses a body of exactly max_frame is wrong.
//
// error is one of: "eof" (stream ended cleanly before a header), "short-frame"
// (the stream ended inside a header or body), "frame-too-large" (length over the cap).
type FrameVec struct {
	Name          string   `json:"name"`
	Op            string   `json:"op"`
	BodyHex       string   `json:"body_hex,omitempty"`
	BodiesHex     []string `json:"bodies_hex,omitempty"`
	WireHex       string   `json:"wire_hex,omitempty"`
	WireHeaderHex string   `json:"wire_header_hex,omitempty"`
	BodyLen       int      `json:"body_len,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// HostVec scripts the fake agent-side Host a service exchange runs against.
type HostVec struct {
	ScopeAllow bool   `json:"scope_allow"`
	Error      string `json:"error,omitempty"` // returned by loot.write and mesh.dial
}

// HostCall is the one call the agent made on its Host while handling a request.
// svc is the service name; args are the decoded values it handed the Host, all
// as strings, by these keys:
//
//	scope.check  target
//	loot.write   kind, data_hex (the decoded bytes, lowercase hex; "" for none)
//	mesh.dial    addr (and see hops)
//	progress     text
//
// hops is present on a mesh.dial call only: the chain the agent was asked to
// dial through, as a JSON array in the order it must be traversed. It is a list
// and not a string argument because its order is the point.
type HostCall struct {
	Svc  string            `json:"svc"`
	Args map[string]string `json:"args"`
	Hops []string          `json:"hops,omitempty"`
}

// SvcVec is one request/response exchange between a module and the agent. The
// request and response are each ONE frame (see "frames") whose body is the JSON
// text shown.
//
// An agent implementation is conformant if, given host and request_json, it
// answers with response_json (as JSON: key order and whitespace are free) and
// makes exactly the host_call shown (none if host_call is absent). A module implementation is conformant if,
// for a non-raw vector, it encodes the request as request_json and, shown
// response_json, reports module_outcome (and module_val for a service that
// returns one).
type SvcVec struct {
	Name          string    `json:"name"`
	Svc           string    `json:"svc,omitempty"`
	Raw           bool      `json:"raw,omitempty"` // request hand-written to be refused; no module would send it
	Host          HostVec   `json:"host"`
	RequestJSON   string    `json:"request_json"`
	ResponseJSON  string    `json:"response_json"`
	HostCall      *HostCall `json:"host_call,omitempty"`
	ModuleOutcome string    `json:"module_outcome,omitempty"` // "ok" | "refused" | "unknown-service"
	ModuleVal     string    `json:"module_val,omitempty"`
	AgentEnds     string    `json:"agent_ends,omitempty"` // "malformed-request": the agent ends the conversation after answering
}

// DialStep is one frame of a scripted mesh.dial conversation.
type DialStep struct {
	Dir  string `json:"dir"` // "module->agent" | "agent->module"
	JSON string `json:"json"`
}

// DialVec is a scripted conversation over one stream. Steps are in wire order.
// The agent's peer (the far end of the dialled connection) sends peer_sends_hex
// as soon as the dial opens, and hangs up once it has received
// peer_receive_bytes bytes (0: it never hangs up first and waits to be hung up
// on). peer_received_hex is what the peer must have received.
type DialVec struct {
	Name             string     `json:"name"`
	PeerSendsHex     string     `json:"peer_sends_hex,omitempty"`
	PeerReceiveBytes int        `json:"peer_receive_bytes,omitempty"`
	PeerReceivedHex  string     `json:"peer_received_hex,omitempty"`
	Steps            []DialStep `json:"steps"`
}

// BakedVec is one baked-form case. input is the exact text an implant holds.
// If valid, parsing it yields table (a set keyed by group; order is not
// significant); otherwise it fails with error. emit, when present, says the
// build-host emitter (capmodplan.BakedFormSignedBy) produces input byte for
// byte from those groups and that signer KID.
type BakedVec struct {
	Name  string     `json:"name"`
	Input string     `json:"input"`
	Emit  *BakedEmit `json:"emit,omitempty"`
	Valid bool       `json:"valid"`
	Table []BakedRow `json:"table,omitempty"`
	Error string     `json:"error,omitempty"`
}

type BakedEmit struct {
	Groups    []string `json:"groups"`
	SignerKID string   `json:"signer_kid"`
}

// BakedRow is one parsed group. class is the numeric Class (see constants).
type BakedRow struct {
	Group     string `json:"group"`
	Verdict   string `json:"verdict"`
	Class     int    `json:"class"`
	ModuleID  string `json:"module_id"`
	SignerKID string `json:"signer_kid"`
}

// TaskVec is one task or result encoding. A decoder must accept json and yield
// the value. Unless decode_only, an encoder given the value must produce json
// exactly; with decode_only the json is a legal spelling that Go would not
// itself produce (key order, whitespace, escapes), so encoders are not held to
// it.
type TaskVec struct {
	Name       string         `json:"name"`
	JSON       string         `json:"json"`
	DecodeOnly bool           `json:"decode_only,omitempty"`
	Task       *capmod.Task   `json:"task,omitempty"`
	Result     *capmod.Result `json:"result,omitempty"`
}

// InvStep is one frame of a module invocation, in wire order. kind says what
// the frame is, so an implementation can check its own sort of the frame:
//
//	task          agent->module  the first frame on the module's stdin
//	svc_request   module->agent  a host-service request
//	svc_response  agent->module  the agent's answer to the request before it
//	result        module->agent  the module's result
//	unrecognised  module->agent  a frame that is neither a host-service message nor a result
type InvStep struct {
	Dir  string `json:"dir"` // "agent->module" | "module->agent"
	Kind string `json:"kind"`
	JSON string `json:"json"`
}

// InvocationVec is one run of a module process, as seen on its stdin and
// stdout (see wire_shapes "module_process"). steps are in wire order. After the
// last step the module exits with module_exit.
//
// An agent is conformant if, running a module that plays the module->agent
// steps and expects the agent->module steps byte for byte, it makes exactly
// host_calls on its Host (none if absent) and concludes outcome:
//
//	ok                   a result frame arrived and the process exited 0; the agent returns result
//	no-result            the process ended without a result frame (any exit status): a failure
//	non-zero-exit        a result arrived but the process exited non-zero: a failure
//	frame-after-result   any frame follows the result frame: a failure
//	unrecognised-frame   a frame that is neither host-service traffic nor a result: a failure
//
// Every outcome but ok is a failure the agent must report by naming the module.
// The agent's reply to an unrecognised frame ({ok:false, err:"malformed
// request"}) and the kill that follows are not steps: the module need not read
// them.
type InvocationVec struct {
	Name       string         `json:"name"`
	Note       string         `json:"note,omitempty"`
	Host       HostVec        `json:"host"`
	Steps      []InvStep      `json:"steps"`
	ModuleExit int            `json:"module_exit"`
	Outcome    string         `json:"outcome"`
	Result     *capmod.Result `json:"result,omitempty"`
	HostCalls  []HostCall     `json:"host_calls,omitempty"`
}

// EnvelopeVec is one module-envelope case.
//
// With seal_reproducible, sealing payload_hex with signer_seed_hex under psk and
// nonce_hex must give blob_hex exactly (nonce_hex is not used when psk is
// empty). In every case, opening blob_hex under psk — with the trusted signer
// (constants) as the build's only operator key — gives payload_hex when error is
// empty and otherwise fails with that error and no payload.
//
// error is one of: "seal-open", "bad-signature", "not-enveloped".
type EnvelopeVec struct {
	Name             string `json:"name"`
	Note             string `json:"note,omitempty"`
	PSK              string `json:"psk"`
	KeyHex           string `json:"key_hex,omitempty"` // Key32(psk, seal_key_label); absent when psk is empty
	SignerSeedHex    string `json:"signer_seed_hex,omitempty"`
	NonceHex         string `json:"nonce_hex,omitempty"`
	PayloadHex       string `json:"payload_hex"`
	InnerHex         string `json:"inner_hex,omitempty"` // what the seal wraps: magic || payload || signature
	BlobHex          string `json:"blob_hex"`
	SealReproducible bool   `json:"seal_reproducible"`
	Error            string `json:"error,omitempty"`
}

const vectorsNote = "Conformance vectors for the capability module plane (pkg/capmod). Normative: " +
	"an implementation is correct when it reproduces every vector here, not when it resembles the Go source. " +
	"All *_hex fields are lowercase hex. All frame bodies are the UTF-8 JSON text shown. " +
	"A consumer of JSON must accept any equivalent JSON (key order, whitespace, \\u escapes); a producer need only emit JSON that decodes to the same value, " +
	"but the json of a vector NOT marked decode_only or raw is the exact text the Go reference emits, and is what a Go-compatible producer should match. " +
	"The signer keys are published test keys: no real build may trust them. " +
	"Regenerate (Go only) with: go test ./pkg/capmod/ -run TestVectorsFileIsCurrent -update"

func hx(b []byte) string { return hex.EncodeToString(b) }

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("vectors: bad hex in vector: " + err.Error())
	}
	return b
}

func seedKey(first byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = first + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

var (
	trustedKey   = seedKey(0x01)
	untrustedKey = seedKey(0xa1)
)

func pubOf(k ed25519.PrivateKey) []byte { return k.Public().(ed25519.PublicKey) }

func counting(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

// --- host and driver plumbing, shared by the emitter and the conformance test ---

type vecHost struct {
	spec   HostVec
	mu     sync.Mutex
	calls  []HostCall
	onDial func(peer net.Conn) // runs in its own goroutine with the far end of a dial
	dialWG sync.WaitGroup      // every onDial that was started
}

func (h *vecHost) rec(svc string, args map[string]string) { h.recHops(svc, args, nil) }

func (h *vecHost) recHops(svc string, args map[string]string, hops []string) {
	h.mu.Lock()
	h.calls = append(h.calls, HostCall{Svc: svc, Args: args, Hops: hops})
	h.mu.Unlock()
}

func (h *vecHost) recorded() []HostCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]HostCall(nil), h.calls...)
}

func (h *vecHost) ScopeCheck(target string) bool {
	h.rec("scope.check", map[string]string{"target": target})
	return h.spec.ScopeAllow
}

func (h *vecHost) LootWrite(kind string, data []byte) error {
	h.rec("loot.write", map[string]string{"kind": kind, "data_hex": hx(data)})
	if h.spec.Error != "" {
		return errors.New(h.spec.Error)
	}
	return nil
}

func (h *vecHost) MeshDial(hops []string, addr string) (net.Conn, error) {
	h.recHops("mesh.dial", map[string]string{"addr": addr}, append([]string(nil), hops...))
	if h.spec.Error != "" {
		return nil, errors.New(h.spec.Error)
	}
	a, b := net.Pipe()
	if h.onDial != nil {
		h.dialWG.Add(1)
		go func() { defer h.dialWG.Done(); h.onDial(b) }()
	} else {
		go func() { io.Copy(io.Discard, b); b.Close() }()
	}
	return a, nil
}

func (h *vecHost) Progress(text string) { h.rec("progress", map[string]string{"text": text}) }

// vecServe runs ServeHost on one end of a pipe and returns the module's end, a
// function that ends the conversation and returns ServeHost's error.
func vecServe(h capmod.Host) (module net.Conn, finish func() error) {
	a, b := net.Pipe()
	b.SetDeadline(time.Now().Add(20 * time.Second)) // a hang becomes a failure, not a stuck suite
	done := make(chan error, 1)
	go func() { done <- capmod.ServeHost(context.Background(), a, h) }()
	return b, func() error {
		b.Close()
		return <-done
	}
}

// runExchange sends one request frame to an agent and returns its one answer.
func runExchange(spec HostVec, requestJSON string) (response string, calls []HostCall, serveErr error, err error) {
	h := &vecHost{spec: spec}
	m, finish := vecServe(h)
	if err = capmod.WriteFrame(m, []byte(requestJSON)); err != nil {
		finish()
		return
	}
	var b []byte
	b, err = capmod.ReadFrame(m)
	serveErr = finish()
	return string(b), h.recorded(), serveErr, err
}

// runDial plays a scripted conversation against a real ServeHost: module->agent
// steps are written, agent->module steps are read (their json in the script is
// ignored and the real frame is returned in their place).
func runDial(steps []DialStep, peerSends []byte, peerReceive int) (got []DialStep, peerGot []byte, serveErr error, err error) {
	var pmu sync.Mutex
	h := &vecHost{onDial: func(peer net.Conn) {
		peer.SetDeadline(time.Now().Add(20 * time.Second))
		if len(peerSends) > 0 {
			peer.Write(peerSends)
		}
		var buf bytes.Buffer
		if peerReceive > 0 {
			io.CopyN(&buf, peer, int64(peerReceive))
		} else {
			io.Copy(&buf, peer) // until the agent hangs up on us
		}
		pmu.Lock()
		peerGot = append(peerGot, buf.Bytes()...)
		pmu.Unlock()
		peer.Close()
	}}
	m, finish := vecServe(h)
	for _, s := range steps {
		switch s.Dir {
		case "module->agent":
			if err = capmod.WriteFrame(m, []byte(s.JSON)); err != nil {
				serveErr = finish()
				return
			}
			got = append(got, s)
		case "agent->module":
			var b []byte
			if b, err = capmod.ReadFrame(m); err != nil {
				serveErr = finish()
				return
			}
			got = append(got, DialStep{Dir: s.Dir, JSON: string(b)})
		default:
			panic("vectors: bad dial step direction " + s.Dir)
		}
	}
	serveErr = finish()
	h.dialWG.Wait()
	pmu.Lock()
	defer pmu.Unlock()
	return got, peerGot, serveErr, nil
}

// moduleSide drives the module's CallHost against a canned answer. It returns
// the request frame body CallHost sent, the outcome class, and the returned
// value for services that have one.
func moduleSide(svc capmod.SvcName, arg any, responseJSON string) (sent string, outcome string, val string) {
	var in bytes.Buffer
	capmod.WriteFrame(&in, []byte(responseJSON))
	var wire bytes.Buffer
	rw := struct {
		io.Reader
		io.Writer
	}{&in, &wire}

	var out any
	var raw json.RawMessage
	if svc == capmod.SvcScopeCheck || svc == capmod.SvcMeshDial {
		out = &raw
	}
	err := capmod.CallHost(rw, svc, arg, out)
	if body, rerr := capmod.ReadFrame(&wire); rerr == nil {
		sent = string(body)
	}
	switch {
	case err == nil:
		outcome = "ok"
	case errors.Is(err, capmod.ErrUnknownService):
		outcome = "unknown-service"
	default:
		outcome = "refused"
	}
	return sent, outcome, string(raw)
}

// typedArg rebuilds, from a request's JSON, the Go value a module would have
// passed to CallHost, so the conformance test can check the module-side ENCODER
// rather than echo the committed text back.
func typedArg(svc capmod.SvcName, requestJSON string) (any, error) {
	var req struct {
		Arg json.RawMessage `json:"arg"`
	}
	if err := json.Unmarshal([]byte(requestJSON), &req); err != nil {
		return nil, err
	}
	switch svc {
	case capmod.SvcScopeCheck, capmod.SvcProgress:
		var s string
		return s, json.Unmarshal(req.Arg, &s)
	case capmod.SvcLootWrite:
		var a struct {
			Kind string `json:"kind"`
			Data []byte `json:"data"`
		}
		err := json.Unmarshal(req.Arg, &a)
		return capmod.LootWriteArg{Kind: a.Kind, Data: a.Data}, err
	case capmod.SvcMeshDial:
		var a capmod.MeshDialArg
		return a, json.Unmarshal(req.Arg, &a)
	}
	return nil, fmt.Errorf("no typed argument for service %q", svc)
}

// moduleArg is typedArg for a vector, falling back to the raw JSON argument for
// a hand-written request no typed value could have produced.
func moduleArg(v SvcVec) any {
	if !v.Raw {
		if a, err := typedArg(capmod.SvcName(v.Svc), v.RequestJSON); err == nil {
			return a
		}
	}
	var req struct {
		Arg json.RawMessage `json:"arg"`
	}
	json.Unmarshal([]byte(v.RequestJSON), &req)
	if req.Arg == nil {
		return nil
	}
	return req.Arg
}

// --- the emitter ---

func EmitVectors() Vectors {
	return Vectors{
		Note:        vectorsNote,
		WireShapes:  wireShapes(),
		Constants:   emitConstants(),
		Frames:      emitFrames(),
		Svc:         emitSvc(),
		Dial:        emitDial(),
		Baked:       emitBaked(),
		Tasks:       emitTasks(),
		Invocations: emitInvocations(),
		Envelopes:   emitEnvelopes(),
	}
}

func emitConstants() Constants {
	return Constants{
		MaxFrame:       capmod.MaxFrame,
		FrameHeader:    "4-byte big-endian unsigned body length, then the body; body length 0 is a valid frame",
		ModuleMagicHex: hx([]byte("RDCAPMOD1\n")),
		SealKeyLabel:   "capmod",
		NonceBytes:     12,
		TagBytes:       16,
		SignatureBytes: ed25519.SignatureSize,
		ClassNone:      int(capmod.ClassNone),
		ClassI:         int(capmod.ClassI),
		ClassII:        int(capmod.ClassII),
		Verdicts: []string{
			string(capmod.VerdictDeliverable), string(capmod.VerdictBakedOnly), string(capmod.VerdictPlane),
		},
		MaxDialHops: capmod.MaxDialHops,
		Services: []string{
			string(capmod.SvcScopeCheck), string(capmod.SvcLootWrite), string(capmod.SvcMeshDial), string(capmod.SvcProgress),
		},
		PSKEnv:                   capmod.PSKEnv,
		TrustedSignerSeedHex:     hx(trustedKey.Seed()),
		TrustedSignerPublicHex:   hx(pubOf(trustedKey)),
		UntrustedSignerSeedHex:   hx(untrustedKey.Seed()),
		UntrustedSignerPublicHex: hx(pubOf(untrustedKey)),
	}
}

func frameOf(body []byte) []byte {
	var b bytes.Buffer
	if err := capmod.WriteFrame(&b, body); err != nil {
		panic(err)
	}
	return b.Bytes()
}

func emitFrames() []FrameVec {
	var out []FrameVec
	round := func(name string, body []byte) {
		out = append(out, FrameVec{Name: name, Op: "roundtrip", BodyHex: hx(body), WireHex: hx(frameOf(body))})
	}
	round("empty-body", nil)
	round("one-byte", []byte{0x7f})
	round("ascii", []byte("hello"))
	// 258 = 0x0102: the two length bytes differ, so a little-endian header is
	// not the same bytes as a big-endian one (a length of 5 or 256 would hide it).
	round("length-0x0102-distinguishes-byte-order", counting(258))

	bodies := [][]byte{{}, {0x01, 0x02}, {0xff}}
	var wire []byte
	var bhex []string
	for _, b := range bodies {
		wire = append(wire, frameOf(b)...)
		bhex = append(bhex, hx(b))
	}
	out = append(out, FrameVec{Name: "three-frames-back-to-back", Op: "stream", BodiesHex: bhex, WireHex: hx(wire)})

	fail := func(name, wire, code string) {
		out = append(out, FrameVec{Name: name, Op: "read-fail", WireHex: wire, Error: code})
	}
	fail("clean-end-before-header", "", "eof")
	fail("header-cut-off", "0000", "short-frame")
	fail("body-cut-off", "0000000a"+"010203", "short-frame")
	// The cap is inclusive: a header declaring exactly 2 MiB is acceptable, so
	// with no body behind it the failure is a short frame, not an oversize one.
	fail("header-at-the-cap-then-stream-ends", "00200000", "short-frame")
	fail("header-one-over-the-cap", "00200001", "frame-too-large")
	fail("header-max-uint32", "ffffffff", "frame-too-large")
	out = append(out, FrameVec{Name: "write-and-read-exactly-at-the-cap", Op: "at-cap-ok", BodyLen: capmod.MaxFrame, WireHeaderHex: "00200000"})
	out = append(out, FrameVec{Name: "write-one-over-the-cap", Op: "write-fail", BodyLen: capmod.MaxFrame + 1, Error: "frame-too-large"})
	return out
}

type svcCase struct {
	name, svc, request string
	raw                bool
	host               HostVec
	ends               string
}

func emitSvc() []SvcVec {
	cases := []svcCase{
		{name: "scope-check-allowed", svc: "scope.check", request: `{"svc":"scope.check","arg":"10.0.0.5"}`, host: HostVec{ScopeAllow: true}},
		// A denial is a successful answer carrying false; it must never look like a failure.
		{name: "scope-check-denied", svc: "scope.check", request: `{"svc":"scope.check","arg":"203.0.113.9"}`},
		{name: "loot-write", svc: "loot.write", request: `{"svc":"loot.write","arg":{"kind":"ntds","data":"AQID"}}`},
		{name: "loot-write-empty-data-is-legitimate", svc: "loot.write", request: `{"svc":"loot.write","arg":{"kind":"k","data":""}}`},
		{name: "loot-write-host-refuses", svc: "loot.write", request: `{"svc":"loot.write","arg":{"kind":"k","data":"AQ=="}}`, host: HostVec{Error: "disk full"}},
		{name: "progress", svc: "progress", request: `{"svc":"progress","arg":"scanning 3/9"}`},
		{name: "mesh-dial-opens-through-one-peer", svc: "mesh.dial", request: `{"svc":"mesh.dial","arg":{"hops":["relay-1"],"addr":"10.0.0.9:22"}}`},
		// The order is the route: the connection is opened at relay-1, passed to
		// relay-2, and relay-3 makes the real connection. The host must see the
		// list exactly so, never sorted, reversed or de-duplicated.
		{name: "mesh-dial-through-a-chain-keeps-its-order", svc: "mesh.dial", request: `{"svc":"mesh.dial","arg":{"hops":["relay-3","relay-1","relay-2"],"addr":"10.0.0.9:22"}}`},
		{name: "mesh-dial-at-the-hop-cap", svc: "mesh.dial", request: `{"svc":"mesh.dial","arg":{"hops":["h1","h2","h3","h4","h5","h6","h7","h8"],"addr":"10.0.0.9:22"}}`},
		{name: "mesh-dial-host-refuses", svc: "mesh.dial", request: `{"svc":"mesh.dial","arg":{"hops":["relay-1"],"addr":"10.0.0.9:22"}}`, host: HostVec{Error: "no route"}},

		{name: "unknown-service-is-an-error-not-silence", svc: "nuke", raw: true, request: `{"svc":"nuke","arg":null}`},
		{name: "scope-check-empty-target", svc: "scope.check", raw: true, request: `{"svc":"scope.check","arg":""}`},
		{name: "scope-check-wrong-type", svc: "scope.check", raw: true, request: `{"svc":"scope.check","arg":7}`},
		{name: "loot-write-null-data-is-a-module-bug", svc: "loot.write", raw: true, request: `{"svc":"loot.write","arg":{"kind":"k","data":null}}`},
		{name: "loot-write-absent-data", svc: "loot.write", raw: true, request: `{"svc":"loot.write","arg":{"kind":"k"}}`},
		{name: "loot-write-no-kind", svc: "loot.write", raw: true, request: `{"svc":"loot.write","arg":{"kind":"","data":""}}`},
		{name: "progress-wrong-type", svc: "progress", raw: true, request: `{"svc":"progress","arg":{"a":1}}`},
		{name: "mesh-dial-missing-addr", svc: "mesh.dial", raw: true, request: `{"svc":"mesh.dial","arg":{"hops":["p"]}}`},
		{name: "mesh-dial-empty-addr", svc: "mesh.dial", raw: true, request: `{"svc":"mesh.dial","arg":{"hops":["p"],"addr":""}}`},
		// An empty chain is refused, not read as "dial directly".
		{name: "mesh-dial-empty-hops-is-refused-not-direct", svc: "mesh.dial", raw: true, request: `{"svc":"mesh.dial","arg":{"hops":[],"addr":"10.0.0.9:22"}}`},
		{name: "mesh-dial-null-hops-is-refused", svc: "mesh.dial", raw: true, request: `{"svc":"mesh.dial","arg":{"hops":null,"addr":"10.0.0.9:22"}}`},
		{name: "mesh-dial-absent-hops-is-refused", svc: "mesh.dial", raw: true, request: `{"svc":"mesh.dial","arg":{"addr":"10.0.0.9:22"}}`},
		// The pre-chain argument. A module still speaking it must be refused,
		// not served as a dial through nobody.
		{name: "mesh-dial-single-peer-form-is-refused", svc: "mesh.dial", raw: true, request: `{"svc":"mesh.dial","arg":{"peer":"relay-1","addr":"10.0.0.9:22"}}`},
		{name: "mesh-dial-a-hop-is-empty", svc: "mesh.dial", raw: true, request: `{"svc":"mesh.dial","arg":{"hops":["relay-1",""],"addr":"10.0.0.9:22"}}`},
		{name: "mesh-dial-hops-is-a-string", svc: "mesh.dial", raw: true, request: `{"svc":"mesh.dial","arg":{"hops":"relay-1,relay-2","addr":"10.0.0.9:22"}}`},
		{name: "mesh-dial-one-hop-over-the-cap", svc: "mesh.dial", raw: true, request: `{"svc":"mesh.dial","arg":{"hops":["h1","h2","h3","h4","h5","h6","h7","h8","h9"],"addr":"10.0.0.9:22"}}`},

		{name: "neither-svc-nor-dial-ends-the-conversation", raw: true, request: `{"hello":1}`, ends: "malformed-request"},
		{name: "both-svc-and-dial-ends-the-conversation", raw: true, request: `{"svc":"scope.check","arg":"x","dial":1}`, ends: "malformed-request"},
		{name: "not-json-ends-the-conversation", raw: true, request: `not json`, ends: "malformed-request"},
	}
	var out []SvcVec
	for _, c := range cases {
		resp, calls, serveErr, err := runExchange(c.host, c.request)
		if err != nil {
			panic(fmt.Sprintf("vectors: svc %q: exchange failed: %v", c.name, err))
		}
		v := SvcVec{
			Name: c.name, Svc: c.svc, Raw: c.raw, Host: c.host,
			RequestJSON: c.request, ResponseJSON: resp, AgentEnds: c.ends,
		}
		if len(calls) > 1 {
			panic("vectors: more than one host call in a single exchange")
		}
		if len(calls) == 1 {
			v.HostCall = &calls[0]
		}
		if (c.ends != "") != errors.Is(serveErr, capmod.ErrMalformedRequest) {
			panic(fmt.Sprintf("vectors: svc %q: ServeHost returned %v, case says ends=%q", c.name, serveErr, c.ends))
		}
		if c.svc != "" {
			sent, outcome, val := moduleSide(capmod.SvcName(c.svc), moduleArg(v), resp)
			v.ModuleOutcome, v.ModuleVal = outcome, val
			if !c.raw && sent != c.request {
				panic(fmt.Sprintf("vectors: svc %q is marked module-encoded but CallHost sent %s, not %s", c.name, sent, c.request))
			}
		}
		out = append(out, v)
	}
	return out
}

func emitDial() []DialVec {
	type dc struct {
		name    string
		sends   []byte
		receive int
		script  []DialStep
	}
	m2a := func(j string) DialStep { return DialStep{Dir: "module->agent", JSON: j} }
	a2m := DialStep{Dir: "agent->module"}
	dial := `{"svc":"mesh.dial","arg":{"hops":["relay-1","relay-2"],"addr":"10.0.0.9:22"}}`
	dialAgain := `{"svc":"mesh.dial","arg":{"hops":["relay-2"],"addr":"10.0.0.7:445"}}`
	cases := []dc{
		{
			// The peer speaks first (a banner), then hangs up after the module's
			// two bytes: agent->module data, then agent->module close.
			name: "peer-banner-module-reply-peer-hangs-up", sends: []byte("hi"), receive: 2,
			script: []DialStep{m2a(dial), a2m, a2m, m2a(`{"dial":1,"data":"eW8="}`), a2m},
		},
		{
			// The module hangs up first: the agent says nothing back.
			name:   "module-hangs-up",
			script: []DialStep{m2a(dial), a2m, m2a(`{"dial":1,"close":true}`)},
		},
		{
			// One dial at a time, not one dial: once the first is closed a second
			// opens, and its id is 2. Ids are not reused.
			name:   "second-dial-after-the-first-is-closed-gets-the-next-id",
			script: []DialStep{m2a(dial), a2m, m2a(`{"dial":1,"close":true}`), m2a(dialAgain), a2m, m2a(`{"dial":2,"close":true}`)},
		},
		{
			// A frame for a dial that is not open is answered, never dropped.
			name:   "frame-for-a-dial-that-is-not-open",
			script: []DialStep{m2a(`{"dial":7,"data":"AA=="}`), a2m},
		},
	}
	var out []DialVec
	for _, c := range cases {
		got, peerGot, serveErr, err := runDial(c.script, c.sends, c.receive)
		if err != nil || serveErr != nil {
			panic(fmt.Sprintf("vectors: dial %q: err=%v serve=%v", c.name, err, serveErr))
		}
		out = append(out, DialVec{
			Name: c.name, PeerSendsHex: hx(c.sends), PeerReceiveBytes: c.receive,
			PeerReceivedHex: hx(peerGot), Steps: got,
		})
	}
	return out
}

func emitBaked() []BakedVec {
	row := func(g, v string, c int, m, k string) BakedRow { return BakedRow{g, v, c, m, k} }
	bad := func(name, input, code string) BakedVec {
		return BakedVec{Name: name, Input: input, Error: code}
	}
	return []BakedVec{
		{
			Name:  "mixed-groups-signed",
			Input: `[{"group":"bof","verdict":"class-i-plane","class":1},{"group":"media","verdict":"baked-only","class":0},{"group":"recon","verdict":"deliverable","class":2,"module_id":"capmod-recon","signer_kid":"ab12cd34"}]`,
			Emit:  &BakedEmit{Groups: []string{"recon", "media", "bof", "recon"}, SignerKID: "ab12cd34"},
			Valid: true,
			Table: []BakedRow{
				row("bof", "class-i-plane", 1, "", ""),
				row("media", "baked-only", 0, "", ""),
				row("recon", "deliverable", 2, "capmod-recon", "ab12cd34"),
			},
		},
		{
			Name:  "deliverable-without-signer",
			Input: `[{"group":"cloud","verdict":"deliverable","class":2,"module_id":"capmod-cloud"}]`,
			Emit:  &BakedEmit{Groups: []string{"cloud"}, SignerKID: ""},
			Valid: true,
			Table: []BakedRow{row("cloud", "deliverable", 2, "capmod-cloud", "")},
		},
		{Name: "empty-table", Input: `[]`, Valid: true},
		{
			// A CLASS NUMBER THIS REFERENCE DOES NOT KNOW. Recorded because the
			// two implementations DIVERGE here and nothing said so (review
			// A-M3). ParseBakedForm has no class check at all: MEASURED
			// 2026-12-08 on Hackepeter-2.local, class 3, 7 and 255 all parse
			// and the number is carried through per group, and a table mixing a
			// known class with an unknown one keeps BOTH groups.
			//
			// core-rs REFUSES THE WHOLE TABLE, because its Class is an enum and
			// cannot hold a fourth value. The direction is defensible — "an
			// implant must not run code it cannot classify" — but the POLARITY
			// differs: a Go rascal loses one group and a Rust core loses the
			// module plane. The row exists so a reader of this contract learns
			// that from the contract instead of from a field report; the Rust
			// side's own refusal is documented at capmod.rs's class check.
			//
			// IT IS NOT A DEFECT ANYONE CAN HIT TODAY: nothing in
			// core-rs/src/main.rs reads module_table_b64, so no Rust core
			// parses a baked table in production. Wiring capmod is a named
			// follow-up slice, and the polarity is that slice's decision —
			// taking it here would mean choosing, in a hurry, what a dropped
			// group means to everything downstream of it.
			Name:  "class-outside-the-three-is-accepted-here",
			Input: `[{"group":"a","verdict":"baked-only","class":2},{"group":"b","verdict":"deliverable","class":7,"module_id":"m"}]`,
			Valid: true,
			Table: []BakedRow{
				row("a", "baked-only", 2, "", ""),
				row("b", "deliverable", 7, "m", ""),
			},
		},
		{
			// An implant must not be able to hold operator prose even if the
			// input offers it: unknown fields are dropped, not kept.
			Name:  "unknown-fields-are-dropped",
			Input: `[{"group":"media","verdict":"baked-only","class":0,"reason":"operator prose","commands":["screen"]}]`,
			Valid: true,
			Table: []BakedRow{row("media", "baked-only", 0, "", "")},
		},
		bad("not-json", `not json`, "malformed-json"),
		bad("not-an-array", `{"group":"media"}`, "malformed-json"),
		bad("class-is-not-a-number", `[{"group":"media","verdict":"baked-only","class":"II"}]`, "malformed-json"),
		bad("entry-with-no-group", `[{"verdict":"baked-only","class":0}]`, "no-group"),
		bad("unknown-verdict", `[{"group":"media","verdict":"maybe","class":0}]`, "unknown-verdict"),
		bad("deliverable-names-no-module", `[{"group":"recon","verdict":"deliverable","class":2}]`, "no-module"),
		bad("group-listed-twice", `[{"group":"media","verdict":"baked-only","class":0},{"group":"media","verdict":"baked-only","class":0}]`, "duplicate-group"),
	}
}

func emitTasks() []TaskVec {
	return []TaskVec{
		{Name: "task", JSON: `{"command":"harvest","args":"sam --verbose"}`, Task: &capmod.Task{Command: "harvest", Args: "sam --verbose"}},
		{Name: "task-empty-args-still-present", JSON: `{"command":"cloud","args":""}`, Task: &capmod.Task{Command: "cloud"}},
		{Name: "task-quotes-and-newline", JSON: `{"command":"spray","args":"say \"hi\"\nthere"}`, Task: &capmod.Task{Command: "spray", Args: "say \"hi\"\nthere"}},
		{Name: "task-non-ascii-is-raw-utf8", JSON: `{"command":"ldap","args":"café 🦝"}`, Task: &capmod.Task{Command: "ldap", Args: "café 🦝"}},
		{Name: "task-key-order-and-whitespace-free", DecodeOnly: true, JSON: ` { "args" : "x" , "command" : "wql" } `, Task: &capmod.Task{Command: "wql", Args: "x"}},
		{Name: "task-escaped-spelling", DecodeOnly: true, JSON: `{"command":"\u0063loud","args":"\u00e9"}`, Task: &capmod.Task{Command: "cloud", Args: "é"}},
		{Name: "result", JSON: `{"output":"3 hosts"}`, Result: &capmod.Result{Output: "3 hosts"}},
		{Name: "result-empty-error-is-omitted", JSON: `{"output":""}`, Result: &capmod.Result{}},
		{Name: "result-with-error", JSON: `{"output":"partial","err":"timed out"}`, Result: &capmod.Result{Output: "partial", Err: "timed out"}},
		{Name: "result-absent-output-reads-as-empty", DecodeOnly: true, JSON: `{"err":"boom"}`, Result: &capmod.Result{Err: "boom"}},
	}
}

func emitInvocations() []InvocationVec {
	jsonOf := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		return string(b)
	}
	task := capmod.Task{Command: "harvest", Args: "sam --verbose"}
	host := HostVec{ScopeAllow: true}
	scopeReq := `{"svc":"scope.check","arg":"10.0.0.5"}`
	progReq := `{"svc":"progress","arg":"scanning 3/9"}`

	// The agent's real answers, taken from a real ServeHost, so the vectors
	// cannot disagree with the host-service ones.
	exchange := func(req string) (string, HostCall) {
		resp, calls, serveErr, err := runExchange(host, req)
		if err != nil || serveErr != nil || len(calls) != 1 {
			panic(fmt.Sprintf("vectors: invocation exchange %s: calls=%v serve=%v err=%v", req, calls, serveErr, err))
		}
		return resp, calls[0]
	}
	scopeResp, scopeCall := exchange(scopeReq)
	progResp, progCall := exchange(progReq)

	taskStep := InvStep{"agent->module", "task", jsonOf(task)}
	result := func(r capmod.Result) InvStep { return InvStep{"module->agent", "result", jsonOf(r)} }
	req := func(j string) InvStep { return InvStep{"module->agent", "svc_request", j} }
	resp := func(j string) InvStep { return InvStep{"agent->module", "svc_response", j} }
	bad := func(j string) InvStep { return InvStep{"module->agent", "unrecognised", j} }

	okRes := capmod.Result{Output: "3 hosts"}
	failRes := capmod.Result{Err: "target unreachable"}
	errOnly := InvStep{"module->agent", "result", `{"err":"boom"}`}

	return []InvocationVec{
		{
			Name: "task-then-result", Host: host, Outcome: "ok", Result: &okRes,
			Steps: []InvStep{taskStep, result(okRes)},
		},
		{
			Name: "host-services-between-task-and-result",
			Note: "svc_request frames and the agent's answers sit between the task and the result, on the same two streams",
			Host: host, Outcome: "ok", Result: &okRes,
			Steps:     []InvStep{taskStep, req(scopeReq), resp(scopeResp), req(progReq), resp(progResp), result(okRes)},
			HostCalls: []HostCall{scopeCall, progCall},
		},
		{
			Name: "module-reported-failure-is-still-a-result",
			Note: "err set in a result is the module saying the invocation failed; it is not a transport failure",
			Host: host, Outcome: "ok", Result: &failRes,
			Steps: []InvStep{taskStep, result(failRes)},
		},
		{
			Name: "result-carrying-only-err-is-still-a-result",
			Note: "a result is recognised by having an output key or an err key and neither svc nor dial, so this is not malformed",
			Host: host, Outcome: "ok", Result: &capmod.Result{Err: "boom"},
			Steps: []InvStep{taskStep, errOnly},
		},
		{
			Name: "exit-0-without-a-result", Host: host, Outcome: "no-result",
			Note:  "a module that ends having said nothing is a failure, not an empty success",
			Steps: []InvStep{taskStep},
		},
		{
			Name: "exit-1-without-a-result", Host: host, Outcome: "no-result", ModuleExit: 1,
			Steps: []InvStep{taskStep},
		},
		{
			Name: "result-then-non-zero-exit", Host: host, Outcome: "non-zero-exit", ModuleExit: 3,
			Steps: []InvStep{taskStep, result(okRes)},
		},
		{
			Name: "frame-after-the-result", Host: host, Outcome: "frame-after-result",
			Note:  "the result is the last frame; which of two results is the real one cannot be known",
			Steps: []InvStep{taskStep, result(okRes), req(progReq)},
		},
		{
			Name: "unrecognised-frame", Host: host, Outcome: "unrecognised-frame",
			Steps: []InvStep{taskStep, bad(`{"hello":1}`)},
		},
		{
			Name: "empty-object-is-not-a-result", Host: host, Outcome: "unrecognised-frame",
			Note:  "no output key and no err key: nothing makes this a result",
			Steps: []InvStep{taskStep, bad(`{}`)},
		},
	}
}

func rawSealWithNonce(psk string, inner, nonce []byte) []byte {
	key := keyderiv.Key32(psk, "capmod")
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	return gcm.Seal(append([]byte(nil), nonce...), nonce, inner, nil)
}

func innerOf(payload []byte, k ed25519.PrivateKey) []byte {
	in := append([]byte("RDCAPMOD1\n"), payload...)
	return append(in, ed25519.Sign(k, payload)...)
}

func emitEnvelopes() []EnvelopeVec {
	const psk = "correct horse battery staple"
	payload := []byte("hello module")
	nonce := counting(12)

	seal := func(name, note, psk string, payload []byte, nonce []byte) EnvelopeVec {
		var n [12]byte
		copy(n[:], nonce)
		blob, err := capmod.SealModuleWith(payload, trustedKey, psk, n)
		if err != nil {
			panic(err)
		}
		v := EnvelopeVec{
			Name: name, Note: note, PSK: psk, SignerSeedHex: hx(trustedKey.Seed()),
			PayloadHex: hx(payload), InnerHex: hx(innerOf(payload, trustedKey)),
			BlobHex: hx(blob), SealReproducible: true,
		}
		if psk != "" {
			k := keyderiv.Key32(psk, "capmod")
			v.KeyHex = hx(k[:])
			v.NonceHex = hx(nonce)
		}
		return v
	}
	good := seal("sealed-under-psk", "blob = nonce(12) || AES-256-GCM(inner) under Key32(psk, \"capmod\"), no additional data", psk, payload, nonce)
	goodBlob := mustHex(good.BlobHex)

	neg := func(name, note, psk string, blob []byte, code string) EnvelopeVec {
		return EnvelopeVec{Name: name, Note: note, PSK: psk, PayloadHex: "", BlobHex: hx(blob), Error: code}
	}
	flipped := append([]byte(nil), goodBlob...)
	flipped[len(flipped)-1] ^= 0x01
	otherInner := innerOf(payload, untrustedKey)
	bare := innerOf(payload, trustedKey)
	swapped := append([]byte("RDCAPMOD1\n"), []byte("malicious module")...)
	swapped = append(swapped, bare[len(bare)-ed25519.SignatureSize:]...)

	return []EnvelopeVec{
		seal("no-psk-is-the-bare-inner-form", "with an empty psk the outer seal is skipped: blob = magic || payload || signature", "", payload, nil),
		good,
		seal("sealed-empty-payload", "an operator-signed empty payload is legitimate and must open", psk, nil, counting(12)),
		seal("sealed-binary-payload", "", psk, counting(300), counting(12)),

		neg("wrong-psk", "reported as seal-open, never as a signature failure", "not the psk", goodBlob, "seal-open"),
		neg("flipped-last-tag-byte", "tamper, truncation, wrong psk and never-sealed all land on seal-open", psk, flipped, "seal-open"),
		neg("blob-shorter-than-nonce-and-tag", "", psk, goodBlob[:20], "seal-open"),
		neg("valid-seal-signed-by-an-untrusted-key",
			"the psk is shared by every agent; holding it must not be enough to get code accepted",
			psk, rawSealWithNonce(psk, otherInner, nonce), "bad-signature"),
		neg("valid-seal-around-something-that-is-not-a-module", "", psk,
			rawSealWithNonce(psk, []byte("not a module"), nonce), "not-enveloped"),
		neg("no-psk-no-magic", "", "", []byte("not a module"), "not-enveloped"),
		neg("no-psk-magic-but-no-signature", "claims to be an envelope and has no usable signature", "", []byte("RDCAPMOD1\n"), "bad-signature"),
		neg("no-psk-untrusted-signer", "dropping the psk must not drop the authority check", "", otherInner, "bad-signature"),
		neg("no-psk-payload-swapped-under-a-genuine-signature", "the splice attack: a real signature over a different body", "", swapped, "bad-signature"),
	}
}

// WireShape states, in prose, the shape of one message so that the examples in
// the rest of the file are illustrations of a written rule instead of the only
// description of it. presence is about what an ENCODER emits; every decoder
// must treat an absent field as the zero value of its type, except where notes
// says a field is required.
type WireShape struct {
	Name   string      `json:"name"`
	Where  string      `json:"where"`
	Fields []WireField `json:"fields,omitempty"`
	Notes  []string    `json:"notes,omitempty"`
}

type WireField struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Presence string `json:"presence"`
	Meaning  string `json:"meaning"`
}

func wireShapes() []WireShape {
	const always, omitEmpty, omitFalse = "always emitted", "omitted when empty", "omitted when false"
	return []WireShape{
		{
			Name:  "frame",
			Where: "every message on a module<->agent stream, and the delivery stream that carries a sealed module. NOTE: the envelope blobs in the `envelopes` section are NOT framed anywhere in this file — they are shown as raw bytes, because the module runner hands a module image to the OS and not to this codec.",
			Notes: []string{
				"A frame is a 4-byte big-endian unsigned length N followed by N body bytes. N = 0 is a valid frame (an empty body).",
				"N is at most constants.max_frame, inclusive. A reader decides this from the header alone, before reading any body byte.",
				"A stream that ends cleanly before a header is end-of-stream; a stream that ends inside a header or body is a short frame. These are different results.",
				"Every svc, dial, task and result message below is the UTF-8 JSON text of one JSON object, carried as the body of exactly one frame.",
			},
		},
		{
			Name:  "svc_request",
			Where: "module -> agent; a JSON object with a \"svc\" key",
			Fields: []WireField{
				{"svc", "string", always, "one of constants.services; any other value is answered with err \"unknown host service\""},
				{"arg", "any JSON", always, "the service's argument (null if none); its shape depends on svc, see svc_args"},
			},
		},
		{
			Name:  "svc_args",
			Where: "the arg of a svc_request, and the val of the answer, per service",
			Notes: []string{
				"scope.check: arg is a non-empty JSON string (the target); val is a JSON bool, true = in scope. A denial is ok:true with val:false, never a failure.",
				"loot.write: arg is {\"kind\": non-empty string, \"data\": string}. data is standard padded base64 of the bytes; \"\" means 'ran, collected nothing' and is valid. data null or absent, or kind empty, is refused. No val.",
				"mesh.dial: arg is {\"hops\": array of 1 to constants.max_dial_hops non-empty strings, \"addr\": non-empty string}; val is the dial id, a JSON number (uint32). The first dial of a conversation has id 1 and ids count up by one, never reused. At most one dial is open at a time; a second mesh.dial while one is open is refused, and one made after the first is closed is served.",
				"mesh.dial hops are ORDERED. They are the route of the connection, the same chain --via names: it is opened at hops[0], hops[0] hands it to hops[1], and so on, and the LAST hop makes the real connection to addr. The agent passes the list to the host exactly as received: it does not sort, reverse, de-duplicate or deliver it by any other order. [\"a\",\"b\"] and [\"b\",\"a\"] are different routes.",
				"mesh.dial hops must name at least one peer. An EMPTY list (\"hops\":[], null, or absent) is refused with ok:false and does NOT mean 'dial addr directly from the agent'. A direct connection is the module's own to make; an agent that dialled on request with no chain would be an open connect-proxy for anything the module cares to name. The refusal happens before the host is asked to do anything.",
				"mesh.dial hops: each element is a non-empty string (for the Go agent, a libp2p peer id in text form; the agent may refuse a string that is not one, and that is reported as ok:false like any other host refusal). A list longer than constants.max_dial_hops, an element that is the empty string, hops that is not an array, and an addr that is absent or empty are all refused with ok:false. The pre-chain form {\"peer\":...,\"addr\":...} has no hops and is refused: it is not read as a one-hop chain.",
				"progress: arg is a JSON string (the status text); no val. The text is untrusted and may contain terminal control sequences.",
			},
		},
		{
			Name:  "svc_response",
			Where: "agent -> module; the single answer to each svc_request; a JSON object with an \"ok\" key and no \"svc\" or \"dial\" key",
			Fields: []WireField{
				{"ok", "bool", always, "true if the service ran. An absent ok decodes as false: a response without it is a refusal."},
				{"err", "string", omitEmpty, "why it did not run. Present when ok is false AND the host gave a message; a host error with an empty message yields ok:false with no err, so a consumer must not treat err as mandatory on failure. Absent when ok is true."},
				{"val", "any JSON", "omitted when the service returns no value", "the service's result (see svc_args)"},
			},
			Notes: []string{
				"Exactly one response per request, in order. The text \"unknown host service\" (unknown svc) and \"malformed request\" (see svc_request_discrimination) are protocol, not log lines. The wording of all other err text is informational: do not branch on it.",
				"A module that receives ok:true without a val where the service returns one treats that as a failure.",
			},
		},
		{
			Name:  "svc_request_discrimination",
			Where: "agent, on each incoming frame",
			Notes: []string{
				"A frame that is a JSON object with a \"svc\" key and no \"dial\" key is a svc_request. One with a \"dial\" key and no \"svc\" key is a dial_frame.",
				"Anything else (not JSON, not an object, neither key, both keys) is malformed: the agent answers {ok:false, err:\"malformed request\"} and ENDS the conversation, because the stream can no longer be trusted to be in step. Argument-validation failures on a recognised svc are different: they are answered ok:false and the conversation continues.",
				"This rule governs host-service traffic only. On a module's stdout the result frame (see module_process) is taken out BEFORE this rule is applied, because a result has neither a svc nor a dial key and would otherwise be called malformed. An agent that applies this rule to every frame ends the conversation at the module's last frame and loses the result.",
			},
		},
		{
			Name:  "dial_frame",
			Where: "both directions, on the same stream as svc messages, once a mesh.dial has been answered ok",
			Fields: []WireField{
				{"dial", "number (uint32)", always, "the dial id from the mesh.dial answer. Its presence is what makes a frame a dial_frame."},
				{"data", "string", omitEmpty, "standard padded base64 of the bytes. module->agent: bytes to send to the peer. agent->module: bytes the peer sent."},
				{"close", "bool", omitFalse, "true = this side is done with the dial."},
				{"err", "string", omitEmpty, "agent->module only, on a close: the dial ended in a failure rather than a clean hang-up."},
			},
			Notes: []string{
				"The agent starts relaying peer bytes only after the mesh.dial answer is on the wire, so a peer that speaks first never overtakes the answer.",
				"A dial_frame for an id that is not open is answered with {dial: that id, close: true, err: \"no such open dial\"}, never dropped.",
				"If the module closes first the agent sends nothing back. Each frame, base64 included, must still fit max_frame.",
				"A dial that is over can still leave frames in flight toward the module: bytes the peer sent just before it hung up, or the \"no such open dial\" answer to a close frame that crossed the agent's own hang-up. They always carry the id of a dial that is over, and ids are never reused within a conversation, so a module recognises them by an id lower than the dial it is waiting on and DROPS them. It must not read one as the answer to its next request, nor as traffic of the next dial.",
			},
		},
		{
			Name:  "task",
			Where: "core -> module; the FIRST frame on the module's stdin, exactly one (see module_process)",
			Fields: []WireField{
				{"command", "string", always, "the command name"},
				{"args", "string", always, "the raw argument string; \"\" when there are none (the key is still emitted)"},
			},
		},
		{
			Name:  "result",
			Where: "module -> core; the LAST frame on the module's stdout, exactly one (see module_process)",
			Fields: []WireField{
				{"output", "string", always, "the module's output"},
				{"err", "string", omitEmpty, "set when the invocation failed"},
			},
		},
		{
			Name:  "module_process",
			Where: "how an agent runs a Class II module: one child process per invocation, and the only two byte streams that carry any frame",
			Notes: []string{
				"One invocation is one process, one task and one result. The agent starts the module, sends the task, serves the module's host-service requests, receives the result, and the process exits. A module is not kept running between invocations.",
				"Channels: every frame in this file travels on the module's standard input (agent -> module) or its standard output (module -> agent). Standard error is NOT part of the protocol: it is free-form diagnostics, never parsed, kept by the agent only to explain a failure. There is no other channel (no extra file descriptor, no socket), so the same rule holds on every operating system.",
				"agent -> module, in order: the task frame FIRST (the JSON of a task as the body of exactly one frame, before any other frame), then svc_response and dial_frame frames, each only in answer to the module's traffic. The agent sends nothing before the task. A module reads the task before it does anything else.",
				"module -> agent, in order: zero or more svc_request and dial_frame frames, then exactly ONE result frame (the JSON of a result as the body of exactly one frame), and nothing after it. The result is the last frame the module writes. A result too large for one frame (constants.max_frame) cannot be sent: the module must fail instead (a result with err set, or exit without one); the agent never sees a split result.",
				"Telling the result from host-service traffic: both are on the same stream, and a result has neither a svc nor a dial key. The agent sorts each module->agent frame BEFORE applying svc_request_discrimination: a JSON object with no svc key, no dial key, and an output key or an err key is the result frame. Every other frame goes to the host-service rule unchanged, so {\"hello\":1} and {} are still malformed. The test is on key presence, which is why {\"err\":\"boom\"} alone is a result. CAVEAT FOR A NON-GO IMPLEMENTATION: the Go reference probes presence with pointer fields, which treat an explicit JSON null as an ABSENT key. So {\"output\":null} is NOT a result to the Go agent, and an implementation that distinguishes null-present from absent would disagree with it. Do not send explicit nulls for these keys; omit them.",
				"When the result frame arrives the agent stops serving: it closes the module's stdin and expects the process to exit. A module whose stdin reaches end-of-file at any other point has been abandoned by the agent and should exit.",
				"Success is a result frame received AND the process exiting with status 0. Each of these is a failure the agent reports by naming the module: the process ended without a result frame (whatever its exit status, including 0); any frame after the result frame; a frame cut off mid-body or over max_frame; a frame that is neither host-service traffic nor a result; a non-zero exit after a result; still running at the deadline.",
				"A result with err set is NOT a transport failure: it is the module reporting that the invocation failed, and the agent passes it on as the result.",
				"Deadline: the agent allows a module a fixed time from process start to exit (120 seconds unless the agent is configured otherwise), then kills it and reports a timeout that names the module. A module cannot extend it. The invocations vectors cover only the outcomes that do not depend on time.",
				"Process: the module is started with its own name as argv[0] and no further arguments; the task goes in the task frame, never in argv. The pre-shared key, if any, is in the environment variable named by constants.psk_env and is never in argv, where every local user could read it.",
			},
		},
		{
			Name:  "baked_entry",
			Where: "the table an implant carries: a JSON array of these, one per capability group",
			Fields: []WireField{
				{"group", "string", always, "capability group name; must be non-empty and unique in the table"},
				{"verdict", "string", always, "one of constants.verdicts"},
				{"class", "number", always, "constants.class_none/class_i/class_ii, a JSON number; 0 is emitted, not omitted"},
				{"module_id", "string", omitEmpty, "required when verdict is deliverable"},
				{"signer_kid", "string", omitEmpty, "the operator KID a delivered module must verify against; only on deliverable groups"},
			},
			Notes: []string{
				"A reader rejects the whole table on: invalid JSON or a wrong field type; an entry with an empty group; an unknown verdict; a deliverable entry with no module_id; a repeated group. Unknown fields are ignored and are not kept.",
				"An emitter sorts groups by name and removes duplicates, so two builds of one profile bake identical bytes.",
			},
		},
		{
			Name:  "module_envelope",
			Where: "a capability module as fetched and cached",
			Notes: []string{
				"inner = module_magic || payload || ed25519_signature(payload), 64-byte raw signature over the payload alone: no prehash, no domain prefix.",
				"With a non-empty psk: blob = nonce(12) || AES-256-GCM(inner), key = Key32(psk, seal_key_label), no additional data, 16-byte tag appended to the ciphertext. With an empty psk the blob is the bare inner form.",
				"Opening unseals first, then verifies the signature against the build's trusted operator key(s); a payload is returned only if it verifies. With no trusted key every module is refused.",
				"Errors: seal-open = the outer seal did not open (wrong psk, tamper, truncation and never-sealed are deliberately not told apart); not-enveloped = no magic after unsealing; bad-signature = well formed but not signed by a trusted key, or magic with no usable signature. seal-open versus bad-signature tells a prober which half it got right, so an implementation must collapse them before showing an error to any peer.",
			},
		},
	}
}

// --- the golden-file mechanics ---

func marshalVectors(v Vectors) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false) // the file is read by people; "<" should stay "<"
	e.SetIndent("", "  ")
	if err := e.Encode(v); err != nil {
		panic(err)
	}
	return b.Bytes()
}

// TestVectorsFileIsCurrent fails when the codec has changed and the committed
// file has not, so a contract change cannot happen silently. With -update it
// rewrites the file first.
func TestVectorsFileIsCurrent(t *testing.T) {
	want := marshalVectors(EmitVectors())
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorsPath, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("cannot read %s: %v\n  this file IS the contract the second implementation is tested against; without it there is nothing to conform to.\n  generate it with: go test ./pkg/capmod/ -run TestVectorsFileIsCurrent -update", vectorsPath, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is out of date: the Go codec now emits different vectors.\n"+
			"  Either the change was accidental (fix the codec), or the contract changed on purpose —\n"+
			"  then regenerate with -update, and the other implementation MUST be brought in line before it ships.\n"+
			"  first difference near byte %d", vectorsPath, firstDiff(got, want))
	}
}

func firstDiff(a, b []byte) int {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return n
}
