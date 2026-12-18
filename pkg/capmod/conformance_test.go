package capmod_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"

	"internal/sync-mesh/pkg/capmod"
	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/signing"
)

// loadCommitted reads the COMMITTED vectors file. Nothing in the conformance
// test below calls EmitVectors: a test that compared the emitter with itself
// would pass for free and prove nothing. The second-language implementation
// runs the mirror image of this test against the same file.
func loadCommitted(t *testing.T) Vectors {
	t.Helper()
	b, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("cannot read the committed vectors %s: %v\n  without them there is no contract to check the Go codec against", vectorsPath, err)
	}
	var v Vectors
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields() // a field this test does not understand is a vector it silently skips
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("%s does not parse as the vector schema: %v", vectorsPath, err)
	}
	return v
}

var trustVectorSigner sync.Once

// The trust anchor is process-global and append-only (see envelope_test.go), so
// the vectors' published test key is added once. It is only ever a TEST key: it
// is in a public file, and a real build must never trust it.
func trustVectorKey(t *testing.T, c Constants) {
	t.Helper()
	pub := mustHex(c.TrustedSignerPublicHex)
	trustVectorSigner.Do(func() {
		if err := signing.AddOperatorKey(base64.StdEncoding.EncodeToString(pub)); err != nil {
			t.Fatalf("AddOperatorKey: %v", err)
		}
	})
}

func TestGoCodecMatchesTheCommittedVectors(t *testing.T) {
	v := loadCommitted(t)

	// A truncated or emptied file must not read as "everything passed".
	for name, n := range map[string]int{
		"frames": len(v.Frames), "svc": len(v.Svc), "dial": len(v.Dial),
		"baked": len(v.Baked), "tasks": len(v.Tasks), "envelopes": len(v.Envelopes),
		"wire_shapes": len(v.WireShapes), "invocations": len(v.Invocations),
	} {
		if n == 0 {
			t.Fatalf("the committed vectors have no %q section: the contract would go unchecked", name)
		}
	}

	t.Run("constants", func(t *testing.T) { checkConstants(t, v.Constants) })
	t.Run("frames", func(t *testing.T) {
		for _, f := range v.Frames {
			t.Run(f.Name, func(t *testing.T) { checkFrame(t, f) })
		}
	})
	t.Run("svc", func(t *testing.T) {
		for _, s := range v.Svc {
			t.Run(s.Name, func(t *testing.T) { checkSvc(t, s) })
		}
	})
	t.Run("dial", func(t *testing.T) {
		for _, d := range v.Dial {
			t.Run(d.Name, func(t *testing.T) { checkDial(t, d) })
		}
	})
	t.Run("baked", func(t *testing.T) {
		for _, b := range v.Baked {
			t.Run(b.Name, func(t *testing.T) { checkBaked(t, b) })
		}
	})
	t.Run("tasks", func(t *testing.T) {
		for _, tv := range v.Tasks {
			t.Run(tv.Name, func(t *testing.T) { checkTask(t, tv) })
		}
	})
	t.Run("invocations", func(t *testing.T) {
		for _, iv := range v.Invocations {
			t.Run(iv.Name, func(t *testing.T) {
				checkInvocationFrames(t, iv)
				// The replay needs a real process; on a platform with no runner
				// the frame checks above are all this reaches.
				replayInvocation(t, iv)
			})
		}
	})
	t.Run("envelopes", func(t *testing.T) {
		trustVectorKey(t, v.Constants)
		for _, e := range v.Envelopes {
			t.Run(e.Name, func(t *testing.T) { checkEnvelope(t, e) })
		}
	})
}

func checkConstants(t *testing.T, c Constants) {
	if c.MaxFrame != capmod.MaxFrame {
		t.Errorf("max_frame %d, Go has %d: peers would disagree on what 'too big' means", c.MaxFrame, capmod.MaxFrame)
	}
	if c.ModuleMagicHex != hx([]byte("RDCAPMOD1\n")) {
		t.Errorf("module magic changed: %s", c.ModuleMagicHex)
	}
	if c.ClassNone != int(capmod.ClassNone) || c.ClassI != int(capmod.ClassI) || c.ClassII != int(capmod.ClassII) {
		t.Errorf("class numbers differ from Go (none=%d I=%d II=%d): a baked table would be misread across implementations", c.ClassNone, c.ClassI, c.ClassII)
	}
	if !reflect.DeepEqual(c.Verdicts, []string{string(capmod.VerdictDeliverable), string(capmod.VerdictBakedOnly), string(capmod.VerdictPlane)}) {
		t.Errorf("verdict names differ from Go: %v", c.Verdicts)
	}
	if c.PSKEnv != capmod.PSKEnv || c.PSKEnv == "" {
		t.Errorf("psk_env is %q, Go uses %q: a module would look for the key under a name the agent never sets", c.PSKEnv, capmod.PSKEnv)
	}
	if !reflect.DeepEqual(c.Services, []string{string(capmod.SvcScopeCheck), string(capmod.SvcLootWrite), string(capmod.SvcMeshDial), string(capmod.SvcProgress)}) {
		t.Errorf("service names differ from Go: %v — the set is closed and part of the contract", c.Services)
	}
	if c.MaxDialHops != capmod.MaxDialHops || c.MaxDialHops < 1 {
		t.Errorf("max_dial_hops is %d, Go allows %d: a chain one side accepts and the other refuses would fail only on the hop that crosses the line", c.MaxDialHops, capmod.MaxDialHops)
	}
	for _, k := range []struct{ seed, pub string }{
		{c.TrustedSignerSeedHex, c.TrustedSignerPublicHex},
		{c.UntrustedSignerSeedHex, c.UntrustedSignerPublicHex},
	} {
		if got := hx(ed25519.NewKeyFromSeed(mustHex(k.seed)).Public().(ed25519.PublicKey)); got != k.pub {
			t.Errorf("seed %s derives public key %s, file says %s", k.seed, got, k.pub)
		}
	}
}

func frameErrCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, io.EOF):
		return "eof"
	case errors.Is(err, capmod.ErrShortFrame):
		return "short-frame"
	case errors.Is(err, capmod.ErrFrameTooLarge):
		return "frame-too-large"
	}
	return "other: " + err.Error()
}

func checkFrame(t *testing.T, f FrameVec) {
	switch f.Op {
	case "roundtrip":
		body, wire := mustHex(f.BodyHex), mustHex(f.WireHex)
		var buf bytes.Buffer
		if err := capmod.WriteFrame(&buf, body); err != nil {
			t.Fatalf("WriteFrame: %v", err)
		}
		if !bytes.Equal(buf.Bytes(), wire) {
			t.Errorf("frame %q: Go writes %x, contract says %x — a peer would misread every message this codec sends", f.Name, buf.Bytes(), wire)
		}
		got, err := capmod.ReadFrame(bytes.NewReader(wire))
		if err != nil || !bytes.Equal(got, body) || got == nil {
			t.Errorf("frame %q: Go reads %x (err %v) from %x, contract says the body is %x", f.Name, got, err, wire, body)
		}
	case "stream":
		r := bytes.NewReader(mustHex(f.WireHex))
		for i, want := range f.BodiesHex {
			got, err := capmod.ReadFrame(r)
			if err != nil || !bytes.Equal(got, mustHex(want)) {
				t.Fatalf("frame %q: body %d is %x (err %v), contract says %s — frames are not being split where the contract splits them", f.Name, i, got, err, want)
			}
		}
		if _, err := capmod.ReadFrame(r); err != io.EOF {
			t.Errorf("frame %q: after the last frame Go returned %v, contract says a clean end of stream", f.Name, err)
		}
	case "read-fail":
		body, err := capmod.ReadFrame(bytes.NewReader(mustHex(f.WireHex)))
		if got := frameErrCode(err); got != f.Error || body != nil {
			t.Errorf("frame %q: reading %s gave %q (body %x), contract says %q — a hostile or truncated stream would be handled differently by the two sides", f.Name, f.WireHex, got, body, f.Error)
		}
	case "at-cap-ok":
		var buf bytes.Buffer
		if err := capmod.WriteFrame(&buf, make([]byte, f.BodyLen)); err != nil {
			t.Fatalf("frame %q: a body of exactly %d bytes was refused (%v); the cap is inclusive, and a peer sending this would be cut off", f.Name, f.BodyLen, err)
		}
		wire := buf.Bytes()
		if len(wire) != 4+f.BodyLen || hx(wire[:4]) != f.WireHeaderHex || len(bytes.Trim(wire[4:], "\x00")) != 0 {
			t.Errorf("frame %q: wrote %d bytes with header %x, contract says header %s then %d zero bytes", f.Name, len(wire), wire[:min(4, len(wire))], f.WireHeaderHex, f.BodyLen)
		}
		got, err := capmod.ReadFrame(bytes.NewReader(wire))
		if err != nil || len(got) != f.BodyLen {
			t.Errorf("frame %q: reading back a frame of exactly %d bytes gave %d bytes, err %v; the cap is inclusive", f.Name, f.BodyLen, len(got), err)
		}
	case "write-fail":
		var buf bytes.Buffer
		err := capmod.WriteFrame(&buf, make([]byte, f.BodyLen))
		if got := frameErrCode(err); got != f.Error {
			t.Errorf("frame %q: writing %d bytes gave %q, contract says %q", f.Name, f.BodyLen, got, f.Error)
		}
		if buf.Len() != 0 {
			t.Errorf("frame %q: %d bytes reached the wire before the refusal; the peer would wait forever on a body that never comes", f.Name, buf.Len())
		}
	default:
		t.Fatalf("frame %q: unknown op %q", f.Name, f.Op)
	}
}

func checkSvc(t *testing.T, s SvcVec) {
	resp, calls, serveErr, err := runExchange(s.Host, s.RequestJSON)
	if err != nil {
		t.Fatalf("exchange failed: %v", err)
	}
	if resp != s.ResponseJSON {
		t.Errorf("svc %q: agent answered %s, contract says %s — a module would act on a different answer than the contract promises", s.Name, resp, s.ResponseJSON)
	}
	wantCalls := []HostCall(nil)
	if s.HostCall != nil {
		wantCalls = []HostCall{*s.HostCall}
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Errorf("svc %q: the host saw %+v, contract says %+v — the agent decoded the request differently", s.Name, calls, wantCalls)
	}
	if ended := errors.Is(serveErr, capmod.ErrMalformedRequest); ended != (s.AgentEnds == "malformed-request") {
		t.Errorf("svc %q: ServeHost returned %v, contract says agent_ends=%q", s.Name, serveErr, s.AgentEnds)
	} else if s.AgentEnds == "" && serveErr != nil {
		t.Errorf("svc %q: ServeHost ended the conversation (%v) on a request the contract says it survives", s.Name, serveErr)
	}

	if s.Svc == "" {
		return
	}
	sent, outcome, val := moduleSide(capmod.SvcName(s.Svc), moduleArg(s), s.ResponseJSON)
	if !s.Raw && sent != s.RequestJSON {
		t.Errorf("svc %q: the module side encodes the request as %s, contract says %s", s.Name, sent, s.RequestJSON)
	}
	if outcome != s.ModuleOutcome || val != s.ModuleVal {
		t.Errorf("svc %q: shown %s the module concludes %q/%q, contract says %q/%q — a denial or refusal could be read as success",
			s.Name, s.ResponseJSON, outcome, val, s.ModuleOutcome, s.ModuleVal)
	}
}

type dialWire struct {
	Dial  *uint32 `json:"dial"`
	Data  []byte  `json:"data"`
	Close bool    `json:"close"`
	Err   string  `json:"err"`
}

func checkDial(t *testing.T, d DialVec) {
	got, peerGot, serveErr, err := runDial(d.Steps, mustHex(d.PeerSendsHex), d.PeerReceiveBytes)
	if err != nil || serveErr != nil {
		t.Fatalf("dial %q: err=%v serve=%v", d.Name, err, serveErr)
	}
	if !reflect.DeepEqual(got, d.Steps) {
		t.Errorf("dial %q: the conversation on the wire was\n  %+v\ncontract says\n  %+v\n  a module and an agent would fall out of step", d.Name, got, d.Steps)
	}
	if hx(peerGot) != d.PeerReceivedHex {
		t.Errorf("dial %q: the peer received %x, contract says %s — bytes the module sent did not reach the far end intact", d.Name, peerGot, d.PeerReceivedHex)
	}

	// The module's own dial codec against the same frames.
	var agentFrames bytes.Buffer
	var id uint32
	var wantData []byte
	var wantEnd string // "" none, "eof", or the err text
	for _, s := range d.Steps {
		var f dialWire
		json.Unmarshal([]byte(s.JSON), &f)
		if f.Dial == nil {
			continue // a service request/answer, not dial traffic
		}
		id = *f.Dial
		if s.Dir == "module->agent" {
			var wire bytes.Buffer
			c := capmod.NewDialConn(rwOf(nil, &wire), id)
			switch {
			case f.Close:
				c.Close()
			case len(f.Data) > 0:
				c.Write(f.Data)
			default:
				continue
			}
			if body, _ := capmod.ReadFrame(&wire); string(body) != s.JSON {
				t.Errorf("dial %q: DialConn encodes this as %s, contract says %s", d.Name, body, s.JSON)
			}
			continue
		}
		capmod.WriteFrame(&agentFrames, []byte(s.JSON))
		wantData = append(wantData, f.Data...)
		if f.Close {
			wantEnd = "eof"
			if f.Err != "" {
				wantEnd = f.Err
			}
		}
	}
	if agentFrames.Len() > 0 {
		c := capmod.NewDialConn(rwOf(&agentFrames, io.Discard), id)
		data, rerr := io.ReadAll(c)
		if !bytes.Equal(data, wantData) {
			t.Errorf("dial %q: DialConn read %x from the agent's frames, contract says %x", d.Name, data, wantData)
		}
		switch {
		case wantEnd == "eof" && rerr != nil:
			t.Errorf("dial %q: a clean peer hang-up surfaced as %v, not end-of-file", d.Name, rerr)
		case wantEnd != "eof" && wantEnd != "" && (rerr == nil || rerr.Error() != wantEnd):
			t.Errorf("dial %q: a failed hang-up surfaced as %v, contract says %q", d.Name, rerr, wantEnd)
		}
	}
}

func rwOf(r io.Reader, w io.Writer) io.ReadWriter {
	if r == nil {
		r = bytes.NewReader(nil)
	}
	return struct {
		io.Reader
		io.Writer
	}{r, w}
}

// bakedErrCode names a ParseBakedForm failure by the contract's code. The
// matching is by Go's message text, which is Go's business; the vectors carry
// only the code.
func bakedErrCode(err error) string {
	if err == nil {
		return ""
	}
	m := err.Error()
	switch {
	case strings.Contains(m, "no group name"):
		return "no-group"
	case strings.Contains(m, "unknown verdict"):
		return "unknown-verdict"
	case strings.Contains(m, "names no module"):
		return "no-module"
	case strings.Contains(m, "twice"):
		return "duplicate-group"
	case strings.Contains(m, "baked form: "):
		return "malformed-json"
	}
	return "other: " + m
}

func checkBaked(t *testing.T, b BakedVec) {
	got, err := capmod.ParseBakedForm([]byte(b.Input))
	if !b.Valid {
		if code := bakedErrCode(err); code != b.Error || got != nil {
			t.Fatalf("baked %q: parsing %s gave %q, contract says %q — an implant would accept a table the contract says is invalid", b.Name, b.Input, code, b.Error)
		}
		return
	}
	if err != nil {
		t.Fatalf("baked %q: a valid table was refused: %v", b.Name, err)
	}
	if len(got) != len(b.Table) {
		t.Fatalf("baked %q: %d groups parsed, contract says %d", b.Name, len(got), len(b.Table))
	}
	for _, r := range b.Table {
		p, ok := got[r.Group]
		if !ok {
			t.Errorf("baked %q: group %q missing from the parsed table", b.Name, r.Group)
			continue
		}
		want := capmod.GroupPlan{
			Group: r.Group, Verdict: capmod.Verdict(r.Verdict), Class: capmod.Class(r.Class),
			ModuleID: capmod.ModuleID(r.ModuleID), SignerKID: r.SignerKID,
		}
		if !reflect.DeepEqual(p, want) {
			t.Errorf("baked %q: group %q parses to %+v, contract says %+v (Commands and Reason must stay empty — an implant must not hold operator prose)", b.Name, r.Group, p, want)
		}
	}
}

func checkTask(t *testing.T, tv TaskVec) {
	switch {
	case tv.Task != nil:
		var got capmod.Task
		if err := json.Unmarshal([]byte(tv.JSON), &got); err != nil || got != *tv.Task {
			t.Errorf("task %q: %s decodes to %+v (err %v), contract says %+v", tv.Name, tv.JSON, got, err, *tv.Task)
		}
		if b, _ := json.Marshal(tv.Task); !tv.DecodeOnly && string(b) != tv.JSON {
			t.Errorf("task %q: Go encodes %+v as %s, contract says %s", tv.Name, *tv.Task, b, tv.JSON)
		}
	case tv.Result != nil:
		var got capmod.Result
		if err := json.Unmarshal([]byte(tv.JSON), &got); err != nil || got != *tv.Result {
			t.Errorf("result %q: %s decodes to %+v (err %v), contract says %+v", tv.Name, tv.JSON, got, err, *tv.Result)
		}
		if b, _ := json.Marshal(tv.Result); !tv.DecodeOnly && string(b) != tv.JSON {
			t.Errorf("result %q: Go encodes %+v as %s, contract says %s", tv.Name, *tv.Result, b, tv.JSON)
		}
	default:
		t.Errorf("task vector %q carries neither a task nor a result", tv.Name)
	}
}

func envErrCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, capmod.ErrSealOpen):
		return "seal-open"
	case errors.Is(err, capmod.ErrBadSignature):
		return "bad-signature"
	case errors.Is(err, capmod.ErrNotEnveloped):
		return "not-enveloped"
	}
	return "other: " + err.Error()
}

func checkEnvelope(t *testing.T, e EnvelopeVec) {
	blob, payload := mustHex(e.BlobHex), mustHex(e.PayloadHex)

	if e.PSK != "" && e.KeyHex != "" {
		k := keyderiv.Key32(e.PSK, "capmod")
		if hx(k[:]) != e.KeyHex {
			t.Errorf("envelope %q: Key32(psk, \"capmod\") is %x, contract says %s — the key schedule drifted and no module could be opened", e.Name, k, e.KeyHex)
		}
	}

	if e.SealReproducible {
		var priv ed25519.PrivateKey = ed25519.NewKeyFromSeed(mustHex(e.SignerSeedHex))
		var nonce [12]byte
		copy(nonce[:], mustHex(e.NonceHex))
		got, err := capmod.SealModuleWith(payload, priv, e.PSK, nonce)
		if err != nil {
			t.Fatalf("SealModuleWith: %v", err)
		}
		if !bytes.Equal(got, blob) {
			t.Errorf("envelope %q: Go seals to\n  %x\ncontract says\n  %x\n  the other implementation would not be able to open what this one produces, nor the reverse", e.Name, got, blob)
		}
		// The inner form, via an independent decrypt rather than via OpenModule.
		in := blob
		if e.PSK != "" {
			key := keyderiv.Key32(e.PSK, "capmod")
			block, _ := aes.NewCipher(key[:])
			gcm, _ := cipher.NewGCM(block)
			var err error
			in, err = gcm.Open(nil, blob[:12], blob[12:], nil)
			if err != nil {
				t.Fatalf("envelope %q: blob is not nonce(12)||AES-256-GCM(inner): %v", e.Name, err)
			}
		}
		if hx(in) != e.InnerHex {
			t.Errorf("envelope %q: inner form is %x, contract says %s (magic || payload || ed25519(payload))", e.Name, in, e.InnerHex)
		}
	}

	opened, err := capmod.OpenModule(blob, e.PSK)
	if code := envErrCode(err); code != e.Error {
		t.Fatalf("envelope %q: opening gave %q, contract says %q — the distinction between a bad seal and a bad signature is a security signal and must be the same on both sides", e.Name, code, e.Error)
	}
	if e.Error != "" {
		if opened != nil {
			t.Errorf("envelope %q: a payload (%x) came back alongside a refusal", e.Name, opened)
		}
		return
	}
	if !bytes.Equal(opened, payload) {
		t.Errorf("envelope %q: opened to %x, contract says %x", e.Name, opened, payload)
	}
}

// checkInvocationFrames is the part of an invocation vector that needs no
// process: the task frame, the sort of each module->agent frame, and the order.
// It runs on every platform.
func checkInvocationFrames(t *testing.T, iv InvocationVec) {
	t.Helper()
	if len(iv.Steps) == 0 || iv.Steps[0].Dir != "agent->module" || iv.Steps[0].Kind != "task" {
		t.Fatalf("invocation %q: the first frame must be the agent's task — the contract says nothing precedes it", iv.Name)
	}
	results := 0
	for i, st := range iv.Steps {
		if i > 0 && st.Kind == "task" {
			t.Errorf("invocation %q: step %d is a second task; there is exactly one", iv.Name, i)
		}
		switch st.Dir {
		case "agent->module":
			if st.Kind == "task" {
				var wire bytes.Buffer
				capmod.WriteFrame(&wire, []byte(st.JSON))
				got, err := capmod.ReadTask(&wire)
				if err != nil {
					t.Errorf("invocation %q: ReadTask refused the contract's task frame %s: %v — a module could not start", iv.Name, st.JSON, err)
				}
				if b, _ := json.Marshal(got); string(b) != st.JSON {
					t.Errorf("invocation %q: the task decodes to %+v and re-encodes as %s, contract says %s", iv.Name, got, b, st.JSON)
				}
			}
		case "module->agent":
			res, isRes, err := capmod.IsResultFrame([]byte(st.JSON))
			if isRes != (st.Kind == "result") {
				t.Errorf("invocation %q step %d: Go sorts %s as result=%v, contract says kind %q — the agent would end the conversation at the module's last frame, or take a service call for a result", iv.Name, i, st.JSON, isRes, st.Kind)
			}
			if st.Kind == "result" {
				results++
				// A result frame in a FAILED invocation (non-zero exit, a frame
				// after it) is still sorted as a result, but the vector pins no
				// value for it: the invocation's outcome is the failure.
				if err != nil {
					t.Errorf("invocation %q: result frame %s is unreadable: %v", iv.Name, st.JSON, err)
				}
				if iv.Result != nil && res != *iv.Result {
					t.Errorf("invocation %q: result frame %s decodes to %+v, contract says %+v", iv.Name, st.JSON, res, iv.Result)
				}
				// WriteResult always emits the output key; a frame that omits it
				// ({"err":"boom"}) is deliberately a different spelling of the
				// same result, so only compare the spellings that should match.
				if strings.Contains(st.JSON, `"output"`) {
					var wire bytes.Buffer
					if err := capmod.WriteResult(&wire, res); err != nil {
						t.Fatalf("WriteResult: %v", err)
					}
					if body, _ := capmod.ReadFrame(&wire); string(body) != st.JSON {
						t.Errorf("invocation %q: WriteResult emits %s, contract says %s", iv.Name, body, st.JSON)
					}
				}
			}
		default:
			t.Fatalf("invocation %q: bad direction %q", iv.Name, st.Dir)
		}
	}
	if (iv.Outcome == "ok") != (iv.Result != nil) {
		t.Errorf("invocation %q: outcome %q but result %v", iv.Name, iv.Outcome, iv.Result)
	}
	if results > 1 {
		t.Errorf("invocation %q: %d result frames; there is exactly one", iv.Name, results)
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
