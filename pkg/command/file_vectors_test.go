package command

// Conformance vectors for the `file` stream protocol — the wire `download` and
// `upload` ride on, and the strings an operator reads.
//
// WHY THIS ONE IS DIFFERENT FROM THE OTHER COMMAND VECTORS. Everything else in
// pkg/command answers over the mesh envelope. These two open a SECOND stream, on
// their own protocol id, with their own framing — and both of them run ON THE
// RASCAL and dial the OPERATOR, which is the opposite of what their names
// suggest. `download` tells the operator to SAVE; `upload` tells the operator to
// FETCH. A port that got the direction backwards would open a stream that the
// far side answers correctly and that means the opposite thing.
//
// WHAT A PORT GETS WRONG HERE, which is what these vectors are chosen to catch:
//
//   - THE HEADER IS JSON FOLLOWED BY EXACTLY ONE `\n`, because Go writes it
//     with json.Encoder.Encode. The responder discards exactly one separator
//     byte, so a port that wrote NONE loses the first byte of every file and
//     one that wrote TWO adds a leading 0x0a. The reference carries a comment
//     saying this corrupted downloads before it was fixed; it is a contract
//     now, not an implementation detail.
//   - GO'S json.Encoder HTML-ESCAPES BY DEFAULT. A path containing `<`, `>` or
//     `&` is written as `\u003c`, `\u003e`, `\u0026`. Measured here, because a
//     port using a plain serialiser produces different BYTES for the same path
//     — and the header is read by a JSON decoder, so it still works, which is
//     exactly why the difference would go unnoticed until something compared
//     the stream.
//   - A `fetch` responder answers with a LINE before the body: `OK <size>\n`,
//     or `ERROR: <message>\n`. The size is advisory — the body ends when the
//     stream does — and a port that trusted it would truncate or hang.
//   - The protocol id is PSK-derived. The static `/app/file/1.0.0` applies only
//     without a key, and a port that hard-coded it talks to nobody on a real
//     mesh while every local test passes.
//
// Regenerate with: go test ./pkg/command/ -run TestFileVectorsFileIsCurrent -update-file

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/vectorcount"
)

var updateFileVectors = flag.Bool("update-file", false,
	"rewrite pkg/command/testdata/file-vectors.json from this implementation")

const fileVectorsPath = "testdata/file-vectors.json"
const fileVectorsRustCopy = "../../core-rs/testdata/file-vectors.json"

type fileVectorFile struct {
	Note      string            `json:"note"`
	Constants map[string]any    `json:"constants"`
	Protocols []fileProtoVec    `json:"protocol_ids"`
	Headers   []fileHeaderVec   `json:"headers"`
	Responses []fileResponseVec `json:"fetch_responses"`
	Bodies    []fileBodyVec     `json:"save_bodies"`
	Replies   []fileReplyVec    `json:"replies"`
	Flows     []fileFlowVec     `json:"flows"`
}

type fileProtoVec struct {
	PSK string `json:"psk"`
	ID  string `json:"id"`
	Why string `json:"why"`
}

// fileHeaderVec pins the exact bytes an initiator puts on the stream.
type fileHeaderVec struct {
	Name string `json:"name"`
	Cmd  string `json:"cmd"`
	Path string `json:"path"`
	Hex  string `json:"wire_hex"`
	Text string `json:"wire_text"`
	Why  string `json:"why"`
}

// fileResponseVec pins the line a `fetch` responder sends before the body.
type fileResponseVec struct {
	Name string `json:"name"`
	Line string `json:"line"`
	OK   bool   `json:"ok"`
	Size int64  `json:"size"`
	Why  string `json:"why"`
}

// fileBodyVec pins the separator rule: what the responder writes to disk given
// the bytes that follow the JSON object.
type fileBodyVec struct {
	Name     string `json:"name"`
	AfterHex string `json:"after_json_hex"`
	SavedHex string `json:"saved_hex"`
	Why      string `json:"why"`
}

type fileReplyVec struct {
	Name string `json:"name"`
	Text string `json:"text"`
	Why  string `json:"why"`
}

// fileFlowVec states who dials whom, because the names mislead.
type fileFlowVec struct {
	Command string `json:"command"`
	RunsOn  string `json:"runs_on"`
	Dials   string `json:"dials"`
	Header  string `json:"header_cmd"`
	Then    string `json:"then"`
	Why     string `json:"why"`
}

func buildFileVectors(t *testing.T) fileVectorFile {
	t.Helper()

	// The exact bytes Go's encoder produces, taken from the encoder itself.
	encode := func(h FileHeader) []byte {
		var buf bytes.Buffer
		if err := json.NewEncoder(&buf).Encode(h); err != nil {
			t.Fatalf("encoding %+v: %v", h, err)
		}
		return buf.Bytes()
	}

	headers := []fileHeaderVec{
		{Name: "save-plain", Cmd: "save", Path: "/tmp/loot.bin",
			Why: "the ordinary download header: the field order is cmd then path, and the " +
				"object ends with exactly one newline"},
		{Name: "fetch-plain", Cmd: "fetch", Path: "/tmp/payload.exe",
			Why: "and the ordinary upload header"},
		{Name: "path-with-angle-brackets", Cmd: "save", Path: "/tmp/a<b>c",
			Why: "GO'S ENCODER HTML-ESCAPES BY DEFAULT, so these become \\u003c and \\u003e. A " +
				"port using a plain serialiser writes different bytes for the same path — and " +
				"it still DECODES, which is why nobody notices until the streams are compared"},
		{Name: "path-with-ampersand", Cmd: "fetch", Path: "/tmp/a&b",
			Why: "the third escaped character"},
		{Name: "path-with-quote", Cmd: "save", Path: "/tmp/a\"b",
			Why: "a quote is escaped the ordinary JSON way, not as \\u0022"},
		{Name: "path-with-backslash", Cmd: "save", Path: `C:\loot\x.bin`,
			Why: "a Windows path: every backslash doubles, which is the shape a port that " +
				"hand-built the JSON gets wrong"},
		{Name: "path-non-ascii", Cmd: "save", Path: "/tmp/Übergabe.txt",
			Why: "NOT escaped: Go's encoder emits UTF-8 for anything outside its HTML set"},
		{Name: "path-empty", Cmd: "fetch", Path: "",
			Why: "an empty path is encoded, not omitted — there is no omitempty on these fields"},
		{Name: "path-with-newline", Cmd: "save", Path: "/tmp/a\nb",
			Why: "THE ONE THAT WOULD BREAK A LINE-BASED READER. The newline inside the path is " +
				"escaped as \\n, so the object still ends at the FIRST real newline. A port " +
				"that framed the header by scanning for 0x0a is correct only because of this"},
	}
	for i := range headers {
		b := encode(FileHeader{Cmd: headers[i].Cmd, Path: headers[i].Path})
		headers[i].Hex = hex.EncodeToString(b)
		headers[i].Text = string(b)
	}

	responses := []fileResponseVec{
		{Name: "ok-with-size", Line: "OK 1024\n", OK: true, Size: 1024,
			Why: "the ordinary answer; the size is ADVISORY — the body ends when the stream " +
				"does, and a port that trusted it would truncate or hang"},
		{Name: "ok-zero-bytes", Line: "OK 0\n", OK: true, Size: 0,
			Why: "an empty file is a successful fetch, not an error"},
		{Name: "ok-lowercase", Line: "ok 512\n", OK: true, Size: 512,
			Why: "MEASURED: the reference compares the token case-INSENSITIVELY " +
				"(strings.EqualFold), so a port matching \"OK\" exactly would reject this"},
		{Name: "ok-without-size", Line: "OK\n", OK: true, Size: 0,
			Why: "no size field: not an error, and the size stays zero. A port that required " +
				"two tokens would fail a response the reference accepts"},
		{Name: "error-line", Line: "ERROR: open /nope: no such file or directory\n",
			OK: false, Size: 0,
			Why: "the failure form. The whole trimmed line is quoted back to the operator, " +
				"prefix included"},
		{Name: "error-bare", Line: "ERROR\n", OK: false, Size: 0,
			Why: "the check is a PREFIX test, so this is a failure too"},
		{Name: "unknown-line", Line: "something else\n", OK: true, Size: 0,
			Why: "ANYTHING THAT IS NOT \"ERROR...\" IS TREATED AS SUCCESS and the body is read. " +
				"Recorded rather than smoothed over: it is the reference's behaviour and a " +
				"stricter port would refuse a transfer Go completes"},
	}
	for _, r := range responses {
		ok, size := fetchResponseVerdict(r.Line)
		if ok != r.OK || size != r.Size {
			t.Fatalf("fetch response %q: implementation says ok=%v size=%d, the vector says ok=%v size=%d",
				r.Line, ok, size, r.OK, r.Size)
		}
	}

	// The separator rule, exercised through the real saveBodyReader.
	bodies := []fileBodyVec{
		{Name: "separator-then-content", AfterHex: hex.EncodeToString([]byte("\nhello")),
			Why: "the ordinary case: the encoder's newline is dropped and the file is `hello`"},
		{Name: "separator-then-newline-content",
			AfterHex: hex.EncodeToString([]byte("\n\nhello")),
			Why: "A FILE THAT LEGITIMATELY BEGINS WITH A NEWLINE SURVIVES. Exactly one byte is " +
				"dropped, so the content's own newline is kept — the vector that distinguishes " +
				"'drop one' from 'drop all leading newlines'"},
		{Name: "separator-only", AfterHex: hex.EncodeToString([]byte("\n")),
			Why: "a zero-length file: the separator is all there is"},
		{Name: "no-separator", AfterHex: hex.EncodeToString([]byte("hello")),
			Why: "a sender that emitted no separator: the first byte is PUT BACK rather than " +
				"eaten, so no real data is lost"},
		{Name: "nothing-at-all", AfterHex: "",
			Why: "an empty stream saves an empty file rather than failing"},
		{Name: "binary-content",
			AfterHex: hex.EncodeToString([]byte{'\n', 0x00, 0xFF, 0x0A, 0x7F}),
			Why: "the body is BYTES: a NUL and a high byte pass through, and the 0x0a inside it " +
				"is content and not a separator"},
	}
	for i := range bodies {
		after, err := hex.DecodeString(bodies[i].AfterHex)
		if err != nil {
			t.Fatalf("%s: bad hex: %v", bodies[i].Name, err)
		}
		bodies[i].SavedHex = hex.EncodeToString(saveBodyForVectors(t, after))
	}

	replies := []fileReplyVec{
		{Name: "download-complete", Text: fmt.Sprintf("Download complete: %d bytes transferred to %s", 4096, "/tmp/loot.bin"),
			Why: "the success line; the path is the OPERATOR'S, which is where the file landed"},
		{Name: "upload-complete", Text: fmt.Sprintf("Upload complete: %d bytes transferred to %s", 4096, "/tmp/payload.exe"),
			Why: "and here the path is the RASCAL'S, for the same reason"},
		{Name: "download-usage", Text: "usage: download <remote_path> <local_path>",
			Why: "remote first: the file is read on the rascal and written on the operator"},
		{Name: "upload-usage", Text: "usage: upload <local_path> <remote_path>",
			Why: "and local first, which is the opposite order — the one an operator mistypes"},
		{Name: "no-operator", Text: "could not determine operator peer ID",
			Why: "a command with no source peer cannot dial anybody"},
		{Name: "open-failed", Text: "failed to open file on target: x",
			Why: "download's read error, prefixed"},
		{Name: "stream-failed", Text: "failed to open stream to operator: x",
			Why: "shared by both: the operator did not accept a file stream"},
		{Name: "response-unreadable", Text: "failed to read stream response: x",
			Why: "upload only: the OK line never arrived"},
		{Name: "operator-open-failed", Text: "operator agent failed to open file: ERROR: x",
			Why: "upload only, and the WHOLE far-side line is quoted including its ERROR prefix"},
		{Name: "create-failed", Text: "failed to create file on target: x",
			Why: "upload only: the rascal could not write the destination"},
		{Name: "transfer-failed", Text: "failed during file transfer: x",
			Why: "shared by both, for a failure mid-copy"},
	}

	flows := []fileFlowVec{
		{
			Command: "download", RunsOn: "the rascal", Dials: "the operator",
			Header: "save",
			Then:   "the rascal writes the file's bytes; the operator saves them to <local_path>",
			Why: "THE NAME IS FROM THE OPERATOR'S POINT OF VIEW AND THE WORK IS NOT. A port " +
				"that read `download` as 'ask the operator for a file' would send `fetch` and " +
				"receive the operator's own file instead of sending its own",
		},
		{
			Command: "upload", RunsOn: "the rascal", Dials: "the operator",
			Header: "fetch",
			Then: "the operator answers OK <size> and streams its file; the rascal writes it " +
				"to <remote_path>",
			Why: "the mirror image, and the reason the two headers are the opposite of the two " +
				"command names",
		},
	}

	const demoPSK = "92R3grEUg4VTqtuJUYnW6rHRZzZwSa5E"
	protos := []fileProtoVec{
		{PSK: demoPSK, ID: node.DeriveProtocolID(demoPSK, "file", FileProtocolID),
			Why: "the id a file stream is opened on, derived from the mesh key"},
		{PSK: "", ID: node.DeriveProtocolID("", "file", FileProtocolID),
			Why: "the static id, which applies only without a key — and is the one a port " +
				"hard-codes by accident, after which it talks to nobody on a real mesh"},
	}

	return fileVectorFile{
		Note: "Conformance vectors for the `file` stream protocol (pkg/command/filehandler.go), " +
			"which `download` and `upload` ride on. " +
			"NORMATIVE: an implementation is correct when it writes each `headers` vector's " +
			"bytes for the given cmd and path, reads each `fetch_responses` line to the same " +
			"verdict and size, saves each `save_bodies` case to the same bytes, and produces " +
			"the `replies` strings. " +
			"BOTH COMMANDS RUN ON THE RASCAL AND DIAL THE OPERATOR, and their headers are the " +
			"OPPOSITE of their names: `download` sends `save` and `upload` sends `fetch` — see " +
			"`flows`. A port that read the names as instructions would move files the wrong way. " +
			"THE HEADER IS JSON FOLLOWED BY EXACTLY ONE 0x0a, because Go writes it with " +
			"json.Encoder.Encode, and the responder DISCARDS EXACTLY ONE separator byte: a " +
			"sender that writes none loses the first byte of every file and one that writes two " +
			"adds a leading 0x0a. `separator-then-newline-content` is the vector that " +
			"distinguishes 'drop one' from 'drop all leading newlines', and `no-separator` " +
			"shows the byte is PUT BACK rather than eaten. " +
			"GO'S json.Encoder HTML-ESCAPES BY DEFAULT: `<`, `>` and `&` in a path become " +
			"\\u003c, \\u003e and \\u0026. A port using a plain serialiser writes different " +
			"BYTES for the same path and the header still DECODES, which is why the difference " +
			"goes unnoticed until the streams are compared. Anything outside that set, " +
			"including non-ASCII, is emitted as UTF-8. " +
			"A `fetch` RESPONDER SENDS A LINE BEFORE THE BODY: `OK <size>` or `ERROR: ...`, " +
			"newline-terminated. The OK token is compared case-INSENSITIVELY, a missing size is " +
			"not an error, the ERROR check is a PREFIX test, and ANYTHING ELSE IS TREATED AS " +
			"SUCCESS — recorded rather than smoothed over, because a stricter port would refuse " +
			"a transfer the reference completes. THE SIZE IS ADVISORY: the body ends when the " +
			"stream does. " +
			"THE PROTOCOL ID IS PSK-DERIVED (`protocol_ids`). " +
			"WHAT THIS FILE DOES NOT DEFINE: the transfer PROGRESS events, which are " +
			"observability and go nowhere without a sink; the 250 ms progress interval; who may " +
			"ask (the command path is already operator-signed); and any path restriction — the " +
			"reference deliberately allows absolute paths on both ends, since the operator runs " +
			"it. " +
			"Regenerate with: go test ./pkg/command/ -run TestFileVectorsFileIsCurrent -update-file",
		Constants: map[string]any{
			"static_protocol_id":   FileProtocolID,
			"header_encoding":      "JSON object, then exactly one 0x0a",
			"header_html_escaped":  true,
			"separator_bytes":      1,
			"fetch_ok_prefix":      "OK",
			"fetch_ok_case_folded": true,
			"fetch_error_prefix":   "ERROR",
			"size_is_advisory":     true,
			"commands": map[string]string{
				"download": "save",
				"upload":   "fetch",
			},
		},
		Protocols: protos,
		Headers:   headers,
		Responses: responses,
		Bodies:    bodies,
		Replies:   replies,
		Flows:     flows,
	}
}

// saveBodyForVectors runs the real saveBodyReader over the bytes that follow a
// JSON header, returning what would be written to disk.
//
// The stream is built as the reference's responder sees it: the JSON object
// WITHOUT the encoder's newline, then the bytes under test — so `after_json_hex`
// is the only separator in play and the vectors control it.
func saveBodyForVectors(t *testing.T, afterJSON []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(FileHeader{Cmd: "save", Path: "/tmp/x"}); err != nil {
		t.Fatalf("encoding the vectors' header: %v", err)
	}
	object := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})

	stream := append(append([]byte(nil), object...), afterJSON...)
	dec := json.NewDecoder(bytes.NewReader(stream))
	var h FileHeader
	if err := dec.Decode(&h); err != nil {
		t.Fatalf("decoding the vectors' header: %v", err)
	}
	// The decoder has consumed the object and buffered whatever it over-read,
	// which is exactly the state HandleFileStream's save branch is in.
	out, err := io.ReadAll(saveBodyReader(dec, bytes.NewReader(nil)))
	if err != nil {
		t.Fatalf("reading the save body: %v", err)
	}
	return out
}

func TestFileVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildFileVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the file vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateFileVectors {
		if err := os.MkdirAll(filepath.Dir(fileVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(fileVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the file vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			fileVectorsPath, len(enc), fileVectorsPath, fileVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(fileVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-file", fileVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestFileVectorsFileIsCurrent -update-file",
			fileVectorsPath)
	}
}

// TestFileVectorsAreSatisfiedByThisImplementation replays the committed file.
func TestFileVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(fileVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", fileVectorsPath, err)
	}
	var vf fileVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", fileVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(fileVectorsPath, []vectorcount.Row{
		{What: "headers", Got: len(vf.Headers), Want: 9},
		{What: "fetch_responses", Got: len(vf.Responses), Want: 7},
		{What: "save_bodies", Got: len(vf.Bodies), Want: 6},
		{What: "replies", Got: len(vf.Replies), Want: 11},
		{What: "flows", Got: len(vf.Flows), Want: 2},
	}); msg != "" {
		t.Fatal(msg)
	}

	for _, p := range vf.Protocols {
		if got := node.DeriveProtocolID(p.PSK, "file", FileProtocolID); got != p.ID {
			t.Errorf("protocol id for psk %q is %q, the file says %q", p.PSK, got, p.ID)
		}
	}

	for _, h := range vf.Headers {
		var buf bytes.Buffer
		if err := json.NewEncoder(&buf).Encode(FileHeader{Cmd: h.Cmd, Path: h.Path}); err != nil {
			t.Fatalf("%s: %v", h.Name, err)
		}
		if got := hex.EncodeToString(buf.Bytes()); got != h.Hex {
			t.Errorf("headers/%s: %s, the file says %s. %s", h.Name, got, h.Hex, h.Why)
		}
		if buf.Bytes()[buf.Len()-1] != '\n' {
			t.Errorf("headers/%s: the encoded header does not end with a newline", h.Name)
		}
		if bytes.Count(buf.Bytes(), []byte{'\n'}) != 1 {
			t.Errorf("headers/%s: the header carries %d newlines; the separator rule needs "+
				"exactly one", h.Name, bytes.Count(buf.Bytes(), []byte{'\n'}))
		}
	}

	for _, r := range vf.Responses {
		ok, size := fetchResponseVerdict(r.Line)
		if ok != r.OK || size != r.Size {
			t.Errorf("fetch_responses/%s: ok=%v size=%d, the file says ok=%v size=%d. %s",
				r.Name, ok, size, r.OK, r.Size, r.Why)
		}
	}

	for _, b := range vf.Bodies {
		after, err := hex.DecodeString(b.AfterHex)
		if err != nil {
			t.Fatalf("%s: bad hex: %v", b.Name, err)
		}
		got := hex.EncodeToString(saveBodyForVectors(t, after))
		if got != b.SavedHex {
			t.Errorf("save_bodies/%s: saved %s, the file says %s. %s",
				b.Name, got, b.SavedHex, b.Why)
		}
	}

	// The flows are prose, and the one machine-checkable part is which header
	// each command sends — which is the thing a port gets backwards.
	want := map[string]string{"download": "save", "upload": "fetch"}
	for _, f := range vf.Flows {
		if want[f.Command] != f.Header {
			t.Errorf("flows/%s: the file says it sends %q and the contract is %q. %s",
				f.Command, f.Header, want[f.Command], f.Why)
		}
	}
}

// TestUploadUsesTheSharedResponseParse is the guard that keeps a second copy
// from appearing. The reading used to be inline in upload.go; two copies of a
// parse whose rules are this loose is how two paths come to disagree about what
// "OK" means, and the vectors would then describe only one of them.
func TestUploadUsesTheSharedResponseParse(t *testing.T) {
	src, err := os.ReadFile("upload.go")
	if err != nil {
		t.Fatalf("reading upload.go: %v", err)
	}
	if !bytes.Contains(src, []byte("fetchResponseVerdict")) {
		t.Error("upload.go does not call fetchResponseVerdict: it has its own copy of the " +
			"response-line reading, which the vectors do not cover")
	}
	for _, lit := range []string{"EqualFold", "HasPrefix(responseMsg"} {
		if bytes.Contains(src, []byte(lit)) {
			t.Errorf("upload.go still carries %q; that decision belongs to "+
				"fetchResponseVerdict alone", lit)
		}
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
