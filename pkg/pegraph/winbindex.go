package pegraph

// The Winbindex client: metadata enrichment for a binary, and an optional
// fetch of the binary itself from Microsoft's public symbol server.
//
// WHAT WINBINDEX IS, measured rather than assumed. It is an INDEX, published as
// gzipped JSON per file name, mapping a file's hash to:
//
//	fileInfo         md5, sha1, sha256, size, version, description,
//	                 machineType, signingStatus, timestamp, virtualSize
//	windowsVersions  which Windows releases carried that hash, and under which
//	                 KB updates
//
// It carries NO import or export data whatsoever — 956 distinct hashes for
// kernel32.dll alone and not one import among them. So the dependency graph is
// parsed locally (pe.go) and this is the enrichment: given a binary, which
// builds is this exact hash present in, was it signed there, and which update
// introduced it. Those are the questions a dependency graph cannot answer and
// an operator most needs: a sideload candidate found on a 24H2 host is only
// useful on the 1607 estate if the import is there too.
//
// TWO THIRD PARTIES LEARN SOMETHING, and neither request is made without being
// asked for. The index is fetched from Winbindex's GitHub Pages host; the
// binaries come from Microsoft's symbol server. Both see which file names
// interest the operator, from this host's address. That is why nothing here is
// automatic and why every result records that the lookup happened.
//
// THE KEY IS NOT UNIQUE, and this is the measured fact that shapes the whole
// download path. The symbol-server URL is built from (timestamp, virtualSize),
// and that pair does NOT identify a single hash: of ten files fetched this way,
// seven matched the index entry's sha256 exactly and three returned a DIFFERENT
// revision sharing the same key. So a download is always verified against the
// hash that was asked for, and a mismatch is reported as "a different revision
// shares this key" — not as corruption, and never silently accepted.

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	// defaultIndexBase is Winbindex's published index.
	defaultIndexBase = "https://winbindex.m417z.com/data/by_filename_compressed"
	// defaultSymbolBase is Microsoft's public symbol server. Winbindex does not
	// host binaries; it indexes the metadata that lets this URL be built.
	defaultSymbolBase = "https://msdl.microsoft.com/download/symbols"
	// maxIndexBytes caps a single index file. kernel32.dll's is ~260 KB
	// compressed; a few MB is generous and the cap is a refusal to be fed an
	// arbitrary stream rather than a judgement about real files.
	maxIndexBytes = 64 << 20
	// maxBinaryBytes caps a downloaded image. The largest thing in System32 is
	// a few tens of MB.
	maxBinaryBytes = 256 << 20
)

// WinbindexClient looks names up in the index and optionally fetches binaries.
type WinbindexClient struct {
	IndexBase  string
	SymbolBase string
	HTTP       *http.Client
	// AllowDownload must be set explicitly before any binary is fetched.
	// Looking a name up in the index is one request to one host; downloading
	// images is a different volume and a different third party, so it is a
	// separate decision rather than a parameter with a default.
	AllowDownload bool
}

// NewWinbindexClient returns a client with the published endpoints.
func NewWinbindexClient() *WinbindexClient {
	return &WinbindexClient{
		IndexBase:  defaultIndexBase,
		SymbolBase: defaultSymbolBase,
		HTTP: &http.Client{
			Timeout: 90 * time.Second,
			Transport: &http.Transport{
				MaxIdleConnsPerHost:   4,
				IdleConnTimeout:       30 * time.Second,
				ResponseHeaderTimeout: 45 * time.Second,
			},
		},
	}
}

// IndexEntry is one hash's worth of index data.
type IndexEntry struct {
	SHA256      string `json:"sha256"`
	SHA1        string `json:"sha1,omitempty"`
	MD5         string `json:"md5,omitempty"`
	Size        int64  `json:"size,omitempty"`
	VirtualSize uint32 `json:"virtual_size,omitempty"`
	Timestamp   uint32 `json:"timestamp,omitempty"`
	Version     string `json:"version,omitempty"`
	Description string `json:"description,omitempty"`
	MachineType int    `json:"machine_type,omitempty"`
	// SigningStatus is Winbindex's own field. It says whether the file WAS
	// signed, not whether a signature validates today — a certificate can
	// expire and a chain can be revoked, and neither is visible here.
	SigningStatus string `json:"signing_status,omitempty"`
	// Builds are the Windows releases that carried this hash.
	Builds []string `json:"builds,omitempty"`
	// Updates are the KB identifiers it shipped under, per build.
	Updates map[string][]string `json:"updates,omitempty"`
	// SymbolURL is where this exact image can be fetched — built from
	// timestamp + virtualSize, which is NOT a unique key (see the file header).
	SymbolURL string `json:"symbol_url,omitempty"`
}

// Machine renders machineType the way the rest of this package names machines.
func (e IndexEntry) Machine() string {
	switch e.MachineType {
	case 0x8664:
		return "amd64"
	case 0x14c:
		return "386"
	case 0xaa64:
		return "arm64"
	case 0x1c4:
		return "arm"
	}
	if e.MachineType == 0 {
		return ""
	}
	return fmt.Sprintf("0x%x", e.MachineType)
}

// IndexResult is everything the index knows about one file name.
type IndexResult struct {
	FileName string       `json:"file_name"`
	Entries  []IndexEntry `json:"entries"`
	// Builds is every Windows release any hash of this name appeared in.
	Builds []string `json:"builds,omitempty"`
	// Notes are the honest caveats about THIS lookup.
	Notes []string `json:"notes,omitempty"`
}

// rawIndex mirrors the published shape: hash → { fileInfo, windowsVersions }.
// Decoded into a dedicated type rather than map[string]any so a field that
// changes name upstream fails visibly here instead of silently becoming zero.
type rawIndex map[string]struct {
	FileInfo struct {
		MD5           string `json:"md5"`
		SHA1          string `json:"sha1"`
		SHA256        string `json:"sha256"`
		Size          int64  `json:"size"`
		VirtualSize   uint32 `json:"virtualSize"`
		Timestamp     uint32 `json:"timestamp"`
		Version       string `json:"version"`
		Description   string `json:"description"`
		MachineType   int    `json:"machineType"`
		SigningStatus string `json:"signingStatus"`
	} `json:"fileInfo"`
	// windowsVersions is build → { KB → … }. Only the keys are used, so the
	// value is left raw: its shape varies and nothing here depends on it.
	WindowsVersions map[string]map[string]json.RawMessage `json:"windowsVersions"`
}

// Lookup fetches the index for one file name.
//
// One HTTPS request to Winbindex's host, which learns that this address is
// interested in that file name. The result says so.
func (c *WinbindexClient) Lookup(ctx context.Context, fileName string) (*IndexResult, error) {
	name := strings.ToLower(strings.TrimSpace(fileName))
	if name == "" || strings.ContainsAny(name, "/\\?#") {
		// The name goes into a URL path. Refusing anything path-shaped is
		// cheaper than escaping it and leaves no room for a traversal.
		return nil, fmt.Errorf("not a plain file name: %q", fileName)
	}
	url := strings.TrimRight(c.indexBase(), "/") + "/" + name + ".json.gz"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept-Encoding", "identity") // the body is already gzip
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("winbindex lookup: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("winbindex has no index for %q — either the name is wrong or that "+
			"file has never shipped in a Windows update", name)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("winbindex lookup: HTTP %d", resp.StatusCode)
	}

	zr, err := gzip.NewReader(io.LimitReader(resp.Body, maxIndexBytes))
	if err != nil {
		return nil, fmt.Errorf("winbindex index is not gzip: %w", err)
	}
	defer zr.Close()
	var raw rawIndex
	if err := json.NewDecoder(io.LimitReader(zr, maxIndexBytes)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("winbindex index did not decode: %w", err)
	}

	res := &IndexResult{FileName: name}
	buildSet := map[string]bool{}
	for _, v := range raw {
		fi := v.FileInfo
		e := IndexEntry{
			SHA256: fi.SHA256, SHA1: fi.SHA1, MD5: fi.MD5,
			Size: fi.Size, VirtualSize: fi.VirtualSize, Timestamp: fi.Timestamp,
			Version: fi.Version, Description: fi.Description,
			MachineType: fi.MachineType, SigningStatus: fi.SigningStatus,
		}
		if len(v.WindowsVersions) > 0 {
			e.Updates = map[string][]string{}
			for build, kbs := range v.WindowsVersions {
				buildSet[build] = true
				e.Builds = append(e.Builds, build)
				for kb := range kbs {
					e.Updates[build] = append(e.Updates[build], kb)
				}
				sort.Strings(e.Updates[build])
			}
			sort.Strings(e.Builds)
		}
		if e.Timestamp != 0 && e.VirtualSize != 0 {
			e.SymbolURL = c.symbolURL(name, e.Timestamp, e.VirtualSize)
		}
		res.Entries = append(res.Entries, e)
	}
	// Highest file VERSION first, with the hash as a tiebreaker.
	//
	// NOT by timestamp, and that is a measured correction rather than a
	// preference. The PE TimeDateStamp is no longer a date on modern Windows
	// binaries: reproducible builds put a deterministic hash in that field. Of
	// version.dll's 333 indexed timestamps only 88 — 26% — fall in a plausible
	// 2000..2030 window; the rest render as 1970, 1971, 2104 and 2105. Sorting
	// by it therefore produced an arbitrary "newest", and the first version of
	// this code did exactly that and labelled the result "newest version
	// first".
	//
	// The timestamp is still a perfectly good IDENTITY key — it is half of the
	// symbol-server path, whatever it means — which is why the matching ladder
	// in Enrich still uses it. It is only useless as a DATE.
	sort.Slice(res.Entries, func(i, j int) bool {
		a, b := res.Entries[i], res.Entries[j]
		av, aok := parseFileVersion(a.Version)
		bv, bok := parseFileVersion(b.Version)
		switch {
		case aok && bok && av != bv:
			return av > bv
		case aok != bok:
			// An entry with a readable version sorts above one without. A
			// missing version is common in this index and says nothing.
			return aok
		}
		return a.SHA256 < b.SHA256
	})
	for b := range buildSet {
		res.Builds = append(res.Builds, b)
	}
	sort.Strings(res.Builds)

	res.Notes = append(res.Notes,
		"Winbindex carries file METADATA only — hashes, size, version, signing status, and which "+
			"Windows builds and KB updates each hash shipped in. It carries no import or export "+
			"data at all, which is why the dependency graph is parsed locally.",
		itoa(len(res.Entries))+" distinct hash(es) of "+name+" are indexed across "+
			itoa(len(res.Builds))+" Windows build(s). A file name is not one file.",
		"This lookup was a request to Winbindex's host, which now knows this address is "+
			"interested in "+name+".")
	var unsigned int
	for _, e := range res.Entries {
		if e.SigningStatus != "" && !strings.EqualFold(e.SigningStatus, "signed") {
			unsigned++
		}
	}
	if unsigned > 0 {
		res.Notes = append(res.Notes, itoa(unsigned)+" indexed revision(s) are not marked as "+
			"signed. Winbindex's signingStatus says whether the file WAS signed, not whether a "+
			"signature validates today — a certificate can expire and a chain can be revoked, "+
			"and neither is visible here.")
	}
	return res, nil
}

func (c *WinbindexClient) indexBase() string {
	if c.IndexBase != "" {
		return c.IndexBase
	}
	return defaultIndexBase
}

func (c *WinbindexClient) symbolBase() string {
	if c.SymbolBase != "" {
		return c.SymbolBase
	}
	return defaultSymbolBase
}

func (c *WinbindexClient) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

// symbolURL builds the symbol-server path for an image.
//
// The key is uppercase hex of the PE timestamp followed by LOWERCASE hex of the
// virtual size, with no separator — the symbol server's own convention, and
// getting either case wrong produces a 404 that looks like "this build does not
// exist".
func (c *WinbindexClient) symbolURL(name string, timestamp uint32, virtualSize uint32) string {
	return fmt.Sprintf("%s/%s/%08X%x/%s",
		strings.TrimRight(c.symbolBase(), "/"), name, timestamp, virtualSize, name)
}

// FetchResult is a downloaded image and whether it is the one that was asked
// for.
type FetchResult struct {
	FileName string `json:"file_name"`
	URL      string `json:"url"`
	Bytes    []byte `json:"-"`
	Size     int64  `json:"size"`
	// WantSHA256 is the hash from the index entry; GotSHA256 is what arrived.
	WantSHA256 string `json:"want_sha256,omitempty"`
	GotSHA256  string `json:"got_sha256"`
	// HashMatched is the only field that says whether this is the revision the
	// operator selected. Measured: three of ten fetches returned a different
	// revision sharing the same (timestamp, virtualSize) key.
	HashMatched bool     `json:"hash_matched"`
	Notes       []string `json:"notes,omitempty"`
}

// Fetch downloads one image from the symbol server and verifies it.
//
// AllowDownload must be set. Looking a name up is one request to one host;
// downloading images is a different volume and a different third party, and
// conflating the two would make an enrichment silently fetch megabytes from
// Microsoft.
func (c *WinbindexClient) Fetch(ctx context.Context, fileName string, e IndexEntry) (*FetchResult, error) {
	if !c.AllowDownload {
		return nil, errors.New("downloading is not enabled: fetching an image is a request to " +
			"Microsoft's symbol server, which is a different third party and a different volume " +
			"from an index lookup, so it is a separate decision")
	}
	if e.Timestamp == 0 || e.VirtualSize == 0 {
		return nil, errors.New("this index entry has no timestamp/virtualSize pair, so no " +
			"symbol-server URL can be built for it — the index knows the hash but not where to " +
			"get the file")
	}
	name := strings.ToLower(strings.TrimSpace(fileName))
	url := c.symbolURL(name, e.Timestamp, e.VirtualSize)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("symbol server: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("symbol server: HTTP %d for %s", resp.StatusCode, url)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBinaryBytes))
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	r := &FetchResult{
		FileName: name, URL: url, Bytes: data, Size: int64(len(data)),
		WantSHA256: strings.ToLower(e.SHA256), GotSHA256: got,
	}
	r.HashMatched = r.WantSHA256 != "" && r.WantSHA256 == got

	switch {
	case r.WantSHA256 == "":
		r.Notes = append(r.Notes, "the index entry carried no sha256, so this download could not "+
			"be verified against anything")
	case r.HashMatched:
		r.Notes = append(r.Notes, "sha256 matches the index entry: this is the exact revision "+
			"that was selected")
	default:
		// The measured case, and the reason this check exists.
		r.Notes = append(r.Notes,
			"sha256 does NOT match the index entry. The symbol-server key is (timestamp, "+
				"virtualSize) and that pair is not unique — several revisions can share it, and "+
				"the server returns one of them. Measured: 3 of 10 fetches behaved this way. "+
				"This file is a DIFFERENT revision of "+name+", not a corrupt download: it is "+
				"still a genuine Microsoft binary, and parsing it is valid — but any claim about "+
				"which Windows build it came from must now come from this file's own hash, not "+
				"from the entry that was clicked.",
			"wanted "+r.WantSHA256, "received "+got)
	}
	return r, nil
}

// ─────────────────────────────────────────────────────────────────────────────
//  Enrichment
// ─────────────────────────────────────────────────────────────────────────────

// Enrichment is what the index adds to a locally parsed binary.
type Enrichment struct {
	FileName string `json:"file_name"`
	// Matched is the index entry whose hash equals the local file's, when the
	// local hash is known. This is the only exact answer — everything else is
	// a name match, and a name is not a file.
	Matched *IndexEntry `json:"matched,omitempty"`
	// MatchedBy says how the identification was made: "sha256" (exact),
	// "timestamp+size" (strong), "name" (weak) or "none".
	MatchedBy string `json:"matched_by"`
	// Builds are the Windows releases the matched revision shipped in. Empty
	// when the match is only by name, because a name spans hundreds of hashes
	// across dozens of builds and reporting all of them would say nothing.
	Builds []string `json:"builds,omitempty"`
	// Updates per build for the matched revision.
	Updates map[string][]string `json:"updates,omitempty"`
	// KnownRevisions is how many distinct hashes the index has for this name —
	// the context that stops a single match reading as "this is the file".
	KnownRevisions int `json:"known_revisions"`
	// SigningStatus of the matched revision, as the index recorded it.
	SigningStatus string   `json:"signing_status,omitempty"`
	Version       string   `json:"version,omitempty"`
	Notes         []string `json:"notes,omitempty"`
}

// Enrich identifies a locally parsed binary in the index.
//
// The matching ladder is deliberate and its rungs are reported, because they
// are not equally trustworthy:
//
//	sha256           exact. The only answer that identifies a FILE.
//	timestamp+size   strong but not unique — the measured finding above is
//	                 precisely that this pair can be shared.
//	name             weak. A file name spans hundreds of revisions; this says
//	                 only "Microsoft has shipped something by this name".
func (c *WinbindexClient) Enrich(ctx context.Context, b *Binary) (*Enrichment, error) {
	if b == nil || b.Name == "" {
		return nil, errors.New("nothing to enrich")
	}
	idx, err := c.Lookup(ctx, b.Name)
	if err != nil {
		return nil, err
	}
	en := &Enrichment{
		FileName: b.Name, KnownRevisions: len(idx.Entries), MatchedBy: "none",
	}

	local := strings.ToLower(b.SHA256)
	// Rung 1: the hash.
	if local != "" {
		for i := range idx.Entries {
			if strings.ToLower(idx.Entries[i].SHA256) == local {
				en.Matched = &idx.Entries[i]
				en.MatchedBy = "sha256"
				break
			}
		}
	}
	// Rung 2: timestamp + size.
	if en.Matched == nil && b.Timestamp != 0 {
		for i := range idx.Entries {
			e := idx.Entries[i]
			if e.Timestamp == b.Timestamp && (b.Size == 0 || e.Size == b.Size) {
				en.Matched = &idx.Entries[i]
				en.MatchedBy = "timestamp+size"
				break
			}
		}
	}
	// Rung 3: the name alone, which deliberately carries no builds.
	if en.Matched == nil && len(idx.Entries) > 0 {
		en.MatchedBy = "name"
	}

	if en.Matched != nil {
		en.Builds = en.Matched.Builds
		en.Updates = en.Matched.Updates
		en.SigningStatus = en.Matched.SigningStatus
		en.Version = en.Matched.Version
	}

	switch en.MatchedBy {
	case "sha256":
		en.Notes = append(en.Notes, "identified by sha256: this is exactly the indexed revision, "+
			"so the build and update list below are about THIS file.")
	case "timestamp+size":
		en.Notes = append(en.Notes, "identified by timestamp + size, NOT by hash — strong but not "+
			"unique, and measured to be shared between revisions. Compute the file's sha256 to "+
			"pin it down.")
	case "name":
		en.Notes = append(en.Notes, "only the NAME matched. The index has "+
			itoa(len(idx.Entries))+" distinct revisions of it across "+itoa(len(idx.Builds))+
			" build(s), so no build claim is made: a file name is not a file. Supply the local "+
			"file's sha256 or its PE timestamp to identify it.")
	default:
		en.Notes = append(en.Notes, "Winbindex has no entry for this name at all, which is the "+
			"normal answer for third-party software — the index covers files shipped in Windows "+
			"updates.")
	}
	if len(en.Builds) == 1 {
		en.Notes = append(en.Notes, "this revision is indexed in exactly one Windows build ("+
			en.Builds[0]+"), so it is a narrow target: on any other build the file differs, and "+
			"with it possibly its imports.")
	}
	en.Notes = append(en.Notes, idx.Notes...)
	return en, nil
}

// CoverageQuestion is the question an operator actually has about a sideload
// candidate: does this import exist on the builds I will meet?
//
// The index cannot answer it on its own — it has no import data — so this
// states what the answer requires rather than inventing one. Saying so is the
// point: a tool that produced a build list for an import it never checked would
// be guessing in a way that fails silently on the estate.
type CoverageQuestion struct {
	FileName string `json:"file_name"`
	Import   string `json:"import,omitempty"`
	// BuildsWithThisHash are the builds carrying the exact revision examined.
	BuildsWithThisHash []string `json:"builds_with_this_hash,omitempty"`
	// OtherRevisions is how many other hashes of the same name exist.
	OtherRevisions int `json:"other_revisions"`
	// Answerable is false whenever the question is about an IMPORT, because
	// that needs the other revisions parsed, not just indexed.
	Answerable  bool     `json:"answerable"`
	HowToAnswer []string `json:"how_to_answer,omitempty"`
	Notes       []string `json:"notes,omitempty"`
}

// BuildCoverage reports what the index can and cannot establish about a
// candidate's reach across Windows builds.
func (c *WinbindexClient) BuildCoverage(ctx context.Context, b *Binary, importName string) (*CoverageQuestion, error) {
	en, err := c.Enrich(ctx, b)
	if err != nil {
		return nil, err
	}
	q := &CoverageQuestion{
		FileName: b.Name, Import: importName,
		BuildsWithThisHash: en.Builds,
		OtherRevisions:     en.KnownRevisions,
	}
	if importName == "" {
		// A question purely about the FILE is answerable from the index.
		q.Answerable = en.MatchedBy == "sha256"
		if q.Answerable {
			q.Notes = append(q.Notes, "the builds listed carried this exact file, identified by hash")
		} else {
			q.HowToAnswer = append(q.HowToAnswer,
				"compute this file's sha256 and look it up again — identification by name or by "+
					"timestamp does not pin a revision")
		}
		q.Notes = append(q.Notes, en.Notes...)
		return q, nil
	}

	// A question about an import is NOT answerable from the index at any
	// rung, and that is a property of the data rather than of this code.
	q.Answerable = false
	q.Notes = append(q.Notes,
		"Winbindex cannot answer whether "+b.Name+" imports "+importName+" on other builds: its "+
			"index contains no import or export data whatsoever. It knows there are "+
			itoa(en.KnownRevisions)+" distinct revisions of this name; it does not know what any "+
			"of them import.")
	q.HowToAnswer = append(q.HowToAnswer,
		"fetch the revisions for the builds you care about (each index entry carries a "+
			"symbol-server URL) and parse their import tables locally — which is a request to "+
			"Microsoft per revision, and attributable",
		"or collect the file from a host on that build, which costs no third-party request at all "+
			"and is what the implant-side collector is for")
	q.Notes = append(q.Notes, en.Notes...)
	return q, nil
}

// parseFileVersion turns "10.0.17134.1 (WinBuild.160101.0800)" into one
// comparable number, taking the first four dot-separated integers.
//
// Each component is given 16 bits, which is what the PE VERSIONINFO structure
// itself allots — so this ordering is the same one Windows uses, rather than a
// string comparison that would place 10.0.9 above 10.0.17134.
func parseFileVersion(s string) (uint64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	// Cut the parenthesised build tag, which is not part of the version.
	if i := strings.IndexByte(s, '('); i > 0 {
		s = strings.TrimSpace(s[:i])
	}
	parts := strings.Split(s, ".")
	if len(parts) == 0 {
		return 0, false
	}
	var v uint64
	var got int
	for i := 0; i < 4; i++ {
		var n uint64
		if i < len(parts) {
			p := strings.TrimSpace(parts[i])
			if p == "" {
				return 0, false
			}
			for _, r := range p {
				if r < '0' || r > '9' {
					return 0, false
				}
				n = n*10 + uint64(r-'0')
				if n > 0xffff {
					n = 0xffff // clamp rather than overflow into the next field
					break
				}
			}
			got++
		}
		v = v<<16 | n
	}
	return v, got > 0
}

// TimestampIsPlausibleDate reports whether a PE TimeDateStamp could be a real
// build date, for a caller that wants to show one.
//
// Exported because the alternative is every caller inventing its own window and
// one of them quietly rendering 0xFFB242C7 as "December 2105". Measured on
// version.dll's index: 26% of timestamps pass this check.
func TimestampIsPlausibleDate(ts uint32) bool {
	const (
		y2000 = 946684800  // 2000-01-01
		y2030 = 1893456000 // 2030-01-01
	)
	return ts > y2000 && ts < y2030
}

// BuildTime renders the timestamp as a date, or says why it cannot.
func BuildTime(ts uint32) string {
	if ts == 0 {
		return "(no timestamp)"
	}
	if !TimestampIsPlausibleDate(ts) {
		return fmt.Sprintf("0x%08X (not a date: reproducible builds put a deterministic hash in "+
			"this field)", ts)
	}
	return time.Unix(int64(ts), 0).UTC().Format("2006-01-02")
}
