package persist

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// HostFacts is what the implant reports about the machine it is on. It is
// handed in, never collected here: this package is console-side and does no
// host I/O. Any field may be empty, because not every host has every fact (a
// container has no machine-id).
type HostFacts struct {
	MachineID    string
	Hostname     string
	BootPlatform string
	PrimaryMAC   string
}

// Names of the facts a fingerprint can be derived from. They appear in the
// fingerprint itself, so they are part of its format.
const (
	FactMachineID    = "machine-id"
	FactHostname     = "hostname"
	FactBootPlatform = "boot-platform"
	FactPrimaryMAC   = "primary-mac"
)

// factOrder is the order facts are hashed and listed in. It is a slice, not a
// map or reflection over HostFacts, because either of those would let the
// digest vary between runs or when a field is added in the middle.
var factOrder = []string{FactMachineID, FactHostname, FactBootPlatform, FactPrimaryMAC}

func (f HostFacts) value(name string) string {
	switch name {
	case FactMachineID:
		return f.MachineID
	case FactHostname:
		return f.Hostname
	case FactBootPlatform:
		return f.BootPlatform
	case FactPrimaryMAC:
		return f.PrimaryMAC
	}
	return ""
}

const fingerprintVersion = "fp1"

// Fingerprint is the key the ledger is addressed by. It is not the peer ID,
// because persistence exists so the implant comes back, and it comes back as a
// different peer: a row keyed on the old peer would point at something that no
// longer exists and nobody could act on it.
//
// The result is "fp1:<fact names>:<sha256 hex>", for example
// "fp1:hostname,boot-platform:3f...". A fingerprint hashed from two facts and
// one hashed from four are not comparable: if the digest were all that came
// back, a host whose machine-id became readable later would get a different
// fingerprint for the same machine and every row written before that would be
// unfindable, with nothing to say why. Naming the contributing facts in the
// value makes the basis visible, so a caller can tell "different host" from
// "same host, derived from different facts" (see FingerprintFacts).
//
// Each value is trimmed and lower-cased first, since /etc/machine-id is read
// with its trailing newline and MAC and host name case varies with how they
// were asked for. The digest covers each fact's name and the length of its
// value as well as the value, so "ab"+"c" is not "a"+"bc", and a host name of
// "x" is not the same host as a machine-id of "x".
//
// With no facts at all the result is empty. A digest of nothing would be one
// value shared by every such host, and the ledger refuses an empty fingerprint
// on Add, which is the right failure.
func Fingerprint(facts HostFacts) string {
	h := sha256.New()
	h.Write([]byte(fingerprintVersion))
	var used []string
	for _, name := range factOrder {
		v := strings.ToLower(strings.TrimSpace(facts.value(name)))
		if v == "" {
			continue
		}
		used = append(used, name)
		fmt.Fprintf(h, "\x00%s\x00%d\x00%s", name, len(v), v)
	}
	if len(used) == 0 {
		return ""
	}
	return fingerprintVersion + ":" + strings.Join(used, ",") + ":" + hex.EncodeToString(h.Sum(nil))
}

// FingerprintFacts reports which facts a fingerprint was derived from, in the
// order they were hashed. Two fingerprints can be compared only when these
// match; ok is false for a string that Fingerprint could not have produced.
func FingerprintFacts(fp string) (facts []string, ok bool) {
	parts := strings.Split(fp, ":")
	if len(parts) != 3 || parts[0] != fingerprintVersion || len(parts[2]) != sha256.Size*2 {
		return nil, false
	}
	if _, err := hex.DecodeString(parts[2]); err != nil {
		return nil, false
	}
	// Names must be a non-empty subset of factOrder, in that order, so the
	// listing cannot claim a basis the hash was not built from.
	next := 0
	for _, name := range strings.Split(parts[1], ",") {
		found := false
		for ; next < len(factOrder); next++ {
			if factOrder[next] == name {
				found = true
				next++
				break
			}
		}
		if !found {
			return nil, false
		}
		facts = append(facts, name)
	}
	return facts, true
}

// RepointToPeer re-associates one engagement's rows for a host with the peer
// that is reachable now, and returns them so the caller can show what was
// repointed.
//
// What it is NOT (the confusion C4 named at its root, which is why this used
// to be called Adopt beside ClaimFound's own, unrelated job): it changes no
// stored row. ClaimFound (lifecycle_claim.go) is the one function in this
// package that writes a ledger row for a discovered artefact; this one only
// ever reads. A caller that wants both — repointing an orphaned host's rows
// at a new peer AND turning a bare discovery into a removable row — calls
// each for its own reason, and neither can be mistaken for doing the other's
// job by name alone any more.
//
// A returning rascal has a new peer ID, so its rows still name the peer that
// installed them. Rows in StateRemoved are left out: they are history and
// there is nothing on the host for the new peer to act on. Every other
// state is repointed — StateRemoved is the only exclusion.
//
// The engagement is a parameter and is filtered here, not left to the caller.
// The file ledger is cross-engagement, so two engagements can hold rows on one
// host, and a caller that forgot to filter would hand the operator another
// engagement's persistence to remove.
//
// It is a read-side association, used immediately and never persisted: the
// returned rows carry the new Peer and the ledger keeps the peer that installed
// each row. The live mesh, not a ledger column, is the authority on which peer
// reaches a host, and a stored peer would go stale the moment the process
// restarted. remove finds rows by fingerprint, so it does not need one.
//
// Rows the ledger could not read cannot be matched to a host, because their
// fingerprint is not trustworthy. They are neither repointed nor allowed to
// stop the readable rows being served (R15). They come back as the
// *DamagedError (R22), a separate result so that it cannot be dropped without
// writing `_`: an empty []Entry beside a non-nil report means "some rows
// could not be checked", not "this host holds nothing". It is nil when none
// are damaged. The error is for a failure to read the ledger at all.
func RepointToPeer(l Ledger, engagement, fp, peer string) ([]Entry, *DamagedError, error) {
	// An empty Filter field matches every row, so without these checks an
	// empty engagement or fingerprint would repoint the whole ledger for one host.
	switch {
	case engagement == "":
		return nil, nil, errors.New("persist repoint: no engagement")
	case fp == "":
		return nil, nil, errors.New("persist repoint: no host fingerprint")
	case peer == "":
		return nil, nil, errors.New("persist repoint: no peer to repoint the rows to")
	}
	rows, err := l.List(Filter{Engagement: engagement, Fingerprint: fp})
	if err != nil {
		return nil, nil, fmt.Errorf("persist repoint: list rows for %s: %w", fp, err)
	}
	// Asked for after the listing, and its failure is an error rather than
	// "no damage": a damage check that did not run proves nothing.
	bad, err := l.Unreadable()
	if err != nil {
		return nil, nil, fmt.Errorf("persist repoint: check for unreadable rows: %w", err)
	}
	var repointed []Entry
	for _, e := range rows {
		if e.State == StateRemoved {
			continue
		}
		e.Peer = peer
		repointed = append(repointed, e)
	}
	if len(bad) == 0 {
		return repointed, nil, nil
	}
	return repointed, &DamagedError{Path: damagePath(l, bad), Rows: bad}, nil
}

// damagePath is the header path for a report built from Unreadable. A union
// has no single location, so the rows' own paths are used, as SelectLedger
// does; a lone ledger's rows carry none and it names itself. Without this the
// header reads "persist ledger:  has N unreadable row(s)".
func damagePath(l Ledger, bad []Unreadable) string {
	var paths []string
	seen := map[string]bool{}
	for _, r := range bad {
		if r.Path != "" && !seen[r.Path] {
			seen[r.Path] = true
			paths = append(paths, r.Path)
		}
	}
	if len(paths) > 0 {
		return strings.Join(paths, " and ")
	}
	if lc, ok := l.(locator); ok {
		return lc.Location()
	}
	return ""
}
