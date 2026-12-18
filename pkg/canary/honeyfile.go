package canary

import (
	"os"
	"path/filepath"
	"strings"
)

// honeyState is the baseline we record for a planted honeyfile. A subsequent stat
// that diverges from the baseline (or a vanished file) is treated as tampering.
type honeyState struct {
	present bool
	size    int64
	mtime   int64
	atime   int64 // best-effort; 0 when the platform/FS does not expose it
}

// plantHoneyfiles writes each KindHoneyfile token's decoy to disk (unless it already
// exists) and records a baseline for change detection. Paths support ~ and $VAR
// expansion so one build keys to per-user locations. Planting failures are silent
// (best-effort, warnings-not-refusals): a path we cannot write simply carries no
// tripwire rather than aborting the agent.
func (e *Engine) plantHoneyfiles() {
	for _, tok := range e.cfg.TokensByKind(KindHoneyfile) {
		path := expandHoneyPath(tok.Value)
		if path == "" {
			continue
		}
		created := false
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if dir := filepath.Dir(path); dir != "" {
				_ = os.MkdirAll(dir, 0o755)
			}
			if err := os.WriteFile(path, e.honeyContent(tok), 0o600); err != nil {
				continue // couldn't plant here; skip this token
			}
			created = true
		}
		st, ok := statHoney(path)
		if !ok {
			continue
		}
		e.mu.Lock()
		e.baseln[tok.ID] = st
		if created {
			e.planted = append(e.planted, path)
		}
		e.mu.Unlock()
	}
}

// honeyContent builds the decoy's bytes. If the build also carries a passive
// (DNS/HTTP) token, we embed it so a defender who exfiltrates and *uses* the decoy
// trips the passive canary too — the read we cannot observe locally becomes an
// externally-observable hit. This is the honeytoken bridge from V4 to V1/V2.
func (e *Engine) honeyContent(tok Token) []byte {
	var b strings.Builder
	if tok.Label != "" {
		b.WriteString("# " + tok.Label + "\n")
	}
	// Fold in a passive token as bait, if one exists.
	if dns := e.cfg.TokensByKind(KindDNS); len(dns) > 0 {
		b.WriteString("server=" + dns[0].Value + "\n")
	}
	if http := e.cfg.TokensByKind(KindHTTP); len(http) > 0 {
		b.WriteString("endpoint=" + http[0].Value + "\n")
	}
	if b.Len() == 0 {
		// No passive bait available — a plausible, inert credential-looking stub.
		b.WriteString("[credentials]\nusername=svc_backup\npassword=Wi7nter2024!\n")
	}
	return []byte(b.String())
}

// honeyTrips re-stats each watched honeyfile and returns a trip for every one that
// changed vs its baseline (modified, replaced, deleted, or — where the FS exposes
// atime — read). Detecting a pure READ requires a relatime/strictatime mount; on
// noatime/relatime-suppressed filesystems only modify/delete/replace are observable
// (documented rest-gap — the embedded passive token in honeyContent is the honest
// read-detection path).
func (e *Engine) honeyTrips() []TripEvent {
	var trips []TripEvent
	for _, tok := range e.cfg.TokensByKind(KindHoneyfile) {
		e.mu.Lock()
		base, watched := e.baseln[tok.ID]
		e.mu.Unlock()
		if !watched {
			continue
		}
		path := expandHoneyPath(tok.Value)
		cur, ok := statHoney(path)
		detail := ""
		switch {
		case !ok || !cur.present:
			detail = "honeyfile deleted"
		case cur.size != base.size || cur.mtime != base.mtime:
			detail = "honeyfile modified"
		case base.atime != 0 && cur.atime > base.atime:
			detail = "honeyfile read"
		}
		if detail == "" {
			continue
		}
		trips = append(trips, NewTrip(e.cfg.BuildID, SourceSelf, ReasonHoneyfile, tok.ID, detail, e.now()))
	}
	return trips
}

// Cleanup removes any honeyfiles this Engine planted. The rascal defers it so a
// clean shutdown leaves no decoy behind (P4 ephemeral). Files that pre-existed the
// agent (not in `planted`) are left untouched.
func (e *Engine) Cleanup() {
	e.mu.Lock()
	paths := append([]string(nil), e.planted...)
	e.planted = nil
	e.mu.Unlock()
	for _, p := range paths {
		_ = os.Remove(p)
	}
}

// expandHoneyPath resolves ~ and $VAR/${VAR} in a honeyfile path template. It
// returns "" for an empty template so callers skip it.
func expandHoneyPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = os.ExpandEnv(p)
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(home, strings.TrimPrefix(strings.TrimPrefix(p, "~"), "/"))
		}
	}
	return p
}

// statHoney reads the current state of a honeyfile. present=false (ok=true) means a
// clean "not there" reading; ok=false means the stat itself errored transiently.
func statHoney(path string) (honeyState, bool) {
	fi, err := os.Stat(path)
	if os.IsNotExist(err) {
		return honeyState{present: false}, true
	}
	if err != nil {
		return honeyState{}, false
	}
	return honeyState{
		present: true,
		size:    fi.Size(),
		mtime:   fi.ModTime().Unix(),
		atime:   accessTime(fi),
	}, true
}

// accessTime returns the file's atime in unix seconds, or 0 when unavailable. The
// platform-specific extraction lives in honeyfile_unix.go / honeyfile_other.go.
func accessTime(fi os.FileInfo) int64 { return accessTimeImpl(fi) }
