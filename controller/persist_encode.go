package main

// Task 10 / decision B2 (Review Focus 1): /api/exec tokenises the whole
// command string with strings.Fields, and persistFlags (persist_ops.go)
// understands no quoting at all, so a payload path containing a space or
// an embedded '=' arrives at a verb handler truncated, or split into a
// stray positional — a DIFFERENT path on a customer's host, silently.
// refusePersistFlagValue (persist.go) deliberately permits spaces —
// Ruling R8: "/home/user/My Documents" is a legitimate path, and refusing
// it would be an over-refusal — and the quoting that makes a space safe
// lives one hop downstream, on the console→implant render
// (renderPersistFlags), which never sees this break at all: it runs AFTER
// persistFlags has already mis-tokenised the input.
//
// The fix lives here, one hop upstream of persistFlags, rather than
// inside it: the card (Task 11+) encodes a flag value before it is ever
// Fields-split, and runPersistWebOp (persist_ops.go) decodes it back
// before any verb handler sees it. persistFlags itself stays unchanged —
// the whole point of encoding here is that it never has to learn to
// quote.
//
// The alphabet is base64.RawURLEncoding ("A-Z a-z 0-9 - _", no padding),
// chosen over percent-encoding because it contains no character
// strings.Fields splits on (no space, tab or newline), none persistFlags
// treats specially (no '=', no leading "--"), and none
// refusePersistFlagValue rejects (no quote, no control character) — so
// the encoded form cannot be mangled by ANY hop between the card and the
// decode below. RawURLEncoding specifically, not the padded URLEncoding:
// padding is '=', exactly the character that would reintroduce
// persistFlags' split-on-first-'=' bug this exists to fix.

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// persistB64Prefix marks an encoded flag value. A value with no prefix
// passes through persistDecodeFlagValue unchanged — the hand-typed
// `persist …` surface in the web terminal keeps working exactly as it
// does today (TestUnencodedValuesAreUnchanged).
const persistB64Prefix = "b64:"

// persistEncodeFlagValue is the Go-side half of the convention whose
// JavaScript mirror is static/graph.gohtml's pcEncode. Nothing in this
// package calls it yet — the card that will (Task 11's) does not exist
// at this task's dispatch point — but it lives here so both sides of the
// wire share one definition, and TestEncodedValuesRoundTripThroughTheWebDispatch
// can prove they agree without duplicating the encoding by hand.
func persistEncodeFlagValue(v string) string {
	return persistB64Prefix + base64.RawURLEncoding.EncodeToString([]byte(v))
}

// persistDecodeFlagValue reverses persistEncodeFlagValue. A value with no
// "b64:" prefix is returned unchanged.
//
// A value WITH the prefix is ALWAYS treated as encoded — never guessed
// at — so a damaged or truncated encoding is refused rather than
// silently decoded to a partial or wrong path (that refusal is what
// TestADamagedEncodedValueIsRefusedNotTruncated pins: "b64:!!!!" must
// name the flag in an error, never pass through as a literal string and
// never decode to something empty or partial).
//
// Decision recorded (dispatch's own open question): a real operator
// value that happens to begin with the literal four characters "b64:" is
// decoded, not passed through unchanged — there is no escape for it in
// this convention, and the operator who hits this must avoid that
// literal prefix. That cost is accepted narrowly rather than guessed
// around, because RawURLEncoding's alphabet contains no '/': a genuine
// filesystem path after that prefix (which in practice almost always
// contains one) fails DecodeString and is refused by the branch below,
// the SAME safe failure the damaged-encoding case produces — it is not
// silently corrupted. Only a literal value consisting ENTIRELY of
// base64url characters ('-', '_', letters, digits — no '/', no space, no
// other punctuation) after "b64:" would silently decode to the wrong
// bytes; that narrow case is the one cost of having one unambiguous rule
// rather than a heuristic that could itself guess wrong in the other
// direction.
func persistDecodeFlagValue(v string) (string, error) {
	enc, ok := strings.CutPrefix(v, persistB64Prefix)
	if !ok {
		return v, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return "", fmt.Errorf("value %q is not valid b64: encoding: %w", v, err)
	}
	return string(raw), nil
}

// persistDecodeArgsFlagValues is runPersistWebOp's own decode hop: it
// mirrors persistFlags' OWN tokenisation closely enough to find exactly
// the tokens persistFlags would read as DATA — the "--k=v" form's v, the
// "--k v" two-token form's second token, AND a bare positional (Ruling
// R113 / Finding 1: persist adopt's <locator>, and remove/reconfigure's
// <entry-id>, are positionals read straight out of persistFlags' own pos
// slice, so a path-shaped positional carries the identical space/'='
// hazard a flag value does — persist adopt /home/u/My Documents/agent
// would otherwise split into pos[0]="/home/u/My" and a stray
// "Documents/agent", the exact failure this task exists to close, just
// one argument position over). Every token persistFlags treats as a
// flag NAME is left untouched — only values and positionals are ever
// handed to persistDecodeFlagValue.
//
// Applied to args BEFORE any verb handler runs, so persistFlags itself
// never has to change: every verb handler below still calls
// persistFlags(args) itself, on the same token shape it has always
// understood, and by the time it does every value or positional it reads
// is already the operator's real, decoded one. That is also why this
// returns a new []string rather than a map — a map would have to be
// re-flattened back into exactly the right token shape for each verb
// handler's own persistFlags call, which is the one bit of parsing logic
// this file means to leave untouched (persist_ops.go:455).
// TestDecodeArgsRewritesExactlyTheTokensPersistFlagsReadsAsData pins that
// the set of tokens this function treats as data is EXACTLY the set
// persistFlags later reads as data — the two are structurally duplicated
// (persistFlags itself must not change), and nothing but that test
// proves they still agree.
//
// A decode failure names the offending flag (or, for a positional, its
// argument position — it has no flag name to print), not just the bad
// token, so the operator sees which value to re-check rather than a bare
// base64 error with no context.
//
// Finding 5 / its symmetric twin in the positional branch (review round
// 3): both the "--k v" two-token branch and the positional branch
// additionally refuse outright if the DECODED value itself starts with
// "--". Writing it in unchecked would introduce a NEW corruption that
// does not exist before decoding: for the two-token branch, persistFlags'
// own lookahead (`!strings.HasPrefix(args[i+1], "--")`) would then read
// the preceding flag as bare and misparse the decoded value as a second,
// unrelated flag; for a positional, persistFlags' own `!strings.HasPrefix(a,
// "--")` test (persist_ops.go:460) would read the decoded value as a FLAG
// NAME rather than a positional, dropping it out of `pos` entirely. Either
// way, a value that was safely opaque as "b64:…" becomes actively
// misparsed once decoded — a hazard decoding itself introduces, in a
// branch that is only ever reached when the token did NOT already start
// with "--" in plaintext, so this can only fire on a value the decode
// created, never on an honest positional or two-token value typed by
// hand. Refusing here, by name (or by argument position), is this file's
// own stated principle (refuse, never silently corrupt) applied uniformly
// to both branches that can produce it — Ruling R78's own point: a guard
// that is sound on one path and fail-open on the symmetric adjacent one
// is worse than a guard that is uniformly weak, because the asymmetry is
// invisible until something lands exactly there.
func persistDecodeArgsFlagValues(args []string) ([]string, error) {
	out := make([]string, len(args))
	copy(out, args)
	for i := 0; i < len(out); i++ {
		a := out[i]
		if !strings.HasPrefix(a, "--") {
			// A positional (Finding 1): no legitimate technique ID, entry
			// ID or locator begins with the literal "b64:" prefix, so an
			// unencoded positional passes through unchanged exactly like
			// an unencoded flag value does, and an encoded one decodes
			// the same way persistDecodeFlagValue decodes anything else.
			dv, err := persistDecodeFlagValue(a)
			if err != nil {
				return nil, fmt.Errorf("argument %d (%q): %w", i+1, a, err)
			}
			if strings.HasPrefix(dv, "--") {
				return nil, fmt.Errorf("argument %d (%q) decodes to %q, which persistFlags would read "+
					"as a FLAG NAME rather than a positional argument — this value cannot be carried "+
					"through the encoded surface", i+1, a, dv)
			}
			out[i] = dv
			continue
		}
		k := strings.TrimPrefix(a, "--")
		if eq := strings.IndexByte(k, '='); eq >= 0 {
			name, v := k[:eq], k[eq+1:]
			dv, err := persistDecodeFlagValue(v)
			if err != nil {
				return nil, fmt.Errorf("--%s: %w", name, err)
			}
			out[i] = "--" + name + "=" + dv
			continue
		}
		if i+1 < len(out) && !strings.HasPrefix(out[i+1], "--") {
			dv, err := persistDecodeFlagValue(out[i+1])
			if err != nil {
				return nil, fmt.Errorf("--%s: %w", k, err)
			}
			if strings.HasPrefix(dv, "--") {
				return nil, fmt.Errorf("--%s: encoded value decodes to %q, which persistFlags' "+
					"two-token form would misread as a NEW flag rather than this flag's value — "+
					"use --%s=<value> (the single-token form) instead", k, dv, k)
			}
			out[i+1] = dv
			i++
		}
	}
	return out, nil
}
