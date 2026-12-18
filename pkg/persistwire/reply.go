package persistwire

import (
	"strconv"
	"strings"
)

// EncodeVerdictReply renders persist verify's success body: "verdict=".
// It is the ONE renderer that line uses, matching EncodeArtefactLine and
// EncodeScanLines, so the implant's verify verb and this package's parser
// cannot drift apart from each other the way the apply descriptor and the
// scan sentinel each already had to be fixed once (R30, R50).
func EncodeVerdictReply(v Verdict) string {
	return "verdict=" + string(v)
}

// ParseVerdictReply is EncodeVerdictReply's inverse. Unlike
// ParseArtefactLine/ParseScanLines it does not search a larger error text
// for the line: persist verify never folds a verdict into its error body
// (only apply's descriptor and scan's hits do — R29/R48), so a verify
// failure is always plain error text with nothing here to recover. ok is
// false for anything that is not exactly one of the three known verdicts,
// including a syntactically-plausible "verdict=maybe": a value this
// package does not recognise must never be guessed into one of the three
// states persistwire.Verdict actually has.
func ParseVerdictReply(s string) (Verdict, bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), "verdict=")
	if !ok {
		return "", false
	}
	switch Verdict(rest) {
	case VerdictPresent, VerdictAbsent, VerdictUnknown:
		return Verdict(rest), true
	default:
		return "", false
	}
}

// EncodeLocateReply renders persist probe-locator's success body:
// "feasible=%t occupied=%t reason=%s". It is the ONE renderer that line
// uses, for the same reason EncodeVerdictReply is.
func EncodeLocateReply(feasible, occupied bool, reason string) string {
	return "feasible=" + strconv.FormatBool(feasible) + " occupied=" + strconv.FormatBool(occupied) + " reason=" + reason
}

// ParseLocateReply is EncodeLocateReply's inverse. reason is read to the
// end of the line, never truncated at its own first space, because it is
// free text (an executor's locate() writes it, not this package) and the
// other two fields are both fixed-shape booleans that come before it in a
// fixed order — a reply with the fields in any other order is refused
// rather than reordered, the same way ParseArtefactLine refuses a
// descriptor it cannot fully account for.
func ParseLocateReply(s string) (feasible, occupied bool, reason string, ok bool) {
	rest, hasFeasible := strings.CutPrefix(strings.TrimSpace(s), "feasible=")
	if !hasFeasible {
		return false, false, "", false
	}
	feasibleStr, rest, hasOccupied := strings.Cut(rest, " occupied=")
	if !hasOccupied {
		return false, false, "", false
	}
	occupiedStr, reasonPart, hasReason := strings.Cut(rest, " reason=")
	if !hasReason {
		return false, false, "", false
	}
	fv, err := strconv.ParseBool(feasibleStr)
	if err != nil {
		return false, false, "", false
	}
	ov, err := strconv.ParseBool(occupiedStr)
	if err != nil {
		return false, false, "", false
	}
	return fv, ov, reasonPart, true
}

// EncodeRevertedReply renders persist revert's success body: "reverted ".
// It is the ONE renderer that line uses, for the same reason
// EncodeVerdictReply is.
func EncodeRevertedReply(execKey string) string {
	return "reverted " + execKey
}

// ParseRevertedReply is EncodeRevertedReply's inverse. ok is false for
// anything that is not exactly that shape, including a bare "reverted "
// with nothing named after it — revert always reverted SOME family, so an
// empty key is not a reply this verb could honestly have produced.
func ParseRevertedReply(s string) (execKey string, ok bool) {
	key, ok := strings.CutPrefix(s, "reverted ")
	if !ok || key == "" {
		return "", false
	}
	return key, true
}

// ProbeLine is one persist probe --wire verdict for a single technique —
// command.ProbeResult's feasibility fields, minus its Detection. Detection is
// left out deliberately: the card reads detection from the catalogue
// (persist.Technique.Detection), which is the authoritative side for that
// question (Ruling R3 from the predecessor plan) — command.ProbeResult's own
// Detection answers a different question (the probe's own prose hint) and
// carrying it here too would be the duplication the design document's B6
// exists to prevent.
type ProbeLine struct {
	Name     string
	Feasible bool
	Reason   string
	Risk     string
}

// probeLinePrefix marks each line the way ArtefactLinePrefix marks apply's
// line, and scanLinePrefix marks scan's: "probe=" immediately followed by
// the technique name, so a probe reply cannot be confused with the prose
// RenderProbes produces for every other spelling of `persist probe`'s flag.
const probeLinePrefix = "probe="

// probePlatformPrefix marks the OPTIONAL line EncodeProbeReply places ahead
// of every probe= line: "platform=<GOOS>", naming the OS the implant's
// probeAll() actually ran on (final-review I-2/I-3, "R115's untaken half").
// This is not a new technique string (decision D10 is untouched — "linux"
// and "darwin" are not technique names) and not a new VOCABULARY either:
// GOOS values already travel on this wire inside persist facts' own
// boot-platform field (EncodeFactsReply) — this is only a new PLACE that
// one travels, carried on the SAME round trip `persist probe --wire`
// already makes, at zero extra mesh dispatches. The controller needs it to
// scope InCatalogue to the probed peer's own platform
// (controller/persist_json.go's knownTechniqueIDsForPlatform): without it,
// a darwin peer's own "zshrc" probe line matches the catalogue's Linux-only
// "zshrc" entry by name alone and is wrongly reported in_catalogue=true,
// which then vanishes from the card entirely (pcRenderCatalogue filters
// Techniques to the active platform tab, where it never matches, AND
// filters the uncatalogued list to !in_catalogue, which a false "true"
// excludes).
const probePlatformPrefix = "platform="

// EncodeProbeReply renders lines the way `persist probe --wire` does: an
// OPTIONAL "platform=<GOOS>" line first (see probePlatformPrefix's own
// doc), followed by one "probe=<name>\t<feasible>\t<risk>\t<reason>" line
// per technique, newline-joined with no trailing newline. reason is LAST
// because it is the only field that can hold a tab-free but space-ful
// sentence ("~/.config/systemd/user creatable, no root needed"); feasible
// renders with strconv.FormatBool, the same call EncodeLocateReply already
// uses for the same question. Reason must still be single-line: a newline
// inside it starts a second, unprefixed line and makes ParseProbeReply
// refuse the whole reply, the same unsanitised-free-text-last tradeoff
// EncodeLocateReply's own reason already makes.
//
// platform is written only when non-empty. Every CURRENT caller passes
// runtime.GOOS, which is never empty, so this guard exists only to keep
// this function from ever writing a line nobody asked for — it is NOT how
// this codec expresses "I have a platform but will not say" (that
// statement has no caller and no wire shape; see ParseProbeReply's own
// doc for why plain OMISSION, not a stated-empty value, is this codec's
// one way to mean "unknown").
func EncodeProbeReply(platform string, lines []ProbeLine) string {
	out := make([]string, 0, len(lines)+1)
	if platform != "" {
		out = append(out, probePlatformPrefix+platform)
	}
	for _, l := range lines {
		out = append(out, probeLinePrefix+l.Name+"\t"+strconv.FormatBool(l.Feasible)+"\t"+l.Risk+"\t"+l.Reason)
	}
	return strings.Join(out, "\n")
}

// ParseProbeReply is EncodeProbeReply's inverse, and it is DELIBERATELY
// STRICTER than its two multi-line siblings, ParseArtefactLine and
// ParseScanLines. Those two are built to recover data from inside arbitrary
// error text — apply's write landing before a later step failed, a family's
// scan half-failing partway through (R29/R30, R48) — so they walk every
// line, skip whatever they do not recognise, and return ok = len(found) > 0:
// partial credit is the right answer when the rest of the string is prose
// explaining why.
//
// A probe reply has no such excuse. It is a COMPLETE VERDICT SET — one line
// per technique ProbeAll() produced, with nothing else sharing the string —
// so a partial parse is not a smaller success, it is a different failure.
// If this function instead skipped lines it could not read, a caller would
// come away with feasibility for some techniques and nothing for others,
// and at that point "the probe did not cover this technique" and "this line
// failed to parse" would be the same state on screen. That is exactly what
// the card's third state must never mean: the card's third state is *not
// probed*, and it must never mean "we could not read part of the answer"
// (Review Focus 3 of this plan). So ok is false unless EVERY non-empty line
// both carries the probe= prefix (or is the one allowed platform= line) and
// parses — and ok is also false for an entirely empty reply, since zero
// verdicts is not a complete set either. nil is returned alongside
// ok == false in every refusing case, never a partial slice a caller could
// mistake for a full one.
//
// THE THREE-STATE PLATFORM ANSWER (final-review I-2/I-3). platform is a
// plain string, not a *string, for the same reason persist.Platform itself
// is a plain string everywhere else on this wire: the empty string IS the
// third state ("the implant did not say"), distinguished from the two real
// answers ("linux", "darwin", ...) by its own emptiness, the same way this
// package's other codecs already let an empty field mean its own
// first-class absence (EncodeFactsReply's own doc: "any field may be
// empty... never an error to encode around"). An OLDER implant — built
// before this change — never emits the platform= line at all; its reply is
// otherwise byte-identical to what this parser already accepted, so it
// still parses here, just with platform == "". This function's only job
// is to never collapse that third answer into "linux" or any other guess;
// the caller (controller's buildPersistCatalogueJSON) decides what to DO
// with it — see that function's own doc for the decision it makes.
func ParseProbeReply(s string) (platform string, lines []ProbeLine, ok bool) {
	var sawPlatform bool
	for _, line := range strings.Split(s, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if rest, hasPlatform := strings.CutPrefix(trimmed, probePlatformPrefix); hasPlatform {
			if sawPlatform {
				// Two platform lines is not a shape EncodeProbeReply's own
				// encoder could have produced (it writes at most one) —
				// refused like any other shape only a malformed or
				// hand-crafted reply could produce, rather than picking
				// one of two conflicting answers.
				return "", nil, false
			}
			sawPlatform = true
			platform = rest
			continue
		}
		rest, hasPrefix := strings.CutPrefix(trimmed, probeLinePrefix)
		if !hasPrefix {
			return "", nil, false
		}
		fields := strings.SplitN(rest, "\t", 4)
		if len(fields) != 4 {
			return "", nil, false
		}
		feasible, err := strconv.ParseBool(fields[1])
		if err != nil {
			return "", nil, false
		}
		lines = append(lines, ProbeLine{Name: fields[0], Feasible: feasible, Risk: fields[2], Reason: fields[3]})
	}
	if len(lines) == 0 {
		return "", nil, false
	}
	return platform, lines, true
}

// EncodeFactsReply renders persist facts' success body: one space-
// separated "name=value" token per host fact, in persist.Fingerprint's
// own factOrder (fingerprint.go: machine-id, hostname, boot-platform,
// primary-mac) so a reader comparing the two files is not left wondering
// why they differ. An empty value renders as nothing between "=" and the
// following space/end-of-line — persist.HostFacts' own doc says "any
// field may be empty" is a first-class answer (a container has no
// machine-id; a host with no non-loopback interface has no primary MAC),
// never an error to encode around.
func EncodeFactsReply(machineID, hostname, bootPlatform, primaryMAC string) string {
	return "machine-id=" + machineID + " hostname=" + hostname + " boot-platform=" + bootPlatform + " primary-mac=" + primaryMAC
}

// ParseFactsReply is EncodeFactsReply's inverse. Like ParseLocateReply, the
// four fields are read in their FIXED order via chained strings.Cut rather
// than a generic key=value split, so a reply with the fields in any other
// order is refused rather than silently reordered. Any of the four may
// come back "" — that is not malformed input, it is the field's own
// first-class empty answer — so only the absence of the NEXT field's own
// "<space><name>=" marker (not an empty value) makes ok false.
//
// As with ScanHit's own documented tradeoff, a hostname containing the
// literal text " boot-platform=" would be mis-split; real hostnames never
// contain spaces (DNS label rules forbid it), so this is accepted the
// same way ScanHit accepts the equivalent risk for a locator.
func ParseFactsReply(s string) (machineID, hostname, bootPlatform, primaryMAC string, ok bool) {
	rest, hasID := strings.CutPrefix(strings.TrimSpace(s), "machine-id=")
	if !hasID {
		return "", "", "", "", false
	}
	id, rest, hasHost := strings.Cut(rest, " hostname=")
	if !hasHost {
		return "", "", "", "", false
	}
	host, rest, hasBoot := strings.Cut(rest, " boot-platform=")
	if !hasBoot {
		return "", "", "", "", false
	}
	boot, mac, hasMAC := strings.Cut(rest, " primary-mac=")
	if !hasMAC {
		return "", "", "", "", false
	}
	return id, host, boot, mac, true
}
