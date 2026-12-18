//go:build windows

package recon

// dirWritable is honest about what this process cannot know from a non-unix
// host: this scanner targets Mach-O sideloading (a macOS attack), and
// writability of a macOS path cannot be probed from here — there is no
// access(2) to call. Previously this returned a hardcoded "not writable",
// which was a FALSE CERTAINTY masquerading as an answer. Unknown is the
// honest value: it neither hides a hijack candidate (as a false "no" would,
// one layer up, if something ever treated it as a confirmed negative) nor
// invents one (as a false "yes" would). The parse itself (rpaths, weak
// dylibs) still works anywhere; only this probe is host-bound.
func dirWritable(dir string) Verdict { return VerdictUnknown }
