package command

// Reading one boolean out of a code-signature entitlements plist.
//
// WHY THIS IS THE CHECK THAT DECIDES WHETHER THE TECHNIQUE WORKS AT ALL. With
// Library Validation enforced — the default for any signed app that does not opt
// out — dyld refuses a library not signed by Apple or by the app's own team,
// whatever the directory permissions say. So a dylib proxy is only feasible
// against a host that carries
// com.apple.security.cs.disable-library-validation set to true. Permissions and
// rpaths are the questions an operator thinks of; this is the one that actually
// decides.
//
// WHY IT IS NOT BEHIND //go:build darwin. The parsing needs no macOS API — it is
// XML — and a declaration behind a build tag cannot be reached by a conformance
// vector on any other host. The codesign invocation that produces the plist
// stays in the darwin file.
//
// A VALUE THAT IS NEITHER <true/> NOR <false/> IS AN ERROR, NOT A FALSE. The
// wrong direction of error here is reporting a position dyld will actually
// refuse, so anything unreadable is refused exactly like Library Validation
// being enforced.

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
)

// disableLibraryValidationEntitlementKey is the entitlement whose presence —
// set to true — is what lets a foreign library load.
const disableLibraryValidationEntitlementKey = "com.apple.security.cs.disable-library-validation"

// darwinEntitlementBoolFrom reads `key`'s boolean out of an entitlements plist.
//
// THE SHAPE IT LOOKS FOR is a <key>NAME</key> followed by the next start
// element, which must be <true/> or <false/>. A plist is an ordered
// key-then-value sequence, so "the next element" IS the value — and anything
// else there means the file does not say what this reader needs it to say.
//
//   - present=false, value=false, no error: the key is absent, which is the
//     ordinary case for an app that never opted out.
//   - present=true: the key is there and `value` is what it says.
//   - an error: the key is there with a value this reader will not guess at, or
//     with no value at all, or the document is not parseable XML.
func darwinEntitlementBoolFrom(data []byte, key string) (present, value bool, err error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var sawKey bool
	for {
		tok, terr := dec.Token()
		if terr == io.EOF {
			break
		}
		if terr != nil {
			return false, false, fmt.Errorf("parsing entitlements plist: %w", terr)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if sawKey {
			switch start.Name.Local {
			case "true":
				return true, true, nil
			case "false":
				return true, false, nil
			default:
				return false, false, fmt.Errorf(
					"entitlement %s has a non-boolean value (<%s>), refusing to guess",
					key, start.Name.Local)
			}
		}
		if start.Name.Local != "key" {
			continue
		}
		var name string
		if derr := dec.DecodeElement(&name, &start); derr != nil {
			return false, false, fmt.Errorf("decoding a <key> element: %w", derr)
		}
		sawKey = name == key
	}
	if sawKey {
		return false, false, fmt.Errorf("entitlement %s has a <key> with no value following it", key)
	}
	return false, false, nil
}

// darwinLibraryValidationReason is the sentence an operator reads, for each of
// the two answers.
//
// BOTH NAME THE ENTITLEMENT, because the operator's next step differs: with it
// present they can proceed, and without it the technique is not available on
// that host however writable its directories are.
func darwinLibraryValidationReason(hostBinary string, allowed bool) string {
	if allowed {
		return fmt.Sprintf("dylib-proxy: %s carries %s set to true — Library Validation is "+
			"disabled for this host, so a proxy signed by someone other than Apple or this app's "+
			"own team can still load", hostBinary, disableLibraryValidationEntitlementKey)
	}
	return fmt.Sprintf("dylib-proxy: %s does not carry %s set to true — with Library "+
		"Validation enforced (the default for a signed app that does not opt out, or one whose "+
		"opt-out is explicitly switched back off), dyld will refuse a proxy not signed by Apple or "+
		"this app's own team, whatever the directory permissions say",
		hostBinary, disableLibraryValidationEntitlementKey)
}
