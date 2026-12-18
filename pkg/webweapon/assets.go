package webweapon

// Shared helpers for embedding operator-supplied images and encoding strings into the
// generated pages.

import (
	"encoding/base64"
	"fmt"
	"html"
	"unicode/utf16"
)

// faviconLink returns a <link rel="icon"> carrying an operator-supplied image as a data
// URI, or "" when none was supplied. Same three rules as logoMarkup (see logo.go): type
// from sniffed magic bytes, a size cap, and never inlined as markup.
//
// The favicon matters more here than it looks: a BITB window spoofing a login page sits
// in a real browser tab whose icon the victim can also see. A mismatched tab icon next
// to a perfect fake window is the cheapest possible tell.
func faviconLink(img []byte, what string) (string, error) {
	if len(img) == 0 {
		return "", nil
	}
	uri, err := imgDataURI(img, what)
	if err != nil {
		return "", err
	}
	return `<link rel="icon" href="` + uri + `">`, nil
}

// imgTag renders an operator-supplied image as an <img> of a fixed box size.
func imgTag(img []byte, what string, px int) (string, error) {
	uri, err := imgDataURI(img, what)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`<img src="%s" alt="" aria-hidden="true" width="%d" height="%d" `+
		`style="width:%dpx;height:%dpx;object-fit:contain;display:block">`, uri, px, px, px, px), nil
}

// imgDataURI validates and encodes an image. ICO is accepted here in addition to the
// formats logoMarkup takes, because a favicon is the one place it is still the norm.
func imgDataURI(img []byte, what string) (string, error) {
	if len(img) > MaxLogoBytes {
		return "", fmt.Errorf("%s is %d bytes, over the %d-byte cap", what, len(img), MaxLogoBytes)
	}
	mime, ok := sniffImage(img)
	if !ok {
		if isICO(img) {
			mime = "image/x-icon"
		} else {
			return "", fmt.Errorf("%s is not a recognised image (expected PNG, JPEG, GIF, WebP, SVG or ICO)", what)
		}
	}
	return "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(img), nil
}

// isICO checks the Windows icon header: a 2-byte zero reserved field, type 1, and at
// least one image. Checked explicitly rather than folded into sniffImage because an ICO
// is only ever wanted as a favicon, not as a page graphic.
func isICO(b []byte) bool {
	return len(b) >= 6 && b[0] == 0 && b[1] == 0 && b[2] == 1 && b[3] == 0 && (b[4] != 0 || b[5] != 0)
}

// b64Std is base64 of a string, used by the reversed-base64 obfuscation.
func b64Std(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// utf16Units returns a string's UTF-16 code units, which is what
// String.fromCharCode consumes — so a localised panel label with umlauts or Polish
// diacritics round-trips exactly.
func utf16Units(s string) []uint16 { return utf16.Encode([]rune(s)) }

// escAttr escapes a string for an HTML attribute value.
func escAttr(s string) string { return html.EscapeString(s) }

// utf16DecodeImpl is the inverse of utf16Units, used by the tests to prove the
// character-code obfuscation is lossless for the localised panel labels.
func utf16DecodeImpl(us []uint16) []rune { return utf16.Decode(us) }
