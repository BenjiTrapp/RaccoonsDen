package bandit

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// Format is an output encoding for a generated blob.
type Format string

const (
	FormatRaw    Format = "raw"    // the bytes, nothing else
	FormatHex    Format = "hex"    // one hex string
	FormatC      Format = "c"      // unsigned char buf[] = { … };
	FormatBase64 Format = "b64"    // standard base64, one line
	FormatPS1    Format = "ps1"    // PowerShell byte array
	FormatCSharp Format = "cs"     // C# byte[]
	FormatVBA    Format = "vba"    // VBA Base64 constant for stub-src/templates
	FormatNim    Format = "nim"    // Nim array, for loader/sc --embed
	FormatRust   Format = "rs"     // Rust array
	FormatEscape Format = "escape" // \x41\x42… for a one-liner
)

// Formats lists every supported encoding, sorted, for help output and flag
// validation. A single list means a new format cannot be half-added — the
// hardcoded-list-beside-the-switch fault (pitfall 60) applied to this file.
func Formats() []Format {
	out := make([]Format, 0, 10)
	for f := range formatRenderers {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// FormatNames is Formats() as strings.
func FormatNames() []string {
	fs := Formats()
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = string(f)
	}
	return out
}

var formatRenderers = map[Format]func(b []byte, name string) []byte{
	FormatRaw:    func(b []byte, _ string) []byte { return b },
	FormatHex:    func(b []byte, _ string) []byte { return []byte(hex.EncodeToString(b) + "\n") },
	FormatBase64: func(b []byte, _ string) []byte { return []byte(base64.StdEncoding.EncodeToString(b) + "\n") },
	FormatEscape: renderEscape,
	FormatC:      renderC,
	FormatPS1:    renderPS1,
	FormatCSharp: renderCSharp,
	FormatVBA:    renderVBA,
	FormatNim:    renderNim,
	FormatRust:   renderRust,
}

// ValidFormat reports whether s names a format.
func ValidFormat(s string) bool {
	_, ok := formatRenderers[Format(s)]
	return ok
}

// Render encodes a blob. `name` is the identifier used by the source-code
// formats; it is sanitised, because an operator-supplied name lands inside
// generated source and a stray quote there is a broken artifact.
func Render(b []byte, f Format, name string) ([]byte, error) {
	r, ok := formatRenderers[f]
	if !ok {
		return nil, fmt.Errorf("bandit: unknown format %q, want one of %s",
			f, strings.Join(FormatNames(), ", "))
	}
	return r(b, sanitiseIdent(name)), nil
}

func sanitiseIdent(s string) string {
	if s == "" {
		return "payload"
	}
	var sb strings.Builder
	for i, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' ||
			(r >= '0' && r <= '9' && i > 0)
		if ok {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('_')
		}
	}
	return sb.String()
}

func renderEscape(b []byte, _ string) []byte {
	var sb strings.Builder
	sb.Grow(len(b) * 4)
	for _, c := range b {
		fmt.Fprintf(&sb, "\\x%02x", c)
	}
	sb.WriteByte('\n')
	return []byte(sb.String())
}

// byteRows emits `perRow` values per line using the caller's formatter.
func byteRows(b []byte, perRow int, indent string, fmtByte func(byte) string) string {
	var sb strings.Builder
	for i, c := range b {
		if i%perRow == 0 {
			if i > 0 {
				sb.WriteByte('\n')
			}
			sb.WriteString(indent)
		}
		sb.WriteString(fmtByte(c))
		if i != len(b)-1 {
			sb.WriteString(", ")
		}
	}
	return sb.String()
}

func hexByte(c byte) string { return fmt.Sprintf("0x%02x", c) }

func renderC(b []byte, name string) []byte {
	var sb strings.Builder
	fmt.Fprintf(&sb, "/* %d bytes, position-independent, entry at offset 0 */\n", len(b))
	fmt.Fprintf(&sb, "unsigned char %s[%d] = {\n", name, len(b))
	sb.WriteString(byteRows(b, 12, "    ", hexByte))
	sb.WriteString("\n};\n")
	return []byte(sb.String())
}

func renderNim(b []byte, name string) []byte {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# %d bytes, position-independent, entry at offset 0\n", len(b))
	fmt.Fprintf(&sb, "const %s*: array[%d, byte] = [\n", name, len(b))
	sb.WriteString(byteRows(b, 12, "  ", func(c byte) string { return fmt.Sprintf("0x%02x'u8", c) }))
	sb.WriteString("\n]\n")
	return []byte(sb.String())
}

func renderRust(b []byte, name string) []byte {
	var sb strings.Builder
	fmt.Fprintf(&sb, "// %d bytes, position-independent, entry at offset 0\n", len(b))
	fmt.Fprintf(&sb, "pub static %s: [u8; %d] = [\n", strings.ToUpper(name), len(b))
	sb.WriteString(byteRows(b, 12, "    ", hexByte))
	sb.WriteString("\n];\n")
	return []byte(sb.String())
}

func renderPS1(b []byte, name string) []byte {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# %d bytes, position-independent, entry at offset 0\n", len(b))
	fmt.Fprintf(&sb, "[Byte[]] $%s = @(\n", name)
	sb.WriteString(byteRows(b, 16, "  ", hexByte))
	sb.WriteString("\n)\n")
	return []byte(sb.String())
}

func renderCSharp(b []byte, name string) []byte {
	var sb strings.Builder
	fmt.Fprintf(&sb, "// %d bytes, position-independent, entry at offset 0\n", len(b))
	fmt.Fprintf(&sb, "byte[] %s = new byte[%d] {\n", name, len(b))
	sb.WriteString(byteRows(b, 16, "    ", hexByte))
	sb.WriteString("\n};\n")
	return []byte(sb.String())
}

// renderVBA emits the Base64 constant stub-src/templates/macro.vba expects at
// its __RD_SHELLCODE_B64__ placeholder, split into continued string literals
// because VBA caps a single literal and a 13 KB blob is ~17.6 KB of base64.
func renderVBA(b []byte, name string) []byte {
	enc := base64.StdEncoding.EncodeToString(b)
	const chunk = 900
	var sb strings.Builder
	fmt.Fprintf(&sb, "' %d bytes of position-independent code, base64; entry at offset 0\n", len(b))
	fmt.Fprintf(&sb, "Private Function %s() As String\n", name)
	sb.WriteString("    Dim s As String\n")
	for i := 0; i < len(enc); i += chunk {
		hi := i + chunk
		if hi > len(enc) {
			hi = len(enc)
		}
		fmt.Fprintf(&sb, "    s = s & \"%s\"\n", enc[i:hi])
	}
	fmt.Fprintf(&sb, "    %s = s\n", name)
	sb.WriteString("End Function\n")
	return []byte(sb.String())
}
