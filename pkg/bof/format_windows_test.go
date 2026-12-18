//go:build windows

package bof

import "testing"

// A 32-bit BOF arg (Windows LLP64: int/long are 32-bit) lands in an 8-byte
// vararg slot whose upper half is undefined. simpleFormat must mask to the
// width the conversion asks for, or that garbage leaks — the bug that made
// `%lu` print 7229549051551682560 for a value of 4096. Only `ll` is 64-bit.
func TestSimpleFormatLLP64Widths(t *testing.T) {
	const hiGarbage = 0x6456_0000 << 32 // dirty upper 32 bits
	cases := []struct {
		name   string
		format string
		arg    uintptr
		want   string
	}{
		{"lu strips upper", "%lu", uintptr(hiGarbage | 0x1000), "4096"},
		{"u strips upper", "%u", uintptr(hiGarbage | 0x1000), "4096"},
		{"d strips upper", "%d", uintptr(hiGarbage | 0x1000), "4096"},
		{"ld negative 32-bit", "%ld", uintptr(hiGarbage | 0xFFFFFFFF), "-1"},
		{"lx strips upper", "%lx", uintptr(hiGarbage | 0xABCD), "abcd"},
		{"x strips upper", "%X", uintptr(hiGarbage | 0xABCD), "ABCD"},
		{"llu keeps 64-bit", "%llu", uintptr(0x1_0000_1000), "4294971392"},
		{"llx keeps 64-bit", "%llx", uintptr(0x1_0000_1000), "100001000"},
	}
	for _, c := range cases {
		if got := simpleFormat(c.format, c.arg); got != c.want {
			t.Errorf("%s: simpleFormat(%q, %#x) = %q, want %q", c.name, c.format, c.arg, got, c.want)
		}
	}

	// The exact regression shape: two %s pointers before a %lu (the gporoll
	// `[set] %s\%s = %lu` line) — the int width must not depend on prior args.
	if got := simpleFormat("= %lu (written)", uintptr(hiGarbage|4096)); got != "= 4096 (written)" {
		t.Errorf("regression line: got %q, want %q", got, "= 4096 (written)")
	}
}
