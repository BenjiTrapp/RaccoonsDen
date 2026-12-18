package scanengine

import "testing"

// File-type detection is the first decision Builtin makes and the one every later
// analysis depends on: a PE walked as text gets no PE findings, and an archive
// walker handed a non-archive trips a parse error that looks like a bug. These
// pin the magic-byte table and, importantly, the negative case (\"MZ\" without a
// PE signature is not a PE).
func TestDetectByMagic(t *testing.T) {
	// A minimal buffer with MZ at 0 and a PE signature at e_lfanew.
	pe := make([]byte, 0x80)
	pe[0], pe[1] = 'M', 'Z'
	pe[0x3C] = 0x40 // e_lfanew = 0x40
	copy(pe[0x40:], []byte{'P', 'E', 0x00, 0x00})

	dosOnly := make([]byte, 0x40) // MZ, but e_lfanew = 0 and no PE signature
	dosOnly[0], dosOnly[1] = 'M', 'Z'

	cases := []struct {
		name   string
		data   []byte
		format string
	}{
		{"pe", pe, "pe"},
		{"dos-mz-only", dosOnly, "unknown"},
		{"elf", append([]byte{0x7F, 'E', 'L', 'F'}, make([]byte, 60)...), "elf"},
		{"macho64", []byte{0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0}, "macho"},
		{"machofat", []byte{0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 0}, "macho-fat"},
		{"gzip", []byte{0x1F, 0x8B, 0x08, 0, 0, 0, 0, 0}, "gzip"},
		{"bzip2", []byte{'B', 'Z', 'h', '9', 0, 0, 0, 0}, "bzip2"},
		{"xz", []byte{0xFD, '7', 'z', 'X', 'Z', 0x00, 0, 0}, "xz"},
		{"ole", []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, "ole"},
		{"pdf", []byte("%PDF-1.7\n"), "pdf"},
		{"rtf", []byte("{\\rtf1"), "rtf"},
		{"zip", []byte{'P', 'K', 0x03, 0x04, 0, 0}, "zip"},
		{"jar", append([]byte{'P', 'K', 0x03, 0x04}, []byte("...META-INF/MANIFEST.MF...")...), "jar"},
		{"apk", append([]byte{'P', 'K', 0x03, 0x04}, []byte("...AndroidManifest.xml...")...), "apk"},
		{"ooxml", append([]byte{'P', 'K', 0x03, 0x04}, []byte("...[Content_Types].xml...")...), "ooxml"},
		{"script-shebang", []byte("#!/bin/sh\necho hi\n"), "script"},
		{"text", []byte("just some words here that are all printable\n"), "text"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := detect(c.data)
			if got.Format != c.format {
				t.Errorf("detect(%s) = %q, want %q", c.name, got.Format, c.format)
			}
		})
	}
}

func TestDetectArchiveFlag(t *testing.T) {
	// Archives are exactly the types Builtin will try to unpack; OLE is not one,
	// because it is walked by the macro analyser instead. The flag is read off
	// detect() itself, not a parallel predicate.
	tar := make([]byte, 512)
	copy(tar[257:], "ustar")

	archives := map[string][]byte{
		"zip":   {'P', 'K', 0x03, 0x04, 0, 0},
		"gzip":  {0x1F, 0x8B, 0x08, 0, 0, 0, 0, 0},
		"bzip2": {'B', 'Z', 'h', '9', 0, 0, 0, 0},
		"xz":    {0xFD, '7', 'z', 'X', 'Z', 0x00, 0, 0},
		"tar":   tar,
	}
	for name, b := range archives {
		if d := detect(b); !d.IsArchive {
			t.Errorf("detect(%s).IsArchive = false, want true", name)
		}
	}

	pe := make([]byte, 0x80)
	pe[0], pe[1] = 'M', 'Z'
	pe[0x3C] = 0x40
	copy(pe[0x40:], []byte{'P', 'E', 0x00, 0x00})
	notArchives := map[string][]byte{
		"pe":   pe,
		"elf":  append([]byte{0x7F, 'E', 'L', 'F'}, make([]byte, 60)...),
		"ole":  {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1},
		"pdf":  []byte("%PDF-1.7\n"),
		"text": []byte("all printable words here\n"),
	}
	for name, b := range notArchives {
		if d := detect(b); d.IsArchive {
			t.Errorf("detect(%s).IsArchive = true, want false", name)
		}
	}
}
