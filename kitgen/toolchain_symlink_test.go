package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A TAR SYMLINK IS THE ONE ENTRY WHOSE DANGER IS NOT IN ITS OWN NAME.
//
// THE DEFECT THIS PINS: `extractTarGz` passed `hdr.Linkname` straight to
// `os.Symlink`. The name sanitisation above it checks the entry's own path and
// cannot see this: `bin/x -> ../../../../tmp/evil` lands inside the extraction
// directory and is harmless by itself, and then ANY LATER ENTRY whose path runs
// through `bin/x` writes wherever the link points — with a path of its own that
// looks innocent.
//
// The function is fed an archive this repository builds, from two Homebrew
// trees, so the trust is higher than for a download. It is still a generic
// extractor, and "we built the input" is not a property the code states or
// checks anywhere.
func TestExtractTarGzRefusesAnEscapingSymlink(t *testing.T) {
	// THE ENTRY'S OWN PATH MATTERS AS MUCH AS THE DESTINATION, which this table
	// learned the hard way: `bin/x -> ..` was written here as a one-level escape
	// and is NOT one — from `bin/` it resolves to the extraction directory
	// itself. The resolution is against the LINK'S OWN DIRECTORY, so a
	// one-level escape has to sit at the root. The test asserted the wrong
	// thing and the code was right; the row is kept in its corrected form
	// because the mistake is the easiest one to make about this check.
	for _, tc := range []struct {
		name     string
		entry    string
		linkname string
		why      string
	}{
		{"escapes_upward", "bin/x", "../../../../tmp/evil",
			"the shape that lets a later innocent-looking entry write outside the tree"},
		{"escapes_by_one_from_the_root", "x", "..",
			"one level is enough WHEN THE LINK IS AT THE ROOT: `..` from there is the " +
				"extraction directory's parent"},
		{"absolute", "bin/x", "/opt/homebrew/opt/zstd/lib/libzstd.1.dylib",
			"an absolute link names a path on the machine that BUILT the archive, which is " +
				"the opposite of the self-containment the embed gate exists to establish"},
		{"empty", "bin/x", "",
			"an empty destination is not a link, and os.Symlink would make one anyway"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			gw := gzip.NewWriter(&buf)
			tw := tar.NewWriter(gw)
			if err := tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeSymlink,
				Name:     tc.entry,
				Linkname: tc.linkname,
				Mode:     0o777,
			}); err != nil {
				t.Fatalf("writing the header: %v", err)
			}
			tw.Close()
			gw.Close()

			dest := t.TempDir()
			err := extractTarGz(buf.Bytes(), dest)
			if err == nil {
				t.Fatalf("the archive was extracted without complaint. %s", tc.why)
			}
			if !strings.Contains(err.Error(), "symlink") {
				t.Errorf("the refusal does not name what it refused: %v", err)
			}
			if _, lerr := os.Lstat(filepath.Join(dest, tc.entry)); lerr == nil {
				t.Errorf("the link was created anyway, so the refusal happened after the act")
			}
		})
	}
}

// AND A LINK THAT STAYS INSIDE IS STILL CREATED, because an extracted toolchain
// is full of them — every `bin/x86_64-w64-mingw32-gcc -> gcc-14` among them.
func TestExtractTarGzStillCreatesAnInternalSymlink(t *testing.T) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, h := range []*tar.Header{
		{Typeflag: tar.TypeReg, Name: "bin/gcc-14", Mode: 0o755, Size: 2},
		{Typeflag: tar.TypeSymlink, Name: "bin/gcc", Linkname: "gcc-14", Mode: 0o777},
		{Typeflag: tar.TypeSymlink, Name: "bin/deep", Linkname: "../bin/gcc-14", Mode: 0o777},
	} {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatalf("header %s: %v", h.Name, err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte("hi")); err != nil {
				t.Fatalf("body: %v", err)
			}
		}
	}
	tw.Close()
	gw.Close()

	dest := t.TempDir()
	if err := extractTarGz(buf.Bytes(), dest); err != nil {
		t.Fatalf("a tree of internal links was refused: %v", err)
	}
	for _, name := range []string{"bin/gcc", "bin/deep"} {
		got, err := os.Readlink(filepath.Join(dest, name))
		if err != nil {
			t.Errorf("%s was not created as a link: %v", name, err)
			continue
		}
		if got == "" {
			t.Errorf("%s points nowhere", name)
		}
	}
}
