package vhdweapon

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"unicode/utf16"
)

// ── a FAT16-in-VHD reader, written against the specifications ────────────────
//
// WHY A READER AND NOT STRING ASSERTIONS. Nothing in this repository can mount
// a VHD, so the only offline evidence that the bytes are right is to parse them
// back the way a driver would: find the partition through the MBR, read the
// geometry out of the BPB, follow the cluster chain through the FAT, and
// reassemble the long filename from entries that are stored backwards. A test
// that merely greps for "conectix" proves the cookie and nothing else.
//
// This reader is deliberately independent of the writer: it re-derives every
// offset from the parsed fields instead of recomputing them with the writer's
// own helpers, so a mistake shared by both would still show up as a file whose
// contents do not match.

type readFile struct {
	name string
	data []byte
}

type readVol struct {
	label       string
	spc         int
	clusters    int
	totalSector int
	files       []readFile
}

func parseVHD(t *testing.T, img []byte) readVol {
	t.Helper()
	if len(img)%512 != 0 {
		t.Fatalf("image is %d bytes, not a whole number of 512-byte sectors", len(img))
	}

	// ── footer, which is the last sector for a fixed VHD ──
	f := img[len(img)-512:]
	if string(f[0:8]) != "conectix" {
		t.Fatalf("no conectix footer at the end: %q", f[0:8])
	}
	if got := binary.BigEndian.Uint64(f[16:24]); got != ^uint64(0) {
		t.Errorf("footer dataOffset = %#x, want all-ones (a fixed disk has no dynamic header)", got)
	}
	if got := binary.BigEndian.Uint32(f[60:64]); got != 2 {
		t.Errorf("footer diskType = %d, want 2 (fixed)", got)
	}
	bodyLen := int64(len(img) - 512)
	if got := binary.BigEndian.Uint64(f[40:48]); got != uint64(bodyLen) {
		t.Errorf("footer originalSize = %d, want %d (the image without the footer)", got, bodyLen)
	}
	if got := binary.BigEndian.Uint64(f[48:56]); got != uint64(bodyLen) {
		t.Errorf("footer currentSize = %d, want %d", got, bodyLen)
	}
	// The checksum is the one's complement of the byte sum with the field zeroed.
	// Getting this wrong is the failure mode with no error message, so it is
	// recomputed here rather than trusted.
	var sum uint32
	for i, b := range f {
		if i >= 64 && i < 68 {
			continue
		}
		sum += uint32(b)
	}
	if want, got := ^sum, binary.BigEndian.Uint32(f[64:68]); want != got {
		t.Errorf("footer checksum = %#x, want %#x", got, want)
	}

	// ── MBR ──
	if img[510] != 0x55 || img[511] != 0xAA {
		t.Fatalf("no 0x55AA boot signature in the MBR")
	}
	p := img[446:462]
	if p[4] != 0x0E {
		t.Errorf("partition type = %#x, want 0x0E (FAT16 LBA); 0x06 cannot address a large volume", p[4])
	}
	start := int(binary.LittleEndian.Uint32(p[8:12]))
	count := int(binary.LittleEndian.Uint32(p[12:16]))
	if start != partStartLBA {
		t.Errorf("partition starts at LBA %d, want %d (1 MiB alignment)", start, partStartLBA)
	}
	if start+count > len(img)/512 {
		t.Fatalf("the partition (%d+%d) runs past the image (%d sectors)", start, count, len(img)/512)
	}

	vol := img[start*512 : (start+count)*512]

	// ── BPB ──
	if vol[0] != 0xEB && vol[0] != 0xE9 {
		t.Errorf("the boot sector starts with %#x; a driver wants a jump (0xEB/0xE9) and "+
			"treats anything else as unformatted", vol[0])
	}
	if vol[510] != 0x55 || vol[511] != 0xAA {
		t.Error("no 0x55AA at the end of the boot sector")
	}
	if got := binary.LittleEndian.Uint16(vol[11:13]); got != 512 {
		t.Fatalf("bytes per sector = %d, want 512", got)
	}
	spc := int(vol[13])
	if spc == 0 || spc&(spc-1) != 0 {
		t.Fatalf("sectors per cluster = %d, must be a non-zero power of two", spc)
	}
	reserved := int(binary.LittleEndian.Uint16(vol[14:16]))
	nfat := int(vol[16])
	rootEnt := int(binary.LittleEndian.Uint16(vol[17:19]))
	fatSec := int(binary.LittleEndian.Uint16(vol[22:24]))
	tot16 := int(binary.LittleEndian.Uint16(vol[19:21]))
	tot32 := int(binary.LittleEndian.Uint32(vol[32:36]))
	total := tot16
	if total == 0 {
		total = tot32
	}
	if nfat != numFATs {
		t.Errorf("FAT count = %d, want %d", nfat, numFATs)
	}
	if total != count {
		t.Errorf("the BPB says %d sectors, the partition entry says %d", total, count)
	}
	// Hidden sectors MUST be the partition's start LBA — a driver adds it when
	// translating, so a wrong value yields a volume that mounts and reads the
	// wrong place.
	if got := int(binary.LittleEndian.Uint32(vol[28:32])); got != start {
		t.Errorf("BPB hidden sectors = %d, want the partition start %d", got, start)
	}
	if got := string(vol[54:62]); got != "FAT16   " {
		t.Errorf("filesystem type string = %q, want \"FAT16   \"", got)
	}

	rootSec := rootEnt * 32 / 512
	clusters := (total - reserved - nfat*fatSec - rootSec) / spc
	if clusters < fat16MinClusters {
		t.Errorf("%d clusters is at or below FAT12's ceiling (%d) — Windows would read this "+
			"volume as FAT12", clusters, fat16MinClusters)
	}
	if clusters > fat16MaxClusters {
		t.Errorf("%d clusters is above FAT16's ceiling (%d)", clusters, fat16MaxClusters)
	}

	// ── the two FATs must agree ──
	fatOff := reserved * 512
	fat1 := vol[fatOff : fatOff+fatSec*512]
	fat2 := vol[fatOff+fatSec*512 : fatOff+2*fatSec*512]
	if !bytes.Equal(fat1, fat2) {
		t.Error("the two FATs differ; a driver may refuse the volume or silently use the other")
	}
	if got := binary.LittleEndian.Uint16(fat1[0:2]); got != 0xFFF8 {
		t.Errorf("FAT[0] = %#x, want 0xFFF8 (media descriptor)", got)
	}
	if got := binary.LittleEndian.Uint16(fat1[2:4]); got != 0xFFFF {
		t.Errorf("FAT[1] = %#x, want 0xFFFF", got)
	}
	fatAt := func(i int) uint16 { return binary.LittleEndian.Uint16(fat1[i*2:]) }

	// ── root directory ──
	rootOff := fatOff + nfat*fatSec*512
	dataOff := rootOff + rootEnt*32
	out := readVol{spc: spc, clusters: clusters, totalSector: total}

	var lfn []uint16 // accumulated in reverse-entry order
	var lfnCk byte
	for i := 0; i < rootEnt; i++ {
		e := vol[rootOff+i*32 : rootOff+i*32+32]
		if e[0] == 0x00 {
			break // no further entries
		}
		if e[0] == 0xE5 {
			lfn = nil
			continue
		}
		attr := e[11]
		if attr == 0x0F {
			// A long-name entry. Stored BACKWARDS: the fragment carrying 0x40 is
			// the LAST piece of the name and appears FIRST on disk.
			pos := [13]int{1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30}
			var frag []uint16
			for _, o := range pos {
				v := binary.LittleEndian.Uint16(e[o:])
				if v == 0x0000 || v == 0xFFFF {
					break
				}
				frag = append(frag, v)
			}
			lfn = append(frag, lfn...)
			lfnCk = e[13]
			continue
		}
		if attr&0x08 != 0 { // volume label
			out.label = strings.TrimSpace(string(e[0:11]))
			lfn = nil
			continue
		}
		// A short entry: the one that owns the cluster and the size.
		sfn := e[0:11]
		name := shortToString(sfn)
		if len(lfn) > 0 {
			if ck := lfnChecksum(sfn); ck != lfnCk {
				t.Errorf("long-name checksum %#x does not match the short name %q (%#x) — "+
					"Windows would ignore the long name and show the 8.3 alias", lfnCk, sfn, ck)
			} else {
				name = string(utf16.Decode(lfn))
			}
		}
		lfn = nil

		first := int(binary.LittleEndian.Uint16(e[26:28]))
		size := int(binary.LittleEndian.Uint32(e[28:32]))

		// Follow the chain, exactly as a driver would.
		var data []byte
		cl := first
		for guard := 0; cl >= 2 && cl < 0xFFF8; guard++ {
			if guard > clusters+2 {
				t.Fatalf("the cluster chain for %q does not terminate", name)
			}
			o := dataOff + (cl-2)*spc*512
			if o+spc*512 > len(vol) {
				t.Fatalf("cluster %d of %q is outside the volume", cl, name)
			}
			data = append(data, vol[o:o+spc*512]...)
			cl = int(fatAt(cl))
		}
		if len(data) < size {
			t.Fatalf("%q: the chain yielded %d bytes for a %d-byte file", name, len(data), size)
		}
		out.files = append(out.files, readFile{name: name, data: data[:size]})
	}
	return out
}

func shortToString(sfn []byte) string {
	b := strings.TrimRight(string(sfn[0:8]), " ")
	e := strings.TrimRight(string(sfn[8:11]), " ")
	if e != "" {
		return b + "." + e
	}
	return b
}

// ── the tests ────────────────────────────────────────────────────────────────

// The whole point: a file goes in and the same bytes come back out, through a
// reader that re-derives every offset from the image itself.
func TestFilesRoundTripThroughTheVolume(t *testing.T) {
	payload := bytes.Repeat([]byte{0xAB, 0xCD}, 5000) // 10 000 bytes, spans clusters
	img, err := Generate(Options{
		Label: "Project Files",
		Entries: []Entry{
			{Name: "Scanned Document.pdf.lnk", Data: []byte("MS-SHLLINK-ish")},
			{Name: "readme.txt", Data: []byte("hello")},
			{Name: "payload.bin", Data: payload},
			{Name: "empty.dat", Data: nil},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	v := parseVHD(t, img)

	want := map[string][]byte{
		"Scanned Document.pdf.lnk": []byte("MS-SHLLINK-ish"),
		"readme.txt":               []byte("hello"),
		"payload.bin":              payload,
		"empty.dat":                {},
	}
	if len(v.files) != len(want) {
		var got []string
		for _, f := range v.files {
			got = append(got, f.name)
		}
		t.Fatalf("read back %d files %v, want %d", len(v.files), got, len(want))
	}
	for _, f := range v.files {
		w, ok := want[f.name]
		if !ok {
			t.Errorf("unexpected file %q in the volume", f.name)
			continue
		}
		if !bytes.Equal(f.data, w) {
			t.Errorf("%q: %d bytes read back, %d written", f.name, len(f.data), len(w))
		}
		delete(want, f.name)
	}
	for n := range want {
		t.Errorf("%q never came back", n)
	}
}

// A lure's filename IS the lure. isoweapon documents 8.3 truncation as a
// rest-gap because ISO 9660 without Joliet cannot do better; FAT can, so not
// doing it would be a gap by choice.
func TestLongFilenamesSurviveVerbatim(t *testing.T) {
	names := []string{
		"Scanned Document.pdf.lnk",
		"Rechnung Januar 2026 (final).pdf.lnk",
		"a.txt",
		"Quarterly Budget Review — Q4.xlsx",
		strings.Repeat("x", 100) + ".dat",
	}
	var entries []Entry
	for i, n := range names {
		entries = append(entries, Entry{Name: n, Data: []byte(fmt.Sprintf("file-%d", i))})
	}
	img, err := Generate(Options{Entries: entries})
	if err != nil {
		t.Fatal(err)
	}
	v := parseVHD(t, img)

	got := map[string]bool{}
	for _, f := range v.files {
		got[f.name] = true
	}
	for _, n := range names {
		if !got[n] {
			var have []string
			for _, f := range v.files {
				have = append(have, f.name)
			}
			t.Errorf("%q did not survive; the volume holds %v", n, have)
		}
	}
}

// Two files whose 8.3 aliases would collide must still both be readable: the
// short entry is what carries the cluster, so a duplicate alias loses a file.
func TestCollidingShortNamesAreDisambiguated(t *testing.T) {
	img, err := Generate(Options{Entries: []Entry{
		{Name: "Quarterly Report 2025.pdf", Data: []byte("one")},
		{Name: "Quarterly Report 2026.pdf", Data: []byte("two")},
		{Name: "Quarterly Report final.pdf", Data: []byte("three")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	v := parseVHD(t, img)
	if len(v.files) != 3 {
		t.Fatalf("%d files survived, want 3", len(v.files))
	}
	seen := map[string]bool{}
	for _, f := range v.files {
		if seen[string(f.data)] {
			t.Errorf("two entries point at the same data %q", f.data)
		}
		seen[string(f.data)] = true
	}
}

// The volume label is what Explorer shows on the mounted drive, so it is part
// of the pretext.
func TestVolumeLabelReachesTheVolume(t *testing.T) {
	img, err := Generate(Options{Label: "Invoices", Entries: []Entry{{Name: "a.txt", Data: []byte("x")}}})
	if err != nil {
		t.Fatal(err)
	}
	if v := parseVHD(t, img); v.label != "INVOICES" {
		t.Errorf("volume label = %q, want INVOICES (FAT stores it upper-cased, 11 chars)", v.label)
	}
	// A label FAT cannot hold must be truncated rather than rejected.
	img2, err := Generate(Options{
		Label:   "A Very Long Volume Name Indeed",
		Entries: []Entry{{Name: "a.txt", Data: []byte("x")}},
	})
	if err != nil {
		t.Fatalf("a long label was rejected instead of truncated: %v", err)
	}
	if v := parseVHD(t, img2); len(v.label) > 11 {
		t.Errorf("label %q is longer than FAT's 11 characters", v.label)
	}
}

// Geometry across the whole FAT16 range, WITHOUT BUILDING THE IMAGES.
//
// The first version of this test called Generate for sizes up to 2047 MiB and
// was KILLED in CI: each build allocates the volume and then the disk, so
// briefly twice the size, and under the race detector in a memory-limited
// container a 2 GiB request is an OOM. The geometry is a pure function of the
// sector count, so that is what gets exercised across the range — and the
// in-memory build ceiling it exposed is now enforced by Generate itself.
func TestGeometryStaysWithinFAT16AcrossTheRange(t *testing.T) {
	for _, mb := range []int64{16, 32, 64, 128, 256, 512, 1024, 2047} {
		sectors := (mb<<20)/sectorSize - partStartLBA
		g, err := layout(sectors)
		if err != nil {
			t.Errorf("%d MiB (%d sectors): %v", mb, sectors, err)
			continue
		}
		if g.clusters < fat16MinClusters {
			t.Errorf("%d MiB: %d clusters is at or below FAT12's ceiling — Windows would read "+
				"the volume as FAT12", mb, g.clusters)
		}
		if g.clusters > fat16MaxClusters {
			t.Errorf("%d MiB: %d clusters is above FAT16's ceiling", mb, g.clusters)
		}
		// Everything has to fit inside the partition, or the volume overruns it.
		rootSectors := int64(rootEntries*32) / sectorSize
		used := int64(g.reservedSectors) + numFATs*int64(g.fatSectors) + rootSectors +
			g.clusters*int64(g.sectorsPerCluster)
		if used > sectors {
			t.Errorf("%d MiB: the layout claims %d sectors inside a %d-sector partition",
				mb, used, sectors)
		}
	}
	// Below the floor there is no valid FAT16 geometry at all, and layout must
	// say so rather than return something unmountable.
	if _, err := layout((8 << 20) / sectorSize); err == nil {
		t.Error("an 8 MiB volume was given a FAT16 geometry; it would be read as FAT12")
	}
}

// And a real build for the sizes a test can afford, so the geometry above is
// not the only thing proven.
func TestSmallImagesBuildAndTheFileSurvives(t *testing.T) {
	for _, mb := range []int64{0, 16, 32, 64} {
		img, err := Generate(Options{SizeMB: mb, Entries: []Entry{{Name: "a.txt", Data: []byte("x")}}})
		if err != nil {
			t.Errorf("%d MiB: %v", mb, err)
			continue
		}
		v := parseVHD(t, img)
		if len(v.files) != 1 || string(v.files[0].data) != "x" {
			t.Errorf("%d MiB: the file did not survive", mb)
		}
		if mb >= 16 {
			if want := mb<<20 + 512; int64(len(img)) != want {
				t.Errorf("%d MiB: image is %d bytes, want %d", mb, len(img), want)
			}
		}
	}
}

// TWO CEILINGS FOR TWO REASONS, and the errors have to say which one was hit.
func TestTheFormatCeilingAndTheMemoryCeilingAreBothEnforced(t *testing.T) {
	e := []Entry{{Name: "a", Data: []byte("x")}}

	// Past FAT16's own limit.
	_, err := Generate(Options{SizeMB: 4096, Entries: e})
	if err == nil {
		t.Fatal("a 4 GiB FAT16 volume was accepted")
	}
	if !strings.Contains(err.Error(), "2 GiB") {
		t.Errorf("the over-format error does not mention FAT16's ceiling: %v", err)
	}

	// Inside FAT16 and outside what the console can assemble. This is the one
	// the CI container found by being killed.
	_, err = Generate(Options{SizeMB: 1024, Entries: e})
	if err == nil {
		t.Fatal("a 1 GiB image was assembled; the console cannot hold one")
	}
	if !strings.Contains(err.Error(), "ceiling") {
		t.Errorf("the over-memory error does not explain itself: %v", err)
	}

	// And the largest allowed size still works.
	if _, err := Generate(Options{SizeMB: maxImageBytes >> 20, Entries: e}); err != nil {
		t.Errorf("the build ceiling itself was rejected: %v", err)
	}
}

// Inflation grows the DISK, not the file list: a filler file would be visible
// to the victim who opens the mounted drive, which defeats the container.
func TestInflationGrowsTheDiskAndStaysInvisible(t *testing.T) {
	small, err := Generate(Options{Entries: []Entry{{Name: "a.lnk", Data: []byte("payload")}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"zero", "random"} {
		big, err := Generate(Options{
			Entries:     []Entry{{Name: "a.lnk", Data: []byte("payload")}},
			InflateTo:   "40MB",
			InflateMode: mode,
		})
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if len(big) <= len(small) {
			t.Errorf("%s: inflating produced %d bytes, no larger than the %d-byte original",
				mode, len(big), len(small))
		}
		if int64(len(big)) < 40<<20 {
			t.Errorf("%s: asked for 40 MiB of padding, image is %d bytes", mode, len(big))
		}
		v := parseVHD(t, big)
		// THE FILE LIST MUST NOT HAVE GROWN. This is the assertion that matters:
		// the slack is unallocated space, not a visible filler.
		if len(v.files) != 1 {
			var names []string
			for _, f := range v.files {
				names = append(names, f.name)
			}
			t.Errorf("%s: the inflated volume shows %d files %v — the padding became visible",
				mode, len(v.files), names)
		}
		if len(v.files) == 1 && string(v.files[0].data) != "payload" {
			t.Errorf("%s: the payload did not survive inflation", mode)
		}
	}

	// Random padding has to actually be in the image, or the mode is a lie.
	big, err := Generate(Options{
		Entries: []Entry{{Name: "a.lnk", Data: []byte("payload")}},
		// Small enough to scan in a test, large enough to be unambiguous.
		InflateTo: "20MB", InflateMode: "random",
	})
	if err != nil {
		t.Fatal(err)
	}
	var zeroRun, longest int
	for _, b := range big {
		if b == 0 {
			zeroRun++
			if zeroRun > longest {
				longest = zeroRun
			}
		} else {
			zeroRun = 0
		}
	}
	if longest > 4<<20 {
		t.Errorf("the longest zero run in a randomly-inflated image is %d bytes — the padding "+
			"is still zeros, so it would compress away in transit", longest)
	}
}

// An empty build is an error, not an empty container: a container with no files
// is an artefact that cannot do anything, and silently producing one wastes an
// operator's delivery attempt.
func TestAnEmptyContainerIsRefused(t *testing.T) {
	if _, err := Generate(Options{}); err == nil {
		t.Error("a container with no files was built")
	}
	if _, err := Generate(Options{Entries: []Entry{{Name: "  ", Data: []byte("x")}}}); err == nil {
		t.Error("a file with a blank name was accepted")
	}
}

// The honesty surface has to name the two things an operator would otherwise
// assume: that this was never mounted from here, and that a fixed VHD is not
// sparse.
func TestRestGapsNameWhatWasNotDone(t *testing.T) {
	all := strings.ToLower(strings.Join(RestGaps(), " "))
	for _, want := range []string{"not tested on windows", "fixed vhd", "fat16", "boot"} {
		if !strings.Contains(all, want) {
			t.Errorf("the rest-gaps do not mention %q", want)
		}
	}
	// The inflation notes travel with it, or the card shows a padding option
	// whose trade-off is documented nowhere.
	if !strings.Contains(all, "less detectable") {
		t.Error("the inflation notes are not included in the rest-gaps")
	}
	if len(Techniques()) == 0 {
		t.Error("no ATT&CK ids")
	}
}
