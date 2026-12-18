package isoweapon

import (
	"bytes"
	"testing"
)

func TestGenerateStructure(t *testing.T) {
	payloadA := bytes.Repeat([]byte("A"), 100)
	payloadB := bytes.Repeat([]byte("B"), 3000) // spans two sectors
	img, err := Generate(Options{
		Label: "Delivery Kit",
		Entries: []Entry{
			{Name: "Invoice.lnk", Data: payloadA},
			{Name: "readme.txt", Data: payloadB},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(img)%sectorSize != 0 {
		t.Fatalf("image size %d not sector-aligned", len(img))
	}
	// PVD magic at sector 16.
	pvd := img[lbaPVD*sectorSize : lbaPVD*sectorSize+8]
	if pvd[0] != 0x01 || string(pvd[1:6]) != "CD001" {
		t.Fatalf("bad PVD magic: %v", pvd)
	}
	// Terminator at sector 17.
	term := img[lbaTerm*sectorSize : lbaTerm*sectorSize+6]
	if term[0] != 0xFF || string(term[1:6]) != "CD001" {
		t.Fatalf("bad terminator: %v", term)
	}
	// Volume label sanitized (uppercase d-charset, space→'_').
	label := string(bytes.TrimRight(img[lbaPVD*sectorSize+40:lbaPVD*sectorSize+72], " "))
	if label != "DELIVERY_KIT" {
		t.Fatalf("volume label = %q", label)
	}
	// Root directory must reference INVOICE.LNK;1 and README.TXT;1.
	root := img[lbaRootDir*sectorSize : (lbaRootDir+1)*sectorSize]
	if !bytes.Contains(root, []byte("INVOICE.LNK;1")) {
		t.Fatalf("INVOICE.LNK;1 not in root dir")
	}
	if !bytes.Contains(root, []byte("README.TXT;1")) {
		t.Fatalf("README.TXT;1 not in root dir")
	}
	// First file extent (sector 21) must hold payloadA.
	if !bytes.HasPrefix(img[lbaFirstFile*sectorSize:], payloadA) {
		t.Fatalf("payloadA not at first file extent")
	}
	// payloadB sits one sector after A (A occupies 1 sector).
	off := (lbaFirstFile + 1) * sectorSize
	if !bytes.HasPrefix(img[off:], payloadB) {
		t.Fatalf("payloadB not at expected extent")
	}
}

func TestEmptyRejected(t *testing.T) {
	if _, err := Generate(Options{}); err == nil {
		t.Fatal("expected error on no entries")
	}
}
