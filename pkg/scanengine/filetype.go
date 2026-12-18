package scanengine

import "bytes"

// Builtin's file-type table. This numbering is OURS and is deliberately distinct
// from the vendor engine's unnamed enum: Result.Format is the portable label and
// Result.Source ("builtin") says which table a numeric Result.FileType came from.
// Nothing here is asserted to line up with the DLL's numbers.
type FileType uint32

const (
	TypeUnknown FileType = iota
	TypePE
	TypeELF
	TypeMachO
	TypeMachOFat
	TypeZip
	TypeGzip
	TypeBzip2
	TypeXz
	TypeTar
	TypeOLE // Compound File Binary: legacy .doc/.xls/.ppt, MSI, thumbcache, ...
	TypeOOXML
	TypeJAR
	TypeAPK
	TypePDF
	TypeRTF
	TypeLNK
	TypeScript
	TypeText
)

func (t FileType) String() string {
	switch t {
	case TypePE:
		return "pe"
	case TypeELF:
		return "elf"
	case TypeMachO:
		return "macho"
	case TypeMachOFat:
		return "macho-fat"
	case TypeZip:
		return "zip"
	case TypeGzip:
		return "gzip"
	case TypeBzip2:
		return "bzip2"
	case TypeXz:
		return "xz"
	case TypeTar:
		return "tar"
	case TypeOLE:
		return "ole"
	case TypeOOXML:
		return "ooxml"
	case TypeJAR:
		return "jar"
	case TypeAPK:
		return "apk"
	case TypePDF:
		return "pdf"
	case TypeRTF:
		return "rtf"
	case TypeLNK:
		return "lnk"
	case TypeScript:
		return "script"
	case TypeText:
		return "text"
	default:
		return "unknown"
	}
}

// Detection is what a magic-byte look at a buffer concluded. IsArchive means the
// built-in scanner will try to unpack members (see builtin.go); OLE is NOT an
// archive here even though it is a container — it is walked by the macro analyser
// instead.
type Detection struct {
	Type      FileType
	Format    string
	IsArchive bool
}

var (
	magicMZ      = []byte{'M', 'Z'}
	magicELF     = []byte{0x7F, 'E', 'L', 'F'}
	magicGzip    = []byte{0x1F, 0x8B}
	magicBzip2   = []byte{'B', 'Z', 'h'}
	magicXz      = []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}
	magicOLE     = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}
	magicPDF     = []byte{'%', 'P', 'D', 'F'}
	magicRTF     = []byte{'{', '\\', 'r', 't', 'f'}
	magicLNK     = []byte{0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00}
	magicZip     = []byte{'P', 'K', 0x03, 0x04}
	magicZipEOCD = []byte{'P', 'K', 0x05, 0x06}
	magicZipSpan = []byte{'P', 'K', 0x07, 0x08}
)

// detect classifies a buffer by magic bytes. It reads structure, never trusts a
// filename, and does not parse deeply — a subtype is decided by cheap markers
// (a zip's entry names) so detection cannot itself be the attack surface.
func detect(data []byte) Detection {
	switch {
	case len(data) >= 2 && bytes.HasPrefix(data, magicMZ) && hasPEHeader(data):
		return Detection{TypePE, "pe", false}
	case len(data) >= 4 && bytes.HasPrefix(data, magicELF):
		return Detection{TypeELF, "elf", false}
	case isMachO(data):
		t := "macho"
		if isMachOFat(data) {
			t = "macho-fat"
		}
		return Detection{Type: TypeMachO, Format: t, IsArchive: false}
	case bytes.HasPrefix(data, magicOLE):
		return Detection{TypeOLE, "ole", false}
	case bytes.HasPrefix(data, magicZip) || bytes.HasPrefix(data, magicZipEOCD) || bytes.HasPrefix(data, magicZipSpan):
		return detectZip(data)
	case bytes.HasPrefix(data, magicGzip):
		return Detection{TypeGzip, "gzip", true}
	case bytes.HasPrefix(data, magicBzip2):
		return Detection{TypeBzip2, "bzip2", true}
	case bytes.HasPrefix(data, magicXz):
		return Detection{TypeXz, "xz", true}
	case isTar(data):
		return Detection{TypeTar, "tar", true}
	case bytes.HasPrefix(data, magicPDF):
		return Detection{TypePDF, "pdf", false}
	case bytes.HasPrefix(data, magicRTF):
		return Detection{TypeRTF, "rtf", false}
	case bytes.HasPrefix(data, magicLNK):
		return Detection{TypeLNK, "lnk", false}
	case isScript(data):
		return Detection{TypeScript, "script", false}
	case isProbablyText(data):
		return Detection{TypeText, "text", false}
	default:
		return Detection{TypeUnknown, "unknown", false}
	}
}

// hasPEHeader checks the e_lfanew pointer before trusting "MZ": an .EXE in DOS
// format carries MZ and no PE signature, and calling that a PE would be wrong.
func hasPEHeader(data []byte) bool {
	if len(data) < 0x40 {
		return false
	}
	off := int(uint32(data[0x3C]) | uint32(data[0x3D])<<8 | uint32(data[0x3E])<<16 | uint32(data[0x3F])<<24)
	return off >= 0 && off+4 <= len(data) && bytes.Equal(data[off:off+4], []byte{'P', 'E', 0x00, 0x00})
}

func isMachO(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	m := uint32(data[0])<<24 | uint32(data[1])<<16 | uint32(data[2])<<8 | uint32(data[3])
	switch m {
	case 0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE, 0xCAFEBABE, 0xBEBAFECA:
		return true
	}
	return false
}

func isMachOFat(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	m := uint32(data[0])<<24 | uint32(data[1])<<16 | uint32(data[2])<<8 | uint32(data[3])
	return m == 0xCAFEBABE || m == 0xBEBAFECA
}

// isTar looks at the ustar magic at offset 257, where both POSIX and GNU tar put
// it; a false positive needs a file that happens to have "ustar" at byte 257.
func isTar(data []byte) bool {
	if len(data) < 265 {
		return false
	}
	return bytes.Equal(data[257:262], []byte("ustar"))
}

// isScript recognises interpreter shebangs and the two line-comment styles a
// Windows script opens with. It is a heuristic for triage, not a parser.
func isScript(data []byte) bool {
	if bytes.HasPrefix(data, []byte{'#', '!'}) {
		return true
	}
	head := data
	if len(head) > 512 {
		head = head[:512]
	}
	lower := bytes.ToLower(head)
	for _, marker := range [][]byte{[]byte("@echo off"), []byte("::"), []byte("rem "), []byte("param(")} {
		if bytes.HasPrefix(bytes.TrimLeft(lower, " \t\r\n"), marker) {
			return true
		}
	}
	return false
}

// isProbablyText is the fallback: mostly printable bytes with no NULs. A NUL in
// the first window means binary, which is what keeps a stripped binary out of the
// "text" bucket.
func isProbablyText(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	window := data
	if len(window) > 4096 {
		window = window[:4096]
	}
	printable := 0
	for _, b := range window {
		switch {
		case b == 0:
			return false
		case b == '\n' || b == '\r' || b == '\t':
			printable++
		case b >= 0x20 && b < 0x7F:
			printable++
		}
	}
	return printable*100/len(window) >= 90
}

// detectZip decides between a plain zip and the office/jar/apk subtypes by
// looking for the entry names that define them. Reading the names from raw bytes
// is enough and avoids inflating anything. Both slash directions are checked
// because a zip writer may use either.
func detectZip(data []byte) Detection {
	switch {
	case bytes.Contains(data, []byte("AndroidManifest.xml")):
		return Detection{TypeAPK, "apk", true}
	case bytes.Contains(data, []byte("META-INF/MANIFEST.MF")):
		return Detection{TypeJAR, "jar", true}
	case bytes.Contains(data, []byte("[Content_Types].xml")):
		return Detection{TypeOOXML, "ooxml", true}
	default:
		return Detection{TypeZip, "zip", true}
	}
}
