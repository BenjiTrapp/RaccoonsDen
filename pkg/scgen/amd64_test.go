package scgen

// Known-answer tests for the x86-64 encoder and the linux/amd64 payload.
//
// The expected bytes come from an assembler, not from the same field tables the
// encoder was written from:
//
//	$ zig cc -target x86_64-linux-gnu -c -o lin64.o lin64.s
//
// and the complete 64-byte .text for the command "id" is asserted below.
//
// x86-64 makes a mistake possible that AArch64 does not: the instructions are
// variable-length, so the string table's position depends on every encoding
// before it, and a RIP-relative displacement is measured from the END of its
// own instruction. The resolve-back test is the one that catches an off-by-a-few.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

func TestAMD64EncoderMatchesAssembler(t *testing.T) {
	cases := []struct {
		asm  string
		got  []byte
		want string
	}{
		{"lea rdi, [rip+0x2b]", leaRIP(regRDI, 0x2b), "488d3d2b000000"},
		{"lea rsi, [rip+0x2c]", leaRIP(regRSI, 0x2c), "488d352c000000"},
		{"lea rdx, [rip+0x28]", leaRIP(regRDX, 0x28), "488d1528000000"},
		{"push 0", pushImm8(0), "6a00"},
		{"push rdx", pushReg(regRDX), "52"},
		{"push rsi", pushReg(regRSI), "56"},
		{"push rdi", pushReg(regRDI), "57"},
		{"mov rsi, rsp", movRegReg64(regRSI, regRSP), "4889e6"},
		{"xor edx, edx", xorRegReg32(regRDX, regRDX), "31d2"},
		{"mov eax, 59", movImm32(regRAX, 59), "b83b000000"},
		{"mov edi, 1", movImm32(regRDI, 1), "bf01000000"},
		{"mov eax, 60", movImm32(regRAX, 60), "b83c000000"},
		{"syscall", syscallIns(), "0f05"},
	}
	for _, c := range cases {
		if got := hex.EncodeToString(c.got); got != c.want {
			t.Errorf("%-22s encoder gives %s, the assembler gives %s", c.asm, got, c.want)
		}
	}
}

func TestLinuxAMD64ExecMatchesAssembledReference(t *testing.T) {
	const wantHex = "488d3d2b000000488d352c000000488d15280000006a005256574889e631d2" +
		"b83b0000000f05bf01000000b83c0000000f052f62696e2f7368002d6300696400"
	want, err := hex.DecodeString(wantHex)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Generate(Spec{OS: "linux", Arch: "amd64", Payload: PayloadExec, Command: "id"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(res.Code, want) {
		t.Errorf("payload differs from the assembled reference\n got  %x\n want %x", res.Code, want)
		for i := 0; i < len(want) && i < len(res.Code); i++ {
			if res.Code[i] != want[i] {
				t.Errorf("first difference at offset %d: got %02x, want %02x", i, res.Code[i], want[i])
				break
			}
		}
		if len(res.Code) != len(want) {
			t.Errorf("length %d, want %d", len(res.Code), len(want))
		}
	}
}

// THE TEST THAT MATTERS FOR A VARIABLE-LENGTH ISA: decode each LEA's
// displacement, add it to the address of the following instruction, and check
// that the result is the string it claims to point at. An off-by-a-few in the
// layout arithmetic produces a payload that executes a string, and nothing else
// here would notice.
func TestRIPDisplacementsResolveToTheirStrings(t *testing.T) {
	for _, cmd := range []string{"a", "id", "echo " + strings.Repeat("x", 300)} {
		res, err := Generate(Spec{OS: "linux", Arch: "amd64", Command: cmd})
		if err != nil {
			t.Fatal(err)
		}
		// The three LEAs are the first three instructions, seven bytes each.
		want := []string{"/bin/sh", "-c", cmd}
		for i := 0; i < 3; i++ {
			at := i * 7
			ins := res.Code[at : at+7]
			if ins[0] != 0x48 || ins[1] != 0x8D {
				t.Fatalf("cmd %q: instruction %d is not a REX.W LEA: % x", cmd, i, ins)
			}
			// mod=00, rm=101 means RIP-relative; anything else is a different
			// addressing mode and the displacement would not mean this.
			if ins[2]&0xC7 != 0x05 {
				t.Fatalf("cmd %q: LEA %d is not RIP-relative (modrm %02x)", cmd, i, ins[2])
			}
			disp := int32(binary.LittleEndian.Uint32(ins[3:7]))
			target := at + 7 + int(disp) // RIP = end of this instruction
			if target < 0 || target >= len(res.Code) {
				t.Fatalf("cmd %q: LEA %d resolves to %d, outside a %d-byte payload",
					cmd, i, target, len(res.Code))
			}
			s := res.Code[target:]
			if n := bytes.IndexByte(s, 0); n >= 0 {
				s = s[:n]
			}
			if string(s) != want[i] {
				t.Errorf("cmd %q: LEA %d points at %q, want %q", cmd, i, s, want[i])
			}
		}
	}
}

// The three Linux/Darwin stubs must not be confusable: a payload built for one
// ABI and run on another traps into whatever syscall happens to share the
// number. This asserts the three differ, which is the cheapest possible guard
// against a copy-paste that changed only the comment.
func TestTheThreeExecStubsAreDistinct(t *testing.T) {
	seen := map[string]string{}
	for _, tgt := range []struct{ os, arch string }{
		{"darwin", "arm64"}, {"linux", "arm64"}, {"linux", "amd64"},
	} {
		res, err := Generate(Spec{OS: tgt.os, Arch: tgt.arch, Command: "id"})
		if err != nil {
			t.Fatal(err)
		}
		key := hex.EncodeToString(res.Code)
		if other, dup := seen[key]; dup {
			t.Errorf("%s/%s produces byte-identical output to %s, which cannot be right",
				tgt.os, tgt.arch, other)
		}
		seen[key] = tgt.os + "/" + tgt.arch
	}
	if len(seen) != 3 {
		t.Errorf("expected 3 distinct payloads, got %d", len(seen))
	}
}
