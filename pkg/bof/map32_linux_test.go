//go:build linux

package bof

// The linux-only half of the low-mapping guards: absAddrError lives in
// loader_linux.go, so this cannot compile anywhere else. The source checks that
// do not need the symbol stay in map32_test.go and run on every platform.

import (
	"strings"
	"testing"
)

// The error an operator sees when the low mapping was not available has to name
// the cause and the way out. The bare number cost hours.
func TestTheAbsoluteAddressErrorExplainsItself(t *testing.T) {
	err := absAddrError("R_X86_64_32", 0x4071ef5000)
	msg := err.Error()
	for _, want := range []string{
		// what failed, concretely
		"0x4071ef5000",
		"absolute 32-bit address",
		// why: the object is fine, the placement was wrong
		"small/medium code model",
		"low 4 GiB",
		// what was attempted
		"MAP_32BIT",
		// the two ways out
		"-mcmodel=large",
		"honours MAP_32BIT",
		// and the measured trap, so nobody repeats the hour I lost to it
		"qemu-user does",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("the error does not mention %q:\n%s", want, msg)
		}
	}
	// It must not be a bare number any more.
	if strings.Contains(msg, "overflow: ") {
		t.Error("the error is still the old bare-number form")
	}
}
