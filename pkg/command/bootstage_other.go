//go:build !linux || nocap_bof

package command

import "fmt"

// ESP bootloader staging is an EFI/Linux primitive. On every other OS — and in a
// build without the `bof` capability, whose transfer-once cache stages the
// payload — the three sub-ops fail honestly rather than pretending partial
// support.

func bootstageStatus(args []string) (string, error) {
	return "", fmt.Errorf("bootstage: ESP bootloader staging needs Linux/UEFI and the `bof` capability (payload staging)")
}

func bootstageDeploy(args []string) (string, error) {
	return "", fmt.Errorf("bootstage: ESP bootloader staging needs Linux/UEFI and the `bof` capability (payload staging)")
}

func bootstageRestore(args []string) (string, error) {
	return "", fmt.Errorf("bootstage: ESP bootloader staging needs Linux/UEFI and the `bof` capability (payload staging)")
}
