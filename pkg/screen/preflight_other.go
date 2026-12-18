//go:build !darwin

package screen

// Preflight is a no-op on platforms without a TCC-style capture gate. Windows
// (GDI BitBlt) and the no-display stub have no per-app screen-capture consent to
// probe, so a stream either works or fails per-frame the same way it always has.
func Preflight() (bool, string) { return true, "" }
