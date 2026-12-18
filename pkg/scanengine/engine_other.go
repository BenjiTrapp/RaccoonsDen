//go:build !windows

package scanengine

// The other half exists so this package still compiles — and its callers still
// build — on the hosts this repository is developed on. It does not pretend to
// work: every entry point refuses with ErrUnsupported, and the reason is the
// same one cmd/aiscore gives. The point of an engine is a measurement, and a
// measurement that silently cannot run is worse than one that says so.

// Engine has no state off Windows. It is a real type so callers can name it and
// so the same code compiles on every host; only the behaviour differs.
type Engine struct{}

// *Engine must satisfy Scanner on this host too, so cmd/scanengine builds here.
var _ Scanner = (*Engine)(nil)

// Config and EngineInfo are platform-independent shapes; only Windows fills
// them, but they are declared by the portable file via Open's and Info's
// signatures, so nothing extra is needed here.

// Open always fails off Windows.
func Open(path string) (*Engine, error) { return nil, unsupported() }

// OpenWithConfig always fails off Windows.
func OpenWithConfig(path string, cfg *Config) (*Engine, error) { return nil, unsupported() }

// Info returns an empty description off Windows.
func (e *Engine) Info() EngineInfo { return EngineInfo{Source: "dll"} }

// Close is a no-op off Windows.
func (e *Engine) Close() error { return nil }

// Scan always fails off Windows.
func (e *Engine) Scan(data []byte, opts Options) (Result, error) { return Result{}, unsupported() }

// ScanFile always fails off Windows.
func (e *Engine) ScanFile(path string, opts Options) (Result, error) { return Result{}, unsupported() }

// MaxFeatures always fails off Windows.
func (e *Engine) MaxFeatures() (uint32, error) { return 0, unsupported() }

// ValidateConfig always fails off Windows.
func (e *Engine) ValidateConfig(cfg []byte) (bool, error) { return false, unsupported() }

// SetCustomYARARules always fails off Windows.
func (e *Engine) SetCustomYARARules(rules []byte) error { return unsupported() }

// ResetCustomYARARules always fails off Windows.
func (e *Engine) ResetCustomYARARules() error { return unsupported() }

// Telemetry always fails off Windows.
func (e *Engine) Telemetry() (string, error) { return "", unsupported() }
