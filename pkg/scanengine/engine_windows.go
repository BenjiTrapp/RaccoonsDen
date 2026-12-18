//go:build windows

package scanengine

// The Windows half: loading the engine and driving its full C API.
//
// THE ABI, as read out of the binary rather than guessed. Every export in this
// family is a small thunk, and the thunk's machine code states its arguments:
// which of rcx/rdx/r8 it dereferences as an out-parameter, how many words it
// writes, and how many parameters it forwards to the real implementation. The
// table below is what that reading produced. "in" is a caller-owned input, "out"
// is a caller-provided pointer the engine writes through, and "*out" (as opposed
// to "out") means the engine WRITES A POINTER the caller then reads — those are
// the ones that must be declared as a typed *T so the only uintptr→Pointer
// conversion happens inside the Call expression (the pattern `go vet` permits;
// two other versions of it were rejected).
//
//	dfi_init                 (void* logger, const char* cfg, u32 cfgLen) -> code
//	dfi_cleanup              () -> code
//	dfi_init_scan_arguments  (void** args) -> code
//	dfi_delete_scan_arguments(void*  args) -> code
//	dfi_scan                 (const u8* data, u32 len, void* user,
//	                          cb preErr, cb preDone, cb onDone, cb onErr,
//	                          DFIScanArguments* args) -> code
//	dfi_get_score            (info, double* out) -> code
//	dfi_get_verdict          (info, u32* out) -> code
//	dfi_get_depth            (info, u32* out) -> code
//	dfi_get_file_type        (info, u32* out) -> code
//	dfi_get_final_file_type  (info, u32* out) -> code   [same thunk as get_file_type]
//	dfi_is_archive           (info, u8* out) -> code
//	dfi_get_features         (info, u32* count, const void** *out) -> code
//	dfi_get_file_data        (info, u32* len,   const void** *out) -> code
//	dfi_get_indicators       (info, u32* count, const char** *out) -> code
//	dfi_get_macro_content    (info, u32* count, const char** *out) -> code
//	dfi_get_path_in_archive  (info, u32* len,   const char** *out) -> code
//	dfi_get_sha1             (info, u8 out[20]) -> code
//	dfi_get_sha256           (info, u8 out[32]) -> code
//	dfi_get_api_version      (const char** *out) -> code
//	dfi_get_version          (const char** *ver, const char** *hash) -> code
//	dfi_get_max_features_count(u32* out) -> code        [no info handle: engine-global]
//	dfi_get_telemetry        (char* buf, u32 len) -> code
//	dfi_validate_config      (const char* cfg, u32 len) -> code
//	dfi_set_scan_archives    (args, u8 flag) -> code
//	dfi_set_scan_everything  (args, u8 flag) -> code
//	dfi_set_max_scan_depth   (args, u32 depth) -> code
//	dfi_set_stop_scan_threshold(args, u32 t) -> code
//	dfi_set_max_archive_entry_size(args, u64 bytes) -> code
//	dfi_set_features         (args, u32 count, const void* data) -> code
//	dfi_set_indicators       (args, u32 count, const char* data) -> code
//	dfi_set_macro_content    (args, u32 count, const char* data) -> code
//	dfi_set_custom_yara_rules(const char* rules, u32 len) -> code
//	dfi_reset_custom_yara_rules() -> code
//
// The DFIScanArguments struct the setters write into is 0x50 bytes and was read
// from dfi_init_scan_arguments, which initialises every field:
//
//	+0x00 u8   scan_archives           default 1
//	+0x04 u32  stop_scan_threshold     default 3
//	+0x08 u32  max_scan_depth          default 2
//	+0x10 u64  max_archive_entry_size  default 0x6400000 (100 MiB)
//	+0x18 u8   scan_everything         default 0
//	+0x20 ptr  features        +0x28 u32 features_count
//	+0x30 ptr  indicators      +0x38 u32 indicators_count
//	+0x40 ptr  macro_content   +0x48 u32 macro_content_count
//
// The defaults matter and are why Options uses pointers: a caller who does not
// touch a field leaves the engine's own default in place, and the ONLY way to
// have that is to not call the setter at all.
//
// TWO SHAPES WORTH CALLING OUT because they are not the obvious ones:
//
//   - dfi_get_telemetry takes a caller buffer AND its size, and returns
//     CodeInvalidArgument when the buffer is too small — it does NOT allocate or
//     report a required size, so Telemetry() grows a buffer and retries.
//   - dfi_get_file_type and dfi_get_final_file_type are the SAME thunk in this
//     build (both exports point at one implementation), so they always agree.
//     They are both exposed because a future engine may separate them; the fact
//     that they cannot differ here is recorded rather than silently collapsed.

import (
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// engineAPI holds the loaded module and the procs this package calls.
type engineAPI struct {
	dll *windows.DLL

	init       *windows.Proc
	cleanup    *windows.Proc
	initArgs   *windows.Proc
	deleteArgs *windows.Proc
	scan       *windows.Proc

	getScore       *windows.Proc
	getVerdict     *windows.Proc
	getDepth       *windows.Proc
	getFileType    *windows.Proc
	getFinalType   *windows.Proc
	isArchive      *windows.Proc
	getFeatures    *windows.Proc
	getFileData    *windows.Proc
	getIndicators  *windows.Proc
	getMacro       *windows.Proc
	getPathArchive *windows.Proc
	getSHA1        *windows.Proc
	getSHA256      *windows.Proc
	getAPIVersion  *windows.Proc
	getVersion     *windows.Proc
	maxFeatures    *windows.Proc
	getTelemetry   *windows.Proc
	validateConfig *windows.Proc

	setScanArchives *windows.Proc
	setScanAll      *windows.Proc
	setMaxDepth     *windows.Proc
	setStopThresh   *windows.Proc
	setMaxEntry     *windows.Proc
	setFeatures     *windows.Proc
	setIndicators   *windows.Proc
	setMacro        *windows.Proc
	setYARA         *windows.Proc
	resetYARA       *windows.Proc
}

// Engine is one loaded scan engine. Open it once per process: the engine's
// init/cleanup state is process-global inside the module, so a second Open of
// the same module shares it rather than giving you a second engine.
type Engine struct {
	api *engineAPI

	// The engine's own identification, captured at Open so a measurement is
	// attributable without the caller having to remember which DLL it handed in.
	apiVersion string
	version    string
	hash       string
	path       string

	// initConfig records WHICH configuration the engine accepted. A harness that
	// silently fell back to a different one would make two runs incomparable
	// without saying so, so the label is kept and reported.
	initConfig string
}

// Config is one candidate configuration for dfi_init, or an explicit one. Data
// is handed to the engine verbatim; its format is undocumented, which is why
// Open probes rather than asserting a shape.
//
// (Config, DefaultConfigs and EngineInfo live in the portable file so callers on
// every host can name them; only Windows fills them in.)

// *Engine must satisfy Scanner, which is what cmd/scanengine drives.
var _ Scanner = (*Engine)(nil)

// Open loads the engine at path and initialises it with the first configuration
// in DefaultConfigs the engine accepts. The accepted label is on the returned
// Engine; a caller that needs a specific configuration should use
// OpenWithConfig.
func Open(path string) (*Engine, error) { return OpenWithConfig(path, nil) }

// OpenWithConfig is Open with an explicit configuration. Passing an empty slice
// falls back to the DefaultConfigs probe.
func OpenWithConfig(path string, cfg *Config) (*Engine, error) {
	api, err := loadAPI(path)
	if err != nil {
		return nil, err
	}
	e := &Engine{api: api, path: path}

	cands := DefaultConfigs
	if cfg != nil {
		cands = []Config{*cfg}
	}

	var last string
	for _, c := range cands {
		var ptr uintptr
		if len(c.Data) > 0 {
			ptr = uintptr(unsafe.Pointer(&c.Data[0]))
		}
		r, _, _ := api.init.Call(0, ptr, uintptr(len(c.Data)))
		if int32(r) == 0 {
			e.initConfig = c.Label + " (accepted)"
			goto initialised
		}
		last = fmt.Sprintf("%s rejected (%s)", c.Label, DFIErrorCode(int32(r)))
	}
	// Nothing worked. The engine's initialised flag is set on the first attempt
	// regardless of the result (dfi_init sets it before it looks at the code), so
	// the module is left in a half-open state; release it rather than pretend.
	e.initConfig = last
	api.dll.Release()
	return nil, fmt.Errorf("scanengine: the engine refused every initialisation configuration tried; last: %s", last)

initialised:
	e.readIdentity()
	runtime.SetFinalizer(e, func(x *Engine) { x.Close() })
	return e, nil
}

// readIdentity asks the engine what it is. These are the engine's OWN strings,
// not anything this package was told, which is what makes a run attributable.
func (e *Engine) readIdentity() {
	if e.api.getAPIVersion != nil {
		var p *byte
		if r, _, _ := e.api.getAPIVersion.Call(uintptr(unsafe.Pointer(&p))); int32(r) == 0 && p != nil {
			e.apiVersion = windows.BytePtrToString(p)
		}
	}
	if e.api.getVersion != nil {
		var vp, hp *byte
		if r, _, _ := e.api.getVersion.Call(uintptr(unsafe.Pointer(&vp)),
			uintptr(unsafe.Pointer(&hp))); int32(r) == 0 {
			if vp != nil {
				e.version = windows.BytePtrToString(vp)
			}
			if hp != nil {
				e.hash = windows.BytePtrToString(hp)
			}
		}
	}
}

// loadAPI resolves every export. The five that cmd/aiscore proved are required;
// the rest are optional, because a different engine version may not carry them
// and a missing getter should degrade to "no value", not fail the load.
func loadAPI(path string) (*engineAPI, error) {
	dll, err := windows.LoadDLL(path)
	if err != nil {
		return nil, fmt.Errorf("scanengine: load %s: %w", path, err)
	}
	a := &engineAPI{dll: dll}
	var first error
	req := func(name string) *windows.Proc {
		p, e := dll.FindProc(name)
		if e != nil && first == nil {
			first = fmt.Errorf("scanengine: the engine has no %s export: %w", name, e)
		}
		return p
	}
	opt := func(name string) *windows.Proc { p, _ := dll.FindProc(name); return p }

	a.init = req("dfi_init")
	a.cleanup = req("dfi_cleanup")
	a.initArgs = req("dfi_init_scan_arguments")
	a.deleteArgs = req("dfi_delete_scan_arguments")
	a.scan = req("dfi_scan")
	a.getScore = req("dfi_get_score")
	a.getVerdict = req("dfi_get_verdict")
	if first != nil {
		dll.Release()
		return nil, first
	}

	a.getDepth = opt("dfi_get_depth")
	a.getFileType = opt("dfi_get_file_type")
	a.getFinalType = opt("dfi_get_final_file_type")
	a.isArchive = opt("dfi_is_archive")
	a.getFeatures = opt("dfi_get_features")
	a.getFileData = opt("dfi_get_file_data")
	a.getIndicators = opt("dfi_get_indicators")
	a.getMacro = opt("dfi_get_macro_content")
	a.getPathArchive = opt("dfi_get_path_in_archive")
	a.getSHA1 = opt("dfi_get_sha1")
	a.getSHA256 = opt("dfi_get_sha256")
	a.getAPIVersion = opt("dfi_get_api_version")
	a.getVersion = opt("dfi_get_version")
	a.maxFeatures = opt("dfi_get_max_features_count")
	a.getTelemetry = opt("dfi_get_telemetry")
	a.validateConfig = opt("dfi_validate_config")

	a.setScanArchives = opt("dfi_set_scan_archives")
	a.setScanAll = opt("dfi_set_scan_everything")
	a.setMaxDepth = opt("dfi_set_max_scan_depth")
	a.setStopThresh = opt("dfi_set_stop_scan_threshold")
	a.setMaxEntry = opt("dfi_set_max_archive_entry_size")
	a.setFeatures = opt("dfi_set_features")
	a.setIndicators = opt("dfi_set_indicators")
	a.setMacro = opt("dfi_set_macro_content")
	a.setYARA = opt("dfi_set_custom_yara_rules")
	a.resetYARA = opt("dfi_reset_custom_yara_rules")
	return a, nil
}

// EngineInfo is the engine's self-description plus the configuration that was
// accepted. It names no product: everything here came from the engine.

func (e *Engine) Info() EngineInfo {
	return EngineInfo{Source: "dll", Path: e.path, APIVersion: e.apiVersion, Version: e.version,
		Hash: e.hash, InitConfig: e.initConfig}
}

// Close runs the engine's cleanup and releases the module. Safe to call twice.
func (e *Engine) Close() error {
	if e == nil || e.api == nil {
		return nil
	}
	runtime.SetFinalizer(e, nil)
	e.api.cleanup.Call()
	e.api.dll.Release()
	e.api = nil
	return nil
}

// MaxFeatures returns the engine's maximum feature-vector length. It is an
// engine-global, not a per-scan value.
func (e *Engine) MaxFeatures() (uint32, error) {
	if e.api.maxFeatures == nil {
		return 0, fmt.Errorf("scanengine: the engine has no dfi_get_max_features_count export")
	}
	var n uint32
	if r, _, _ := e.api.maxFeatures.Call(uintptr(unsafe.Pointer(&n))); int32(r) != 0 {
		return 0, codeErr("dfi_get_max_features_count", r)
	}
	return n, nil
}

// ValidateConfig asks the engine whether a configuration is acceptable, without
// initialising. An empty config cannot be validated (the engine rejects a zero
// length outright), so a caller validating an empty config gets an error, not a
// silent success.
func (e *Engine) ValidateConfig(cfg []byte) (bool, error) {
	if e.api.validateConfig == nil {
		return false, fmt.Errorf("scanengine: the engine has no dfi_validate_config export")
	}
	if len(cfg) == 0 {
		return false, fmt.Errorf("scanengine: an empty configuration cannot be validated")
	}
	r, _, _ := e.api.validateConfig.Call(uintptr(unsafe.Pointer(&cfg[0])), uintptr(uint32(len(cfg))))
	runtime.KeepAlive(cfg)
	switch DFIErrorCode(int32(r)) {
	case CodeOK:
		return true, nil
	case CodeInvalidArgument:
		return false, nil
	default:
		return false, codeErr("dfi_validate_config", r)
	}
}

// SetCustomYARARules hands the engine a block of YARA source to run alongside
// its own rules, for this process until ResetCustomYARARules is called. The
// engine compiles it on this call, so a compile failure surfaces here.
func (e *Engine) SetCustomYARARules(rules []byte) error {
	if e.api.setYARA == nil {
		return fmt.Errorf("scanengine: the engine has no dfi_set_custom_yara_rules export")
	}
	if len(rules) == 0 {
		return fmt.Errorf("scanengine: empty YARA source")
	}
	r, _, _ := e.api.setYARA.Call(uintptr(unsafe.Pointer(&rules[0])), uintptr(uint32(len(rules))))
	runtime.KeepAlive(rules)
	if int32(r) != 0 {
		return codeErr("dfi_set_custom_yara_rules", r)
	}
	return nil
}

// ResetCustomYARARules drops any rules installed by SetCustomYARARules.
func (e *Engine) ResetCustomYARARules() error {
	if e.api.resetYARA == nil {
		return fmt.Errorf("scanengine: the engine has no dfi_reset_custom_yara_rules export")
	}
	if r, _, _ := e.api.resetYARA.Call(); int32(r) != 0 {
		return codeErr("dfi_reset_custom_yara_rules", r)
	}
	return nil
}

// Telemetry reads the engine's own telemetry buffer. The engine takes a caller
// buffer and reports only "too small", never a required size, so this grows the
// buffer and retries. The returned text is the engine's, trimmed at the first
// NUL.
func (e *Engine) Telemetry() (string, error) {
	if e.api.getTelemetry == nil {
		return "", fmt.Errorf("scanengine: the engine has no dfi_get_telemetry export")
	}
	for _, size := range []int{1 << 12, 1 << 16, 1 << 20, 1 << 24} {
		buf := make([]byte, size)
		r, _, _ := e.api.getTelemetry.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(uint32(len(buf))))
		runtime.KeepAlive(buf)
		if DFIErrorCode(int32(r)) == CodeInvalidArgument {
			continue // buffer too small; try the next size
		}
		if int32(r) != 0 {
			return "", codeErr("dfi_get_telemetry", r)
		}
		for i, b := range buf {
			if b == 0 {
				return string(buf[:i]), nil
			}
		}
		return string(buf), nil
	}
	return "", fmt.Errorf("scanengine: telemetry did not fit in 16 MiB")
}

// --- the callback problem ---------------------------------------------------
//
// The engine reports a scan through four callbacks, and a scan's results are
// only readable INSIDE the completion callback, from the opaque info handle it
// is handed. Go hands the engine function pointers through windows.NewCallback,
// whose slots are a process-global, one-shot, non-releasable resource. So the
// four callbacks are built ONCE for the process and every scan reuses them.
//
// The callbacks get a user pointer and the info handle, and nothing that
// identifies the engine. Rather than rely on the user pointer being forwarded
// (aiscore passed 0 and never tested it), scans are SERIALISED process-wide and
// the callback reads the one active scan. That is a real limit, stated rather
// than hidden: this package scans one buffer at a time across all engines in the
// process. For a scan tool that is not a limitation; for a server it is the knob
// to revisit if the engine is ever shown to be re-entrant.

type scanState struct {
	engine  *Engine
	res     Result
	done    bool
	err     DFIErrorCode
	capture bool
}

var (
	scanMu         sync.Mutex // held for the duration of one dfi_scan
	active         *scanState
	cbOnce         sync.Once
	cbPreErr       uintptr
	cbPreDone      uintptr
	cbOnDone       uintptr
	cbOnErr        uintptr
	callbackFailed error
)

func initCallbacks() {
	defer func() {
		if r := recover(); r != nil {
			// windows.NewCallback panics when the slot pool is exhausted. Record
			// it so Scan can refuse honestly instead of crashing the process.
			callbackFailed = fmt.Errorf("scanengine: cannot create scan callbacks: %v", r)
		}
	}()
	cbPreErr = windows.NewCallback(func(_, _ uintptr) uintptr { return 0 })
	cbPreDone = windows.NewCallback(func(_, _ uintptr) uintptr { return 0 })
	cbOnDone = windows.NewCallback(func(_, info uintptr) uintptr {
		st := active
		if st == nil {
			return 0
		}
		st.fill(info)
		return 0
	})
	cbOnErr = windows.NewCallback(func(_, code uintptr) uintptr {
		if st := active; st != nil {
			st.err = DFIErrorCode(int32(code))
		}
		return 0
	})
}

// fill reads every result field the engine exposes for this scan. It runs inside
// the engine's completion callback, which is the only place the info handle is
// valid — the getters all dereference it, so calling them after dfi_scan returns
// would read a freed object.
func (st *scanState) fill(info uintptr) {
	st.done = true
	e := st.engine
	r := &st.res

	// score
	{
		var score float64
		if r2, _, _ := e.api.getScore.Call(info, uintptr(unsafe.Pointer(&score))); int32(r2) == 0 {
			r.Score = score
		}
	}
	// verdict
	{
		var v uint32
		if r2, _, _ := e.api.getVerdict.Call(info, uintptr(unsafe.Pointer(&v))); int32(r2) == 0 {
			r.VerdictRaw = v
			r.Verdict = Verdict(v)
		}
	}
	if e.api.getDepth != nil {
		var d uint32
		if r2, _, _ := e.api.getDepth.Call(info, uintptr(unsafe.Pointer(&d))); int32(r2) == 0 {
			r.Depth = d
		}
	}
	if e.api.getFileType != nil {
		var t uint32
		if r2, _, _ := e.api.getFileType.Call(info, uintptr(unsafe.Pointer(&t))); int32(r2) == 0 {
			r.FileType = t
		}
	}
	if e.api.getFinalType != nil {
		var t uint32
		if r2, _, _ := e.api.getFinalType.Call(info, uintptr(unsafe.Pointer(&t))); int32(r2) == 0 {
			r.FinalFileType = t
		}
	}
	if e.api.isArchive != nil {
		var b byte
		if r2, _, _ := e.api.isArchive.Call(info, uintptr(unsafe.Pointer(&b))); int32(r2) == 0 {
			r.IsArchive = b != 0
		}
	}
	if e.api.getFeatures != nil {
		var count uint32
		var data unsafe.Pointer
		if r2, _, _ := e.api.getFeatures.Call(info, uintptr(unsafe.Pointer(&count)),
			uintptr(unsafe.Pointer(&data))); int32(r2) == 0 {
			r.FeatureCount = count
			r.Features = rawBytes(data, count)
		}
	}
	if e.api.getIndicators != nil {
		var count uint32
		var p *byte
		if r2, _, _ := e.api.getIndicators.Call(info, uintptr(unsafe.Pointer(&count)),
			uintptr(unsafe.Pointer(&p))); int32(r2) == 0 {
			r.Indicators = string(rawBytes(unsafe.Pointer(p), count))
		}
	}
	if e.api.getMacro != nil {
		var count uint32
		var p *byte
		if r2, _, _ := e.api.getMacro.Call(info, uintptr(unsafe.Pointer(&count)),
			uintptr(unsafe.Pointer(&p))); int32(r2) == 0 {
			r.MacroContent = string(rawBytes(unsafe.Pointer(p), count))
		}
	}
	if e.api.getPathArchive != nil {
		var n uint32
		var p *byte
		if r2, _, _ := e.api.getPathArchive.Call(info, uintptr(unsafe.Pointer(&n)),
			uintptr(unsafe.Pointer(&p))); int32(r2) == 0 {
			r.PathInArchive = string(rawBytes(unsafe.Pointer(p), n))
		}
	}
	if e.api.getSHA1 != nil {
		var out [20]byte
		if r2, _, _ := e.api.getSHA1.Call(info, uintptr(unsafe.Pointer(&out[0]))); int32(r2) == 0 {
			r.SHA1 = hex.EncodeToString(out[:])
		}
	}
	if e.api.getSHA256 != nil {
		var out [32]byte
		if r2, _, _ := e.api.getSHA256.Call(info, uintptr(unsafe.Pointer(&out[0]))); int32(r2) == 0 {
			r.SHA256 = hex.EncodeToString(out[:])
		}
	}
	if e.api.getFileData != nil {
		var size uint32
		var data unsafe.Pointer
		if r2, _, _ := e.api.getFileData.Call(info, uintptr(unsafe.Pointer(&size)),
			uintptr(unsafe.Pointer(&data))); int32(r2) == 0 {
			r.FileSize = size
			if st.capture {
				r.FileData = rawBytes(data, size)
			}
		}
	}
}

// rawBytes copies n bytes from a pointer the engine owns. It is the one place
// where a length the engine reported is turned into a Go slice, and it refuses
// when either side is empty so a NULL pointer is never sliced.
func rawBytes(p unsafe.Pointer, n uint32) []byte {
	if p == nil || n == 0 {
		return nil
	}
	src := unsafe.Slice((*byte)(p), n)
	out := make([]byte, n)
	copy(out, src)
	return out
}

// Scan runs one buffer through the engine and returns everything it reports.
//
// The buffer is handed to the engine DIRECTLY, so it must stay put for the
// duration of the call; runtime.KeepAlive at the end is the guarantee, not a
// no-op helper (a draft of cmd/aiscore's equivalent had exactly that bug). A
// file larger than 4 GiB cannot be scanned in one call — the engine's size
// argument is 32-bit — and is refused rather than truncated.
func (e *Engine) Scan(data []byte, opts Options) (Result, error) {
	if e.api == nil {
		return Result{}, fmt.Errorf("scanengine: engine is closed")
	}
	if uint64(len(data)) > 0xFFFFFFFF {
		return Result{}, fmt.Errorf("scanengine: %d bytes exceeds the engine's 32-bit scan size", len(data))
	}

	scanMu.Lock()
	defer scanMu.Unlock()
	cbOnce.Do(initCallbacks)
	if callbackFailed != nil {
		return Result{}, callbackFailed
	}

	var args uintptr
	if r, _, _ := e.api.initArgs.Call(uintptr(unsafe.Pointer(&args))); int32(r) != 0 {
		return Result{}, codeErr("dfi_init_scan_arguments", r)
	}
	// BY VALUE, not by address: init takes DFIScanArguments** and writes the
	// pointer, delete takes DFIScanArguments* and frees it. Handing &args to both
	// made cmd/aiscore's first version free a pointer-to-a-pointer and die with
	// STATUS_HEAP_CORRUPTION (0xC0000374). Same rule here.
	defer e.api.deleteArgs.Call(args)

	pinned, err := e.applyOptions(args, opts)
	if err != nil {
		return Result{}, err
	}

	st := &scanState{engine: e, capture: opts.CaptureFileData}
	st.res.Bytes = len(data)
	active = st
	defer func() { active = nil }()

	var ptr uintptr
	if len(data) > 0 {
		ptr = uintptr(unsafe.Pointer(&data[0]))
	}
	r, _, _ := e.api.scan.Call(ptr, uintptr(uint32(len(data))), 0,
		cbPreErr, cbPreDone, cbOnDone, cbOnErr, args)

	// Everything the engine can read through until the scan returns must stay
	// reachable, because the engine holds raw pointers the Go GC cannot see:
	//   data   — the bytes being scanned;
	//   opts   — the caller's Features backing array, whose pointer went into the
	//            argument struct;
	//   pinned — the indicator / macro byte slices applyOptions allocated, whose
	//            pointers likewise live in the argument struct until dfi_scan
	//            reads them ([]byte(s) allocates a fresh array reachable from
	//            nothing else, so no other KeepAlive covers it).
	runtime.KeepAlive(data)
	runtime.KeepAlive(opts)
	runtime.KeepAlive(pinned)

	res := st.res
	res.ScanResult = DFIErrorCode(int32(r))
	res.ScanErrCode = st.err
	if int32(r) != 0 {
		return res, codeErr("dfi_scan", r)
	}
	if !st.done {
		// A scan that ran but produced no completion callback is NOT a benign
		// verdict, and reporting score 0.0 would say it was.
		return res, fmt.Errorf("scanengine: scan completed with no result callback (scan result %s)", st.err)
	}
	return res, nil
}

// applyOptions writes only the fields the caller set, so an unset field keeps
// the engine's own default from dfi_init_scan_arguments.
//
// It returns every slice whose pointer it handed the engine, because the
// engine STORES those pointers in the argument struct and reads them during
// dfi_scan. The caller must keep them alive until the scan returns; a slice
// allocated here ([ ]byte(s), o.Features) is reachable from nothing else.
func (e *Engine) applyOptions(args uintptr, o Options) ([][]byte, error) {
	var pinned [][]byte
	call := func(p *windows.Proc, name string, a ...uintptr) error {
		if p == nil {
			return fmt.Errorf("scanengine: the engine has no %s export", name)
		}
		r, _, _ := p.Call(a...)
		if int32(r) != 0 {
			return codeErr(name, r)
		}
		return nil
	}
	if o.ScanArchives != nil {
		if err := call(e.api.setScanArchives, "dfi_set_scan_archives", args, boolUintptr(*o.ScanArchives)); err != nil {
			return pinned, err
		}
	}
	if o.ScanEverything != nil {
		if err := call(e.api.setScanAll, "dfi_set_scan_everything", args, boolUintptr(*o.ScanEverything)); err != nil {
			return pinned, err
		}
	}
	if o.MaxScanDepth != nil {
		if err := call(e.api.setMaxDepth, "dfi_set_max_scan_depth", args, uintptr(*o.MaxScanDepth)); err != nil {
			return pinned, err
		}
	}
	if o.StopScanThreshold != nil {
		if err := call(e.api.setStopThresh, "dfi_set_stop_scan_threshold", args, uintptr(*o.StopScanThreshold)); err != nil {
			return pinned, err
		}
	}
	if o.MaxArchiveEntrySize != nil {
		if err := call(e.api.setMaxEntry, "dfi_set_max_archive_entry_size", args, uintptr(*o.MaxArchiveEntrySize)); err != nil {
			return pinned, err
		}
	}
	if len(o.Features) > 0 {
		count := o.FeatureCount
		if count == 0 {
			count = uint32(len(o.Features))
		}
		pinned = append(pinned, o.Features)
		if err := call(e.api.setFeatures, "dfi_set_features", args, uintptr(count),
			uintptr(unsafe.Pointer(&o.Features[0]))); err != nil {
			return pinned, err
		}
	}
	if o.Indicators != "" {
		b := []byte(o.Indicators)
		pinned = append(pinned, b)
		if err := call(e.api.setIndicators, "dfi_set_indicators", args, uintptr(uint32(len(b))),
			uintptr(unsafe.Pointer(&b[0]))); err != nil {
			return pinned, err
		}
	}
	if o.MacroContent != "" {
		b := []byte(o.MacroContent)
		pinned = append(pinned, b)
		if err := call(e.api.setMacro, "dfi_set_macro_content", args, uintptr(uint32(len(b))),
			uintptr(unsafe.Pointer(&b[0]))); err != nil {
			return pinned, err
		}
	}
	return pinned, nil
}

func boolUintptr(b bool) uintptr {
	if b {
		return 1
	}
	return 0
}

func codeErr(fn string, r uintptr) error {
	return fmt.Errorf("scanengine: %s returned %s (%d)", fn, DFIErrorCode(int32(r)), int32(r))
}

// ScanFile reads a file and scans it. It is the convenience a CLI wants; a
// caller scanning something it already holds should use Scan.
func (e *Engine) ScanFile(path string, opts Options) (Result, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Result{}, err
	}
	return e.Scan(raw, opts)
}
