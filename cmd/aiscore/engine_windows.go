//go:build windows

package main

// The Windows half: loading the engine and driving its C API.
//
// API SHAPE. The engine exposes a plain C interface whose v6 form takes
// callbacks — a scan is started and the results are read inside the completion
// callback from an opaque handle:
//
//	dfi_init(logger, config, config_size)
//	dfi_init_scan_arguments(&args)
//	dfi_scan(data, size, user, onPreErr, onPreDone, onDone, onErr, args)
//	   └─ in onDone: dfi_get_score(handle, &double), dfi_get_verdict(handle, &u32)
//	dfi_delete_scan_arguments(args) ; dfi_cleanup()
//
// Being plain C with callbacks is what makes this possible without MSVC or
// CMake: Go can hand out function pointers, so no C++ wrapper is needed.
//
// TWO THINGS LEARNED FROM THIS TREE'S OWN NOTES. windows.NewCallback slots are
// process-global and can never be released (see pkg/bof/peloader_windows.go),
// so the callbacks are created ONCE here and reused for every file rather than
// per scan — a loop that allocated one per file would exhaust the slots.
//
// THE CONFIG IS UNDOCUMENTED, so it is PROBED rather than guessed: candidates
// are tried in order and the one that initialised is reported in the output.
// A harness that silently fell back to a different configuration would make two
// runs incomparable without saying so.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

type engineAPI struct {
	dll *windows.DLL

	init       *windows.Proc
	cleanup    *windows.Proc
	initArgs   *windows.Proc
	deleteArgs *windows.Proc
	scan       *windows.Proc
	getScore   *windows.Proc
	getVerdict *windows.Proc
	apiVersion *windows.Proc
	version    *windows.Proc
}

func open(path string) (*engineAPI, error) {
	dll, err := windows.LoadDLL(path)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", path, err)
	}
	e := &engineAPI{dll: dll}
	must := func(name string) *windows.Proc {
		p, perr := dll.FindProc(name)
		if perr != nil && err == nil {
			err = fmt.Errorf("the engine has no %s export: %w", name, perr)
		}
		return p
	}
	opt := func(name string) *windows.Proc {
		p, _ := dll.FindProc(name)
		return p
	}
	e.init = must("dfi_init")
	e.cleanup = must("dfi_cleanup")
	e.initArgs = must("dfi_init_scan_arguments")
	e.deleteArgs = must("dfi_delete_scan_arguments")
	e.scan = must("dfi_scan")
	e.getScore = must("dfi_get_score")
	e.getVerdict = must("dfi_get_verdict")
	e.apiVersion = opt("dfi_get_api_version")
	e.version = opt("dfi_get_version")
	if err != nil {
		dll.Release()
		return nil, err
	}
	return e, nil
}

// Reading the engine's own strings went through two wrong versions before this
// one, and `go vet` caught both:
//
//	1. walking `*(*byte)(unsafe.Pointer(p + uintptr(i)))` — uintptr arithmetic
//	   outside a single expression, with no guarantee the memory stays put;
//	2. `windows.BytePtrToString((*byte)(unsafe.Pointer(p)))` — still a
//	   uintptr→Pointer conversion, which is only legal when the uintptr came
//	   from a Pointer in the SAME expression.
//
// The fix is not a cleverer conversion but a typed out-parameter: the DLL
// writes into a real *byte, and the only pointer conversion happens inside the
// Call expression, which is the pattern the rules permit.

func verdictName(v uint32) string {
	switch v {
	case 0:
		return "benign"
	case 1:
		return "suspicious"
	case 2:
		return "malware"
	default:
		return fmt.Sprintf("unknown(%d)", v)
	}
}

func measure(enginePath string, files []string) (*run, error) {
	e, err := open(enginePath)
	if err != nil {
		return nil, err
	}
	defer e.dll.Release()

	out := &run{}

	// Initialise. The config format is undocumented, so candidates are tried in
	// order and the winner is REPORTED — see the note at the top.
	type cand struct {
		label  string
		config []byte
	}
	cands := []cand{
		{"nil config", nil},
		{"empty JSON object", []byte("{}")},
		{"empty string", []byte("")},
	}
	var initOK bool
	for _, c := range cands {
		var ptr uintptr
		if len(c.config) > 0 {
			ptr = uintptr(unsafe.Pointer(&c.config[0]))
		}
		r, _, _ := e.init.Call(0, ptr, uintptr(len(c.config)))
		if int32(r) == 0 {
			out.InitConfig = c.label + " (accepted)"
			initOK = true
			break
		}
		out.InitConfig = fmt.Sprintf("%s rejected (code %d)", c.label, int32(r))
	}
	if !initOK {
		return nil, fmt.Errorf("the engine refused every init configuration tried; last: %s",
			out.InitConfig)
	}
	defer e.cleanup.Call()

	if e.apiVersion != nil {
		var p *byte
		if r, _, _ := e.apiVersion.Call(uintptr(unsafe.Pointer(&p))); int32(r) == 0 {
			out.EngineAPIVersion = windows.BytePtrToString(p)
		}
	}
	if e.version != nil {
		var vp, hp *byte
		if r, _, _ := e.version.Call(uintptr(unsafe.Pointer(&vp)),
			uintptr(unsafe.Pointer(&hp))); int32(r) == 0 {
			out.EngineVersion = windows.BytePtrToString(vp)
			out.EngineHash = windows.BytePtrToString(hp)
		}
	}

	// ONE set of callbacks for the whole run: the slots cannot be freed.
	var (
		curScore   float64
		curVerdict uint32
		curScanRes int32
		gotResult  bool
	)
	onDone := windows.NewCallback(func(user uintptr, info uintptr) uintptr {
		gotResult = true
		var score float64
		if r, _, _ := e.getScore.Call(info, uintptr(unsafe.Pointer(&score))); int32(r) == 0 {
			curScore = score
		}
		var v uint32
		if r, _, _ := e.getVerdict.Call(info, uintptr(unsafe.Pointer(&v))); int32(r) == 0 {
			curVerdict = v
		}
		return 0
	})
	onErr := windows.NewCallback(func(user uintptr, code uintptr) uintptr {
		curScanRes = int32(code)
		return 0
	})
	noop := windows.NewCallback(func(user uintptr, info uintptr) uintptr { return 0 })

	for _, path := range files {
		raw, rerr := os.ReadFile(path)
		res := result{File: path, Bytes: len(raw)}
		if rerr != nil {
			res.Err = rerr.Error()
			out.Results = append(out.Results, res)
			continue
		}
		sum := sha256.Sum256(raw)
		res.SHA256 = hex.EncodeToString(sum[:])

		var args uintptr
		if r, _, _ := e.initArgs.Call(uintptr(unsafe.Pointer(&args))); int32(r) != 0 {
			res.Err = fmt.Sprintf("init_scan_arguments failed (code %d)", int32(r))
			out.Results = append(out.Results, res)
			continue
		}

		curScore, curVerdict, curScanRes, gotResult = 0, 0, 0, false
		var dataPtr uintptr
		if len(raw) > 0 {
			dataPtr = uintptr(unsafe.Pointer(&raw[0]))
		}
		r, _, _ := e.scan.Call(dataPtr, uintptr(uint32(len(raw))), 0,
			noop, noop, onDone, onErr, args)
		// BY VALUE, not by address. init takes DFIScanArguments** and writes the
		// pointer; delete takes DFIScanArguments* and frees it. Passing &args to
		// both made the engine free a pointer-to-a-pointer, and the process died
		// with STATUS_HEAP_CORRUPTION (0xC0000374) on the first real run — the
		// kind of mistake that only shows up against the actual allocator.
		e.deleteArgs.Call(args)

		if int32(r) != 0 {
			res.Err = fmt.Sprintf("scan returned %d", int32(r))
		} else if !gotResult {
			// The distinction matters: a scan that ran but produced no callback
			// is not a benign verdict, and reporting 0.0 would say it was.
			res.Err = fmt.Sprintf("scan completed with no result callback (scan result %d)",
				curScanRes)
		}
		res.Score, res.Raw, res.ScanRes = curScore, curVerdict, curScanRes
		res.Verdict = verdictName(curVerdict)
		out.Results = append(out.Results, res)
		// The engine was handed a pointer INTO raw; keep it reachable until the
		// scan has returned. runtime.KeepAlive, not a no-op helper that merely
		// looks like one — the first draft had `func keepAlive(b []byte) { _ = b }`,
		// which guarantees nothing at all.
		runtime.KeepAlive(raw)
	}
	return out, nil
}
