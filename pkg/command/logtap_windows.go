//go:build windows && !nocap_tap

package command

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"internal/sync-mesh/pkg/logger"
)

// Windows ETW real-time collector — pure Go, cgo-free, via lazily-bound DLLs
// (advapi32 for the controller/session APIs), following the NewLazyDLL /
// NewCallback pattern used elsewhere (pkg/bof/loader_windows.go). It stands up a
// real-time trace session, enables one or more providers, and consumes events
// through an EventRecordCallback, emitting one JSON object per event.
//
// STATUS: compile-verified only. There is no Windows host in this environment to
// detonate against (see the E2E log), so the struct layouts and call sequence are
// checked by `GOOS=windows go build` and code review, NOT by a live trace. That,
// plus the property-decode and privilege caveats, is stated in logtapPlatformGaps.
//
// We decode the event HEADER (provider GUID, id/level/opcode/task, pid/tid,
// timestamp, user-data length) rather than every TDH property: header decode needs
// no per-provider schema and is enough for the Log Explorer to triage. Full TDH
// property expansion is a documented rest-gap.

var (
	modadvapi32 = syscall.NewLazyDLL("advapi32.dll")
	modtdh      = syscall.NewLazyDLL("tdh.dll")

	procStartTraceW    = modadvapi32.NewProc("StartTraceW")
	procEnableTraceEx2 = modadvapi32.NewProc("EnableTraceEx2")
	procControlTraceW  = modadvapi32.NewProc("ControlTraceW")
	procOpenTraceW     = modadvapi32.NewProc("OpenTraceW")
	procProcessTrace   = modadvapi32.NewProc("ProcessTrace")
	procCloseTrace     = modadvapi32.NewProc("CloseTrace")

	procTdhEnumerateProviders = modtdh.NewProc("TdhEnumerateProviders")
)

const (
	wnodeFlagTracedGUID  = 0x00020000
	eventTraceRealTime   = 0x00000100
	processTraceRealTime = 0x00000100
	processTraceRecord   = 0x10000000
	eventControlEnable   = 1
	traceLevelInfo       = 4
	eventTraceCtrlStop   = 1

	invalidTraceHandle = ^uint64(0)
)

// defaultProviderGUID is Microsoft-Windows-Kernel-Process, a broadly useful and
// widely-available provider, used when the operator names none.
const defaultProviderGUID = "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"

// ── Win32 structures (fully typed so Go lays them out to the x64 ABI) ─────────

type guid struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type wnodeHeader struct {
	BufferSize        uint32
	ProviderId        uint32
	HistoricalContext uint64
	TimeStamp         int64
	Guid              guid
	ClientContext     uint32
	Flags             uint32
}

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadId      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

type eventDescriptor struct {
	Id      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

type eventHeader struct {
	Size            uint16
	HeaderType      uint16
	Flags           uint16
	EventProperty   uint16
	ThreadId        uint32
	ProcessId       uint32
	TimeStamp       int64
	ProviderId      guid
	EventDescriptor eventDescriptor
	ProcessorTime   uint64 // union{KernelTime,UserTime | ProcessorTime}
	ActivityId      guid
}

type etwBufferContext struct {
	ProcessorNumber uint8
	Alignment       uint8
	LoggerId        uint16
}

type eventRecord struct {
	EventHeader       eventHeader
	BufferContext     etwBufferContext
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          uintptr
	UserContext       uintptr
}

// The consume-side EVENT_TRACE_LOGFILEW embeds two large fixed structs; both are
// fully typed so the callback pointer lands at the right offset.
type eventTraceHeader struct {
	Size          uint16
	FieldTypeFlag uint16
	Version       uint32
	ThreadId      uint32
	ProcessId     uint32
	TimeStamp     int64
	Guid          guid
	ProcessorTime uint64
}

type eventTrace struct {
	Header           eventTraceHeader
	InstanceId       uint32
	ParentInstanceId uint32
	ParentGuid       guid
	MofData          uintptr
	MofLength        uint32
	ClientContext    uint32
}

type systemTime struct {
	Year, Month, DayOfWeek, Day, Hour, Minute, Second, Milliseconds uint16
}

type timeZoneInformation struct {
	Bias         int32
	StandardName [32]uint16
	StandardDate systemTime
	StandardBias int32
	DaylightName [32]uint16
	DaylightDate systemTime
	DaylightBias int32
}

type traceLogfileHeader struct {
	BufferSize         uint32
	Version            uint32
	ProviderVersion    uint32
	NumberOfProcessors uint32
	EndTime            int64
	TimerResolution    uint32
	MaximumFileSize    uint32
	LogFileMode        uint32
	BuffersWritten     uint32
	LogInstanceGuid    guid
	LoggerName         uintptr
	LogFileName        uintptr
	TimeZone           timeZoneInformation
	BootTime           int64
	PerfFreq           int64
	StartTime          int64
	ReservedFlags      uint32
	BuffersLost        uint32
}

type eventTraceLogfileW struct {
	LogFileName         uintptr
	LoggerName          uintptr
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	CurrentEvent        eventTrace
	LogfileHeader       traceLogfileHeader
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	Context             uintptr
}

// ── single-session guard ──────────────────────────────────────────────────

// Only one ETW session runs per process. The EventRecordCallback is a C callback
// invoked on the ProcessTrace thread and cannot safely carry a Go pointer through
// UserContext, so it publishes to this package-level channel; the guard makes that
// unambiguous. A second concurrent start is refused rather than racing.
var (
	etwMu     sync.Mutex
	etwActive bool
	etwOut    chan []byte
)

// etwEvent is the per-event JSON shape the controller normalizes.
type etwEvent struct {
	Provider     string `json:"provider"`
	ProviderName string `json:"providerName,omitempty"`
	EventID      uint16 `json:"eventId"`
	Level        uint8  `json:"level"`
	Opcode       uint8  `json:"opcode"`
	Task         uint16 `json:"task"`
	Version      uint8  `json:"version"`
	Keyword      uint64 `json:"keyword"`
	ProcessID    uint32 `json:"pid"`
	ThreadID     uint32 `json:"tid"`
	TimeStamp    int64  `json:"ts"`
	UserBytes    uint16 `json:"userBytes"`
}

// etwProviderNames maps an enabled provider GUID to its human-readable name. It is
// built once in startLogSource (before ProcessTrace begins) and only read by the
// event callback, so it needs no lock; only one session runs at a time.
var etwProviderNames map[guid]string

func (g guid) String() string {
	return fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1],
		g.Data4[2], g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7])
}

// eventRecordCallback runs for every delivered event. It reads header fields
// only, marshals them, and publishes non-blocking to etwOut.
func eventRecordCallback(rec *eventRecord) uintptr {
	if rec == nil || etwOut == nil {
		return 0
	}
	h := &rec.EventHeader
	ev := etwEvent{
		Provider:  h.ProviderId.String(),
		EventID:   h.EventDescriptor.Id,
		Level:     h.EventDescriptor.Level,
		Opcode:    h.EventDescriptor.Opcode,
		Task:      h.EventDescriptor.Task,
		Version:   h.EventDescriptor.Version,
		Keyword:   h.EventDescriptor.Keyword,
		ProcessID: h.ProcessId,
		ThreadID:  h.ThreadId,
		TimeStamp: h.TimeStamp,
		UserBytes: rec.UserDataLength,
	}
	if n, ok := etwProviderNames[h.ProviderId]; ok {
		ev.ProviderName = n
	}
	if b, err := json.Marshal(ev); err == nil {
		select {
		case etwOut <- b:
		default: // drop; bridgeLogSource's guard also counts overflow upstream
		}
	}
	return 0
}

// parseGUID accepts {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx} (braces optional).
func parseGUID(s string) (guid, error) {
	var g guid
	s = strings.Trim(strings.TrimSpace(s), "{}")
	parts := strings.Split(s, "-")
	if len(parts) != 5 {
		return g, fmt.Errorf("logtap: %q is not a GUID", s)
	}
	d1, err := strconv.ParseUint(parts[0], 16, 32)
	if err != nil {
		return g, err
	}
	d2, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return g, err
	}
	d3, err := strconv.ParseUint(parts[2], 16, 16)
	if err != nil {
		return g, err
	}
	g.Data1, g.Data2, g.Data3 = uint32(d1), uint16(d2), uint16(d3)
	tail := parts[3] + parts[4]
	if len(tail) != 16 {
		return g, fmt.Errorf("logtap: bad GUID node in %q", s)
	}
	for i := 0; i < 8; i++ {
		b, err := strconv.ParseUint(tail[i*2:i*2+2], 16, 8)
		if err != nil {
			return g, err
		}
		g.Data4[i] = byte(b)
	}
	return g, nil
}

// ── provider-name resolution (TdhEnumerateProviders) ─────────────────────────

// traceProviderInfo / providerEnumerationInfo mirror the TDH structs returned by
// TdhEnumerateProviders (tdh.h). The provider NAME is a WCHAR string at
// ProviderNameOffset bytes from the start of the buffer.
type traceProviderInfo struct {
	ProviderGuid       guid
	SchemaSource       uint32
	ProviderNameOffset uint32
}

type providerEnumerationInfo struct {
	NumberOfProviders uint32
	Reserved          uint32
	// ProviderInfo[NumberOfProviders] follows inline.
}

// errorInsufficientBuffer is ERROR_INSUFFICIENT_BUFFER: what TdhEnumerateProviders
// returns on the sizing call when the (null) buffer is too small.
const errorInsufficientBuffer = 122

// enumerateProviderGUIDs returns a lowercase provider-name → GUID map from the
// host's own ETW provider table. This is the authoritative resolver for a named
// provider: a name that is absent is a clean miss, never a silently-dropped enable.
func enumerateProviderGUIDs() (map[string]guid, error) {
	var size uint32
	r, _, _ := procTdhEnumerateProviders.Call(0, uintptr(unsafe.Pointer(&size)))
	if r != 0 && r != errorInsufficientBuffer {
		return nil, fmt.Errorf("logtap: TdhEnumerateProviders sizing failed (0x%X)", r)
	}
	if size == 0 {
		return nil, fmt.Errorf("logtap: TdhEnumerateProviders returned no buffer size")
	}
	buf := make([]byte, size)
	rr, _, _ := procTdhEnumerateProviders.Call(
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if rr != 0 {
		return nil, fmt.Errorf("logtap: TdhEnumerateProviders failed (0x%X)", rr)
	}
	info := (*providerEnumerationInfo)(unsafe.Pointer(&buf[0]))
	n := int(info.NumberOfProviders)
	if n <= 0 {
		return nil, fmt.Errorf("logtap: host provider table is empty")
	}
	base := unsafe.Pointer(&buf[0])
	infos := unsafe.Slice(
		(*traceProviderInfo)(unsafe.Add(base, unsafe.Sizeof(providerEnumerationInfo{}))), n)
	out := make(map[string]guid, n)
	for i := 0; i < n; i++ {
		off := uintptr(infos[i].ProviderNameOffset)
		if off == 0 || off >= uintptr(len(buf)) {
			continue
		}
		maxU16 := (uintptr(len(buf)) - off) / 2
		if maxU16 == 0 {
			continue
		}
		p := (*uint16)(unsafe.Add(base, off))
		name := syscall.UTF16ToString(unsafe.Slice(p, maxU16))
		if name != "" {
			out[strings.ToLower(name)] = infos[i].ProviderGuid
		}
	}
	return out, nil
}

// resolveProviders turns --providers tokens into GUIDs. A token may be:
//
//   - a raw {GUID} — used as given (operator override);
//   - a preset ("creds"/"auth"/…) — expanded to the curated credential providers;
//   - a curated alias ("lsa", "dpapi", …) or a full provider name — resolved
//     against the host's provider table (TdhEnumerateProviders).
//
// A curated name the host does not have is a hard error; a raw GUID is trusted as
// typed. Only when the provider table cannot be read do curated tokens fall back
// to their published GUIDs (etwProviderInfo.GUID).
//
// It also returns a GUID→display-name map for the resolved set, so the emitted
// events can carry a human-readable provider name instead of an opaque GUID.
func resolveProviders(tokens []string) ([]guid, map[guid]string, error) {
	var flat []string
	for _, t := range tokens {
		if aliases, ok := expandProviderPreset(t); ok {
			flat = append(flat, aliases...)
			continue
		}
		flat = append(flat, t)
	}

	var (
		table    map[string]guid
		tableErr error
		tried    bool
	)
	resolved := make([]guid, 0, len(flat))
	names := make(map[guid]string, len(flat))
	for _, t := range flat {
		if g, err := parseGUID(t); err == nil {
			resolved = append(resolved, g)
			if info, ok := lookupProviderByAlias(t); ok {
				names[g] = info.Name
			}
			continue
		}
		info, known := lookupProviderByAlias(t)
		name := t
		if known {
			name = info.Name
		}
		if !tried {
			table, tableErr = enumerateProviderGUIDs()
			tried = true
		}
		if tableErr == nil {
			if g, ok := table[strings.ToLower(name)]; ok {
				resolved = append(resolved, g)
				names[g] = name
				continue
			}
			return nil, nil, fmt.Errorf("logtap: ETW provider %q is not present on this host (check: logman query providers)", name)
		}
		// Provider table unavailable on this host: fall back to a published GUID.
		if known && info.GUID != "" {
			g, err := parseGUID(info.GUID)
			if err != nil {
				return nil, nil, err
			}
			resolved = append(resolved, g)
			names[g] = info.Name
			continue
		}
		return nil, nil, fmt.Errorf("logtap: cannot resolve ETW provider %q (no provider table on this host; pass a {GUID})", t)
	}
	if len(resolved) == 0 {
		return nil, nil, fmt.Errorf("logtap: no ETW providers resolved")
	}
	return resolved, names, nil
}

func startLogSource(ctx context.Context, opts logtapOpts) (*logSource, error) {
	if opts.source != "" && opts.source != "etw" {
		return nil, fmt.Errorf("logtap: source %q not available on Windows (use: etw)", opts.source)
	}

	provStrs := opts.providers
	if len(provStrs) == 0 {
		provStrs = []string{defaultProviderGUID}
	}
	provs, provNames, err := resolveProviders(provStrs)
	if err != nil {
		return nil, err
	}
	etwProviderNames = provNames

	etwMu.Lock()
	if etwActive {
		etwMu.Unlock()
		return nil, fmt.Errorf("logtap: an ETW session is already running in this process")
	}
	etwActive = true
	etwOut = make(chan []byte, logtapQueueDepth)
	etwMu.Unlock()

	release := func() {
		etwMu.Lock()
		etwActive = false
		etwOut = nil
		etwMu.Unlock()
	}

	// A neutral, non-attributing session name.
	sessionName := "Windows-Diag-" + strconv.FormatInt(time.Now().UnixNano()%1_000_000, 10)
	namePtr, err := syscall.UTF16PtrFromString(sessionName)
	if err != nil {
		release()
		return nil, err
	}
	nameU16 := syscall.StringToUTF16(sessionName)

	// EVENT_TRACE_PROPERTIES followed by room for the logger name.
	propSize := unsafe.Sizeof(eventTraceProperties{})
	bufLen := int(propSize) + len(nameU16)*2
	buf := make([]byte, bufLen)
	props := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	props.Wnode.BufferSize = uint32(bufLen)
	props.Wnode.Flags = wnodeFlagTracedGUID
	props.LogFileMode = eventTraceRealTime
	props.LoggerNameOffset = uint32(propSize)

	var sessionHandle uint64
	r, _, _ := procStartTraceW.Call(
		uintptr(unsafe.Pointer(&sessionHandle)),
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(props)),
	)
	if r != 0 {
		release()
		return nil, fmt.Errorf("logtap: StartTrace failed (0x%X) — ETW real-time sessions usually need admin", r)
	}

	// Enable each requested provider on the session. A provider that fails to
	// enable is logged; if NONE could be enabled the start fails loudly rather
	// than standing up a session that streams nothing.
	enabled := 0
	for i := range provs {
		er, _, _ := procEnableTraceEx2.Call(
			uintptr(sessionHandle),
			uintptr(unsafe.Pointer(&provs[i])),
			uintptr(eventControlEnable),
			uintptr(traceLevelInfo),
			0, 0, 0, 0,
		)
		if er != 0 {
			// The provider exists (it was resolved against the host table unless the
			// operator passed a raw GUID) but could not be enabled — say so. With
			// --dbg the failure is surfaced; otherwise it stays at debug level.
			if opts.debug {
				logger.Warn("logtap: EnableTraceEx2(%s) failed: 0x%X", provs[i].String(), er)
			} else {
				logger.Debug("logtap: EnableTraceEx2(%s) failed: 0x%X", provs[i].String(), er)
			}
			continue
		}
		enabled++
	}
	if enabled == 0 {
		procControlTraceW.Call(uintptr(sessionHandle), uintptr(unsafe.Pointer(namePtr)),
			uintptr(unsafe.Pointer(props)), uintptr(eventTraceCtrlStop))
		release()
		return nil, fmt.Errorf("logtap: no ETW provider could be enabled (%d requested) — run as admin and verify the providers", len(provs))
	}

	// Open the session for real-time consumption with our record callback.
	logfile := &eventTraceLogfileW{
		LoggerName:          uintptr(unsafe.Pointer(&nameU16[0])),
		ProcessTraceMode:    processTraceRealTime | processTraceRecord,
		EventRecordCallback: syscall.NewCallback(eventRecordCallback),
	}
	consumer, _, _ := procOpenTraceW.Call(uintptr(unsafe.Pointer(logfile)))
	if uint64(consumer) == invalidTraceHandle {
		procControlTraceW.Call(uintptr(sessionHandle), uintptr(unsafe.Pointer(namePtr)),
			uintptr(unsafe.Pointer(props)), uintptr(eventTraceCtrlStop))
		release()
		return nil, fmt.Errorf("logtap: OpenTrace failed")
	}

	pr, pw := io.Pipe()

	// ProcessTrace blocks until the session is stopped; run it on its own thread.
	traceDone := make(chan struct{})
	go func() {
		defer close(traceDone)
		handles := []uint64{uint64(consumer)}
		procProcessTrace.Call(uintptr(unsafe.Pointer(&handles[0])), 1, 0, 0)
	}()

	// Drain published events into the pipe as NDJSON.
	go func() {
		defer pw.Close()
		for {
			select {
			case b := <-etwOut:
				if _, err := pw.Write(append(b, '\n')); err != nil {
					return
				}
			case <-traceDone:
				// flush anything queued, then stop
				for {
					select {
					case b := <-etwOut:
						pw.Write(append(b, '\n'))
					default:
						return
					}
				}
			}
		}
	}()

	// Teardown: stop the session (unblocks ProcessTrace), close the consumer.
	stop := func() {
		procControlTraceW.Call(uintptr(sessionHandle), uintptr(unsafe.Pointer(namePtr)),
			uintptr(unsafe.Pointer(props)), uintptr(eventTraceCtrlStop))
		procCloseTrace.Call(uintptr(consumer))
		<-traceDone
		release()
	}
	// Honor ctx cancellation from the session manager.
	go func() {
		<-ctx.Done()
		stop()
	}()

	return &logSource{reader: pr, label: "etw", stop: func() {}}, nil
}

func logtapPlatformGaps() []string {
	return []string{
		"windows: compile-verified only — no Windows host to detonate the ETW consumer against",
		"windows: real-time sessions/kernel providers generally require administrator",
		"windows: header decode only — no full TDH per-provider property expansion (deferred)",
		"windows: one ETW session per process; a second concurrent start is refused",
		"windows: --providers accepts {GUID}s, curated aliases (lsa, dpapi, …) and the 'creds' preset; curated names are resolved against the host provider table, and a name the host lacks is a hard error",
		"windows: most curated credential providers emit only with the matching audit policy / logging feature enabled (Security-Auditing, PowerShell script-block, Schannel)",
	}
}
