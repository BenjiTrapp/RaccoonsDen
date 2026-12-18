package logger

import (
	"bytes"
	"strings"
	"testing"
)

func TestLevel_String(t *testing.T) {
	tests := []struct {
		level Level
		want  string
	}{
		{LevelDebug, "DEBUG"},
		{LevelInfo, "INFO"},
		{LevelWarn, "WARN"},
		{LevelError, "ERROR"},
		{LevelFatal, "FATAL"},
		{Level(99), "UNKNOWN"},
	}
	for _, tt := range tests {
		if got := tt.level.String(); got != tt.want {
			t.Errorf("Level(%d).String() = %q, want %q", tt.level, got, tt.want)
		}
	}
}

func TestLevel_Ordering(t *testing.T) {
	if LevelDebug >= LevelInfo {
		t.Error("Debug should be less than Info")
	}
	if LevelInfo >= LevelWarn {
		t.Error("Info should be less than Warn")
	}
	if LevelWarn >= LevelError {
		t.Error("Warn should be less than Error")
	}
	if LevelError >= LevelFatal {
		t.Error("Error should be less than Fatal")
	}
}

func TestSetLevel_FiltersMessages(t *testing.T) {
	var buf bytes.Buffer
	SetOutput(&buf)
	defer func() {
		SetLevel(LevelInfo)
	}()

	SetLevel(LevelWarn)
	Info("should be filtered")
	if strings.Contains(buf.String(), "should be filtered") {
		t.Error("Info message should be filtered when level is Warn")
	}

	buf.Reset()
	Warn("should appear")
	if !strings.Contains(buf.String(), "should appear") {
		t.Error("Warn message should appear when level is Warn")
	}

	buf.Reset()
	Error("also visible")
	if !strings.Contains(buf.String(), "also visible") {
		t.Error("Error message should appear when level is Warn")
	}
}

func TestDebug_VisibleAtDebugLevel(t *testing.T) {
	var buf bytes.Buffer
	SetOutput(&buf)
	defer func() {
		SetLevel(LevelInfo)
	}()

	SetLevel(LevelDebug)
	Debug("debug msg")
	if !strings.Contains(buf.String(), "debug msg") {
		t.Error("Debug message should be visible at debug level")
	}
	if !strings.Contains(buf.String(), "[DEBUG]") {
		t.Error("Debug message should have [DEBUG] prefix")
	}
}

func TestDebug_HiddenAtInfoLevel(t *testing.T) {
	var buf bytes.Buffer
	SetOutput(&buf)
	defer func() {
		SetLevel(LevelInfo)
	}()

	SetLevel(LevelInfo)
	Debug("hidden")
	if strings.Contains(buf.String(), "hidden") {
		t.Error("Debug message should be hidden at Info level")
	}
}

func TestSetDebug_EnablesDebugLevel(t *testing.T) {
	var buf bytes.Buffer
	SetOutput(&buf)
	defer func() {
		SetLevel(LevelInfo)
	}()

	SetDebug(true)
	Debug("visible now")
	if !strings.Contains(buf.String(), "visible now") {
		t.Error("SetDebug(true) should enable debug messages")
	}

	buf.Reset()
	SetDebug(false)
	Debug("hidden again")
	if strings.Contains(buf.String(), "hidden again") {
		t.Error("SetDebug(false) should hide debug messages")
	}
}

func TestInfo_IncludesPrefix(t *testing.T) {
	var buf bytes.Buffer
	SetOutput(&buf)
	defer func() {
		SetLevel(LevelInfo)
	}()

	Info("test message")
	output := buf.String()
	if !strings.Contains(output, "[INFO]") {
		t.Errorf("Info message should contain [INFO], got %q", output)
	}
	if !strings.Contains(output, "test message") {
		t.Errorf("Info message should contain text, got %q", output)
	}
}

func TestWarn_IncludesPrefix(t *testing.T) {
	var buf bytes.Buffer
	SetOutput(&buf)
	defer func() {
		SetLevel(LevelInfo)
	}()

	Warn("warning text")
	if !strings.Contains(buf.String(), "[WARN]") {
		t.Error("Warn message should contain [WARN]")
	}
}

func TestError_IncludesPrefix(t *testing.T) {
	var buf bytes.Buffer
	SetOutput(&buf)
	defer func() {
		SetLevel(LevelInfo)
	}()

	Error("error text")
	if !strings.Contains(buf.String(), "[ERROR]") {
		t.Error("Error message should contain [ERROR]")
	}
}

func TestLogf_FormatArgs(t *testing.T) {
	var buf bytes.Buffer
	SetOutput(&buf)
	defer func() {
		SetLevel(LevelInfo)
	}()

	Info("count=%d name=%s", 42, "test")
	output := buf.String()
	if !strings.Contains(output, "count=42") {
		t.Errorf("format args not applied: %q", output)
	}
	if !strings.Contains(output, "name=test") {
		t.Errorf("format args not applied: %q", output)
	}
}
