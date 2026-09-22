package logger

import (
	"errors"
	"fmt"
	"io"
	"syscall"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// newTestLogger builds a *Logger over a core that discards output at debug level
// (so panic/dpanic/fatal levels are enabled and their write-actions fire), with
// the given zap options.
func newTestLogger(t *testing.T, opts ...zap.Option) *Logger {
	t.Helper()
	core := zapcore.NewCore(
		zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()),
		zapcore.AddSync(io.Discard),
		zapcore.DebugLevel,
	)
	return &Logger{z: zap.New(core, opts...)}
}

// syncWS is a WriteSyncer whose Sync() returns a chosen error, letting us drive
// Sync()'s benign/real error branches deterministically.
type syncWS struct{ err error }

func (w syncWS) Write(p []byte) (int, error) { return len(p), nil }
func (w syncWS) Sync() error                 { return w.err }

func loggerWithSyncErr(err error) *Logger {
	core := zapcore.NewCore(
		zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()),
		syncWS{err: err},
		zapcore.DebugLevel,
	)
	return &Logger{z: zap.New(core)}
}

// expectPanic runs fn and fails unless it panics.
func expectPanic(t *testing.T, name string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r == nil {
			t.Fatalf("%s did not panic", name)
		}
	}()
	fn()
}

// --- applyDefaults: every branch --------------------------------------------

func TestApplyDefaultsFillsUnsetAndNegatives(t *testing.T) {
	// Empty level, zero size, and negative backups/age all get replaced.
	c := Config{Level: "", MaxSizeMB: 0, MaxBackups: -1, MaxAgeDays: -1}
	c.applyDefaults()
	if c.Level != defaultLevel {
		t.Errorf("Level = %q, want %q", c.Level, defaultLevel)
	}
	if c.MaxSizeMB != defaultMaxSizeMB {
		t.Errorf("MaxSizeMB = %d, want %d", c.MaxSizeMB, defaultMaxSizeMB)
	}
	if c.MaxBackups != defaultMaxBackups {
		t.Errorf("MaxBackups = %d, want %d", c.MaxBackups, defaultMaxBackups)
	}
	if c.MaxAgeDays != defaultMaxAgeDays {
		t.Errorf("MaxAgeDays = %d, want %d", c.MaxAgeDays, defaultMaxAgeDays)
	}
}

func TestApplyDefaultsPreservesValidValues(t *testing.T) {
	// Explicit values (including MaxBackups/MaxAgeDays == 0, both valid) survive.
	c := Config{Level: "debug", MaxSizeMB: 7, MaxBackups: 0, MaxAgeDays: 0}
	c.applyDefaults()
	if c.Level != "debug" || c.MaxSizeMB != 7 || c.MaxBackups != 0 || c.MaxAgeDays != 0 {
		t.Errorf("applyDefaults mutated a valid config: %+v", c)
	}
}

// --- isBenignSyncError: benign errnos, non-benign errno, non-errno ----------

func TestIsBenignSyncError(t *testing.T) {
	for _, e := range []syscall.Errno{syscall.EINVAL, syscall.ENOTTY, syscall.EBADF} {
		if !isBenignSyncError(fmt.Errorf("sync: %w", e)) {
			t.Errorf("errno %v should be benign", e)
		}
	}
	if isBenignSyncError(syscall.EPERM) {
		t.Error("EPERM should not be benign")
	}
	if isBenignSyncError(errors.New("not an errno")) {
		t.Error("non-errno error should not be benign")
	}
}

// --- Sync: nil, benign, and real error paths --------------------------------

func TestSyncSwallowsBenignAndPropagatesReal(t *testing.T) {
	if err := loggerWithSyncErr(nil).Sync(); err != nil {
		t.Errorf("Sync() with no error = %v, want nil", err)
	}
	if err := loggerWithSyncErr(syscall.EINVAL).Sync(); err != nil {
		t.Errorf("Sync() with benign EINVAL = %v, want nil", err)
	}
	if err := loggerWithSyncErr(syscall.EPERM).Sync(); err == nil {
		t.Error("Sync() with real EPERM = nil, want the error propagated")
	}
}

// --- Panic / Fatal / DPanic: method and package-level -----------------------

func TestPanicMethodAndGlobal(t *testing.T) {
	l := newTestLogger(t)
	expectPanic(t, "l.Panic", func() { l.Panic("boom") })

	restore := swapGlobal(l)
	defer restore()
	expectPanic(t, "Panic", func() { Panic("boom") })
}

func TestFatalMethodAndGlobal(t *testing.T) {
	// WriteThenPanic makes Fatal panic instead of calling os.Exit, so the
	// process survives and the branch is covered.
	l := newTestLogger(t, zap.WithFatalHook(zapcore.WriteThenPanic))
	expectPanic(t, "l.Fatal", func() { l.Fatal("dead") })

	restore := swapGlobal(l)
	defer restore()
	expectPanic(t, "Fatal", func() { Fatal("dead") })
}

func TestDPanicMethodAndGlobal(t *testing.T) {
	// Development() makes DPanic panic.
	l := newTestLogger(t, zap.Development())
	expectPanic(t, "l.DPanic", func() { l.DPanic("dev bug") })

	restore := swapGlobal(l)
	defer restore()
	expectPanic(t, "DPanic", func() { DPanic("dev bug") })
}

// swapGlobal installs l as the process-wide logger and returns a restore func.
func swapGlobal(l *Logger) func() {
	old := global.Load()
	global.Store(l)
	return func() { global.Store(old) }
}
