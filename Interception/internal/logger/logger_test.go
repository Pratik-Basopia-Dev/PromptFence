package logger

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
)

// readLines returns the non-empty lines of a log file.
func readLines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open log: %v", err)
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
	for sc.Scan() {
		if s := strings.TrimSpace(sc.Text()); s != "" {
			lines = append(lines, s)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan log: %v", err)
	}
	return lines
}

// initFile builds a file logger in a temp dir and returns its path.
func initFile(t *testing.T, cfg Config) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.log")
	cfg.FilePath = path
	if _, err := Init(cfg); err != nil {
		t.Fatalf("Init: %v", err)
	}
	// Restore the no-op global after the test so a file handle in a temp dir that
	// gets removed can't receive later writes from a leaked global.
	t.Cleanup(func() { global.Store(Nop()) })
	return path
}

func TestInitDefaults(t *testing.T) {
	path := initFile(t, DefaultConfig())
	Info("hello", zap.String("k", "v"))
	if err := Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	lines := readLines(t, path)
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1", len(lines))
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatalf("not JSON: %v (%q)", err, lines[0])
	}
	for _, key := range []string{"level", "ts", "msg", "k"} {
		if _, ok := rec[key]; !ok {
			t.Errorf("missing key %q in %v", key, rec)
		}
	}
	if rec["level"] != "info" || rec["msg"] != "hello" || rec["k"] != "v" {
		t.Errorf("unexpected record: %v", rec)
	}
}

func TestLevelFiltering(t *testing.T) {
	path := initFile(t, Config{Level: "warn"})
	Debug("d")
	Info("i")
	Warn("w")
	Error("e")
	_ = Sync()
	lines := readLines(t, path)
	if len(lines) != 2 {
		t.Fatalf("with level=warn expected 2 lines, got %d: %v", len(lines), lines)
	}
	if !strings.Contains(lines[0], `"msg":"w"`) || !strings.Contains(lines[1], `"msg":"e"`) {
		t.Errorf("unexpected filtered output: %v", lines)
	}
}

func TestFileCreated(t *testing.T) {
	path := initFile(t, DefaultConfig())
	Info("x")
	_ = Sync()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("log file not created: %v", err)
	}
}

func TestWithFields(t *testing.T) {
	path := initFile(t, DefaultConfig())
	log := With(zap.String("component", "scanner"))
	log.Info("started")
	_ = Sync()
	lines := readLines(t, path)
	if len(lines) != 1 || !strings.Contains(lines[0], `"component":"scanner"`) {
		t.Errorf("With field missing: %v", lines)
	}
	// The child must not mutate the global logger.
	Info("plain")
	_ = Sync()
	lines = readLines(t, path)
	if len(lines) != 2 || strings.Contains(lines[1], "component") {
		t.Errorf("global logger picked up child field: %v", lines)
	}
}

func TestConsoleEncoder(t *testing.T) {
	path := initFile(t, Config{Development: true, Level: "debug"})
	Info("dev-mode")
	_ = Sync()
	lines := readLines(t, path)
	if len(lines) != 1 {
		t.Fatalf("got %d lines", len(lines))
	}
	// Console output is not JSON and uses a capital level.
	if json.Valid([]byte(lines[0])) {
		t.Errorf("development mode should not emit JSON: %q", lines[0])
	}
	if !strings.Contains(lines[0], "INFO") || !strings.Contains(lines[0], "dev-mode") {
		t.Errorf("unexpected console line: %q", lines[0])
	}
}

func TestConcurrentLogging(t *testing.T) {
	path := initFile(t, DefaultConfig())
	const goroutines = 50
	const perGoroutine = 200
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				Info("concurrent", zap.Int("g", id), zap.Int("i", i))
			}
		}(g)
	}
	wg.Wait()
	_ = Sync()

	lines := readLines(t, path)
	if len(lines) != goroutines*perGoroutine {
		t.Fatalf("got %d lines, want %d", len(lines), goroutines*perGoroutine)
	}
	// Every line must be individually valid JSON (no interleaving/corruption).
	for i, ln := range lines {
		if !json.Valid([]byte(ln)) {
			t.Fatalf("line %d not valid JSON (corruption): %q", i, ln)
		}
	}
}

func TestRotationAndBackups(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rot.log")
	// MaxSizeMB=1 rotates after ~1 MiB; keep only 2 backups; no compression so we
	// can count files deterministically.
	if _, err := Init(Config{
		Level:      "info",
		FilePath:   path,
		MaxSizeMB:  1,
		MaxBackups: 2,
		Compress:   false,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	t.Cleanup(func() { global.Store(Nop()) })

	// ~1 KiB payload per line; ~4 MiB total forces several rotations.
	big := strings.Repeat("x", 1024)
	for i := 0; i < 4096; i++ {
		Info("rotate", zap.String("pad", big))
	}
	_ = Sync()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var logFiles int
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "rot") {
			logFiles++
		}
	}
	// Active file + at most MaxBackups rotated files.
	if logFiles < 2 {
		t.Errorf("expected rotation to produce multiple files, got %d", logFiles)
	}
	if logFiles > 1+2 {
		t.Errorf("MaxBackups=2 not honored: %d files present", logFiles)
	}
}

func TestCompression(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "comp.log")
	if _, err := Init(Config{
		Level:     "info",
		FilePath:  path,
		MaxSizeMB: 1,
		Compress:  true,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	t.Cleanup(func() { global.Store(Nop()) })

	big := strings.Repeat("y", 1024)
	for i := 0; i < 4096; i++ {
		Info("compress", zap.String("pad", big))
	}
	_ = Sync()

	// Lumberjack compresses rotated files asynchronously; poll briefly.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".gz") {
				return // success
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("expected a compressed .gz backup to appear")
}

func TestInvalidConfig(t *testing.T) {
	cases := []Config{
		{Level: "loud"}, // unparseable level
		{Level: "info", MaxSizeMB: -1},
		{Level: "info", MaxBackups: -1},
		{Level: "info", MaxAgeDays: -1},
	}
	for i, c := range cases {
		if _, err := Init(c); err == nil {
			t.Errorf("case %d: expected Init to reject %+v", i, c)
		}
	}
}

func TestSyncStderrBenign(t *testing.T) {
	// Default (empty FilePath) logs to stderr; Sync on a console fd must not
	// surface the platform ioctl error.
	if _, err := Init(Config{Level: "info"}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	t.Cleanup(func() { global.Store(Nop()) })
	if err := Sync(); err != nil {
		t.Errorf("Sync on stderr should be benign, got %v", err)
	}
}

func TestInstanceMethods(t *testing.T) {
	// Exercise every level via the *Logger methods (not just the package funcs).
	// DPanic does not panic here because we do not enable Zap's development mode.
	path := initFile(t, Config{Level: "debug"})
	l := L()
	l.Debug("d")
	l.Info("i")
	l.Warn("w")
	l.Error("e")
	l.DPanic("dp")
	_ = l.Sync()

	if l.Zap() == nil {
		t.Error("Zap() must expose the underlying logger")
	}
	lines := readLines(t, path)
	if len(lines) != 5 {
		t.Fatalf("got %d lines, want 5: %v", len(lines), lines)
	}
	for _, want := range []string{"debug", "info", "warn", "error", "dpanic"} {
		found := false
		for _, ln := range lines {
			if strings.Contains(ln, `"level":"`+want+`"`) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing %q record in %v", want, lines)
		}
	}
}

func TestNopBeforeInit(t *testing.T) {
	// The package-level global starts as a no-op; logging before Init must be safe.
	global.Store(Nop())
	Info("should not panic")
	if err := Sync(); err != nil {
		t.Errorf("Nop Sync: %v", err)
	}
	if L() == nil {
		t.Error("L() must never be nil")
	}
}
