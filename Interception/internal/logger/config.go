package logger

import (
	"fmt"

	"go.uber.org/zap/zapcore"
	lumberjack "gopkg.in/natefinch/lumberjack.v2"
)

// Sensible defaults, chosen for a production service that ships JSON logs to a
// collector/SIEM. Overridable per field via Config.
const (
	defaultLevel      = "info"
	defaultMaxSizeMB  = 100 // rotate at 100 MiB
	defaultMaxBackups = 5   // keep 5 rotated files
	defaultMaxAgeDays = 30  // ...for at most 30 days
	defaultCompress   = true
)

// Config is the whole logger configuration. It is plain data (yaml-taggable) so
// it can be loaded from a file or built in code, and it is decoupled from any
// business logic. Zero values are filled by DefaultConfig / applyDefaults.
type Config struct {
	// Level is the minimum enabled level: debug, info, warn, error, dpanic,
	// panic, or fatal. Defaults to "info".
	Level string `yaml:"level"`

	// FilePath is where logs are written. Empty means stderr (handy for
	// foreground/dev runs); a non-empty path enables Lumberjack rotation.
	FilePath string `yaml:"file_path"`

	// Development selects the human-readable console encoder instead of JSON.
	// Production should leave this false so logs stay machine-parseable.
	Development bool `yaml:"development"`

	// Rotation knobs (only meaningful when FilePath is set). See Lumberjack.
	MaxSizeMB  int  `yaml:"max_size_mb"`  // rotate when the file reaches this size
	MaxBackups int  `yaml:"max_backups"`  // max rotated files to retain (0 = keep all)
	MaxAgeDays int  `yaml:"max_age_days"` // max days to retain rotated files (0 = no age limit)
	Compress   bool `yaml:"compress"`     // gzip rotated files
}

// DefaultConfig returns the recommended production defaults. Start from this and
// override what you need — notably FilePath — so Compress defaults to true (a
// bare Config{} cannot, since a bool's zero value is false).
func DefaultConfig() Config {
	return Config{
		Level:      defaultLevel,
		MaxSizeMB:  defaultMaxSizeMB,
		MaxBackups: defaultMaxBackups,
		MaxAgeDays: defaultMaxAgeDays,
		Compress:   defaultCompress,
	}
}

// applyDefaults fills unset numeric/level fields. It deliberately does NOT touch
// Compress or Development, whose false zero value is a valid, intentional choice.
func (c *Config) applyDefaults() {
	if c.Level == "" {
		c.Level = defaultLevel
	}
	if c.MaxSizeMB <= 0 {
		c.MaxSizeMB = defaultMaxSizeMB
	}
	if c.MaxBackups < 0 {
		c.MaxBackups = defaultMaxBackups
	}
	if c.MaxAgeDays < 0 {
		c.MaxAgeDays = defaultMaxAgeDays
	}
}

// Validate reports why a config is unusable, so Init can fail loudly instead of
// producing a misconfigured logger. It parses the level and rejects negative
// rotation bounds.
func (c Config) Validate() error {
	if _, err := zapcore.ParseLevel(c.Level); err != nil {
		return fmt.Errorf("logger: invalid level %q: %w", c.Level, err)
	}
	if c.MaxSizeMB < 0 {
		return fmt.Errorf("logger: max_size_mb must be >= 0, got %d", c.MaxSizeMB)
	}
	if c.MaxBackups < 0 {
		return fmt.Errorf("logger: max_backups must be >= 0, got %d", c.MaxBackups)
	}
	if c.MaxAgeDays < 0 {
		return fmt.Errorf("logger: max_age_days must be >= 0, got %d", c.MaxAgeDays)
	}
	return nil
}

// level parses the configured level (already validated).
func (c Config) level() zapcore.Level {
	lvl, _ := zapcore.ParseLevel(c.Level)
	return lvl
}

// newRotatingWriter builds the Lumberjack writer for FilePath. Lumberjack owns
// all rotation/retention/compression — we never implement our own. Its Write is
// safe for concurrent use, so no external mutex is needed.
func (c Config) newRotatingWriter() *lumberjack.Logger {
	return &lumberjack.Logger{
		Filename:   c.FilePath,
		MaxSize:    c.MaxSizeMB,
		MaxBackups: c.MaxBackups,
		MaxAge:     c.MaxAgeDays,
		Compress:   c.Compress,
	}
}

// encoder builds the zap encoder: JSON for production (SIEM-friendly) or a
// human-readable console encoder in development mode. The field names match the
// documented shape: level, ts (ISO-8601), msg.
func (c Config) encoder() zapcore.Encoder {
	ec := zapcore.EncoderConfig{
		TimeKey:        "ts",
		LevelKey:       "level",
		NameKey:        "logger",
		CallerKey:      "caller",
		MessageKey:     "msg",
		StacktraceKey:  "stacktrace",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeLevel:    zapcore.LowercaseLevelEncoder,
		EncodeTime:     zapcore.ISO8601TimeEncoder,
		EncodeDuration: zapcore.MillisDurationEncoder,
		EncodeCaller:   zapcore.ShortCallerEncoder,
	}
	if c.Development {
		ec.EncodeLevel = zapcore.CapitalLevelEncoder
		return zapcore.NewConsoleEncoder(ec)
	}
	return zapcore.NewJSONEncoder(ec)
}
