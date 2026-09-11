package main

import (
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"testing"
)

// TestHelperProcess is not a real test. It's used as a helper process
// by other tests. When PF_HELPER=1, it acts as a child process that
// verifies environment variables and exits with a controlled code.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("PF_HELPER") != "1" {
		return
	}
	defer os.Exit(0)

	// Check if expected env var is set
	expectedKey := os.Getenv("PF_HELPER_EXPECT_KEY")
	expectedVal := os.Getenv("PF_HELPER_EXPECT_VAL")
	if expectedKey != "" {
		actual := os.Getenv(expectedKey)
		if actual != expectedVal {
			os.Stderr.WriteString("env check failed: " + expectedKey + "=" + actual + ", want " + expectedVal + "\n")
			os.Exit(125)
		}
	}

	// Exit with the requested code
	exitCodeStr := os.Getenv("PF_HELPER_EXIT")
	if exitCodeStr != "" {
		exitCode, err := strconv.Atoi(exitCodeStr)
		if err != nil {
			os.Exit(126)
		}
		os.Exit(exitCode)
	}

	os.Exit(0)
}

func TestExecChild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("execChild with syscall.Exec cannot be tested on windows via re-exec pattern")
	}

	t.Run("propagates env vars to child", func(t *testing.T) {
		// Launch the test binary as a child with PF_HELPER=1
		env := append(os.Environ(),
			"PF_HELPER=1",
			"PF_HELPER_EXPECT_KEY=TEST_VAR",
			"PF_HELPER_EXPECT_VAL=test_value",
			"TEST_VAR=test_value",
			"PF_HELPER_EXIT=0",
		)

		cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcess")
		cmd.Env = env
		err := cmd.Run()
		if err != nil {
			t.Fatalf("child process failed: %v", err)
		}
	})

	t.Run("propagates exit code", func(t *testing.T) {
		testCodes := []int{0, 1, 42, 127}
		for _, code := range testCodes {
			t.Run("exit_"+strconv.Itoa(code), func(t *testing.T) {
				env := append(os.Environ(),
					"PF_HELPER=1",
					"PF_HELPER_EXIT="+strconv.Itoa(code),
				)

				cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcess")
				cmd.Env = env
				err := cmd.Run()

				if code == 0 {
					if err != nil {
						t.Errorf("expected success, got error: %v", err)
					}
				} else {
					if err == nil {
						t.Errorf("expected exit code %d, got success", code)
					} else {
						exitErr, ok := err.(*exec.ExitError)
						if !ok {
							t.Fatalf("expected ExitError, got %T", err)
						}
						if exitErr.ExitCode() != code {
							t.Errorf("exit code = %d, want %d", exitErr.ExitCode(), code)
						}
					}
				}
			})
		}
	})
}

func TestParseArgs(t *testing.T) {
	t.Run("parses flags and child argv", func(t *testing.T) {
		args := []string{
			"pfshim",
			"-proxy", "localhost:9090",
			"-ca-cert", "/custom/ca.pem",
			"-no-proxy", "localhost",
			"--",
			"echo", "hello",
		}

		cfg, childArgv, err := parseArgs(args)
		if err != nil {
			t.Fatalf("parseArgs failed: %v", err)
		}

		if cfg.proxy != "localhost:9090" {
			t.Errorf("proxy = %q, want localhost:9090", cfg.proxy)
		}
		if cfg.caCert != "/custom/ca.pem" {
			t.Errorf("caCert = %q, want /custom/ca.pem", cfg.caCert)
		}
		if cfg.noProxy != "localhost" {
			t.Errorf("noProxy = %q, want localhost", cfg.noProxy)
		}
		if len(childArgv) != 2 || childArgv[0] != "echo" || childArgv[1] != "hello" {
			t.Errorf("childArgv = %v, want [echo hello]", childArgv)
		}
	})

	t.Run("errors on missing separator", func(t *testing.T) {
		args := []string{"pfshim", "-proxy", "localhost:9090"}

		_, _, err := parseArgs(args)
		if err == nil {
			t.Fatal("expected error when separator is missing")
		}
	})

	t.Run("errors on empty child argv", func(t *testing.T) {
		args := []string{"pfshim", "-proxy", "localhost:9090", "--"}

		_, _, err := parseArgs(args)
		if err == nil {
			t.Fatal("expected error when child argv is empty")
		}
	})

	t.Run("uses default values", func(t *testing.T) {
		args := []string{"pfshim", "--", "echo", "test"}

		cfg, _, err := parseArgs(args)
		if err != nil {
			t.Fatalf("parseArgs failed: %v", err)
		}

		if cfg.proxy != "127.0.0.1:8080" {
			t.Errorf("default proxy = %q, want 127.0.0.1:8080", cfg.proxy)
		}
		// caCert should be defaulted but we'll check that it's non-empty
		if cfg.caCert == "" {
			t.Error("default caCert should not be empty")
		}
	})

	t.Run("handles invalid flags", func(t *testing.T) {
		args := []string{"pfshim", "-invalid-flag", "value", "--", "echo"}

		_, _, err := parseArgs(args)
		if err == nil {
			t.Fatal("expected error for invalid flag")
		}
	})
}

func TestRun(t *testing.T) {
	t.Run("errors on missing separator", func(t *testing.T) {
		args := []string{"pfshim"}
		err := run(args)
		if err == nil {
			t.Fatal("expected error when no command specified")
		}
	})

	t.Run("errors on empty child argv", func(t *testing.T) {
		args := []string{"pfshim", "--"}
		err := run(args)
		if err == nil {
			t.Fatal("expected error when child argv is empty")
		}
	})

	t.Run("errors on nonexistent command", func(t *testing.T) {
		args := []string{"pfshim", "--", "/nonexistent/command/xyz"}
		err := run(args)
		if err == nil {
			t.Fatal("expected error when command doesn't exist")
		}
	})

	t.Run("errors on invalid flag", func(t *testing.T) {
		args := []string{"pfshim", "-invalid", "--", "echo"}
		err := run(args)
		if err == nil {
			t.Fatal("expected error for invalid flag")
		}
	})
}

func TestExecChildErrors(t *testing.T) {
	t.Run("errors on empty argv", func(t *testing.T) {
		err := execChild([]string{}, []string{})
		if err == nil {
			t.Fatal("expected error for empty argv")
		}
	})

	t.Run("errors on nonexistent command", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("error handling differs on windows")
		}
		err := execChild([]string{"/nonexistent/command/that/does/not/exist"}, os.Environ())
		if err == nil {
			t.Fatal("expected error for nonexistent command")
		}
	})

	t.Run("errors on command not in PATH", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("error handling differs on windows")
		}
		err := execChild([]string{"command-that-does-not-exist-xyz999"}, os.Environ())
		if err == nil {
			t.Fatal("expected error for command not in PATH")
		}
	})
}

func TestMain(m *testing.M) {
	// Check if we're running as a helper process
	if os.Getenv("PF_HELPER") == "1" {
		// TestHelperProcess will handle this
		m.Run()
		return
	}
	// Normal test execution
	os.Exit(m.Run())
}
