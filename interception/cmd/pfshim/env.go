package main

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/normalize"
)

// buildEnv constructs the child environment by setting proxy and CA trust variables.
// It overrides any pre-existing keys exactly once (no duplicates). It also returns
// the list of NO_PROXY entries it stripped (known provider hosts or "*") so the
// caller can warn; interception must not be silently disabled via an inherited or
// user-supplied NO_PROXY.
func buildEnv(base []string, proxyURL, caCert, noProxy string) ([]string, []string) {
	// Parse base env into a map for easy override
	env := make(map[string]string)
	for _, pair := range base {
		parts := strings.SplitN(pair, "=", 2)
		if len(parts) == 2 {
			env[parts[0]] = parts[1]
		}
	}

	// Normalize proxy URL: add http:// if no scheme present
	proxyVal := proxyURL
	if !strings.HasPrefix(proxyVal, "http://") && !strings.HasPrefix(proxyVal, "https://") {
		proxyVal = "http://" + proxyVal
	}

	// Set proxy vars (both upper and lowercase)
	env["HTTP_PROXY"] = proxyVal
	env["HTTPS_PROXY"] = proxyVal
	env["http_proxy"] = proxyVal
	env["https_proxy"] = proxyVal

	// Handle NO_PROXY: merge existing + requested, then FILTER so a provider host
	// or "*" can never disable interception for the hosts we must inspect.
	existingNoProxy := env["NO_PROXY"]
	var merged string
	switch {
	case existingNoProxy != "" && noProxy != "":
		merged = existingNoProxy + "," + noProxy
	case noProxy != "":
		merged = noProxy
	default:
		merged = existingNoProxy
	}
	filtered, stripped := filterNoProxy(merged)
	env["NO_PROXY"] = filtered
	env["no_proxy"] = filtered

	// Set CA trust vars only if caCert is non-empty
	if caCert != "" {
		env["NODE_EXTRA_CA_CERTS"] = caCert
		env["REQUESTS_CA_BUNDLE"] = caCert
		env["SSL_CERT_FILE"] = caCert
		env["CURL_CA_BUNDLE"] = caCert
		env["GIT_SSL_CAINFO"] = caCert
	}

	// Convert map back to []string
	result := make([]string, 0, len(env))
	for k, v := range env {
		result = append(result, k+"="+v)
	}

	return result, stripped
}

// filterNoProxy drops any NO_PROXY entry that is "*" or that resolves to a known
// provider host, so an inherited or user-supplied NO_PROXY cannot silently
// disable interception. It returns the surviving comma-joined value and the list
// of stripped entries (for logging).
func filterNoProxy(noProxy string) (string, []string) {
	if noProxy == "" {
		return "", nil
	}
	var kept, stripped []string
	for _, raw := range strings.Split(noProxy, ",") {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if entry == "*" || normalize.DetectTarget(entry) != model.TargetUnknown {
			stripped = append(stripped, entry)
			continue
		}
		kept = append(kept, entry)
	}
	return strings.Join(kept, ","), stripped
}

// defaultCADir returns the OS-appropriate default directory for CA storage.
// It uses os.UserConfigDir as the portable primary (which already consults
// %AppData% on Windows and $XDG_CONFIG_HOME/$HOME on Unix), appending
// "promptfence/ca". If that cannot be resolved it falls back to the working
// directory so the shim still runs.
func defaultCADir() string {
	if configDir, err := os.UserConfigDir(); err == nil && configDir != "" {
		return filepath.Join(configDir, "promptfence", "ca")
	}
	return filepath.Join(".", "promptfence", "ca")
}
