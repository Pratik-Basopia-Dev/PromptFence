package main

import (
	"os"
	"path/filepath"
	"strings"
)

// buildEnv constructs the child environment by setting proxy and CA trust variables.
// It overrides any pre-existing keys exactly once (no duplicates).
func buildEnv(base []string, proxyURL, caCert, noProxy string) []string {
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

	// Handle NO_PROXY: merge with existing value
	existingNoProxy := env["NO_PROXY"]
	if existingNoProxy != "" && noProxy != "" {
		env["NO_PROXY"] = existingNoProxy + "," + noProxy
		env["no_proxy"] = existingNoProxy + "," + noProxy
	} else if noProxy != "" {
		env["NO_PROXY"] = noProxy
		env["no_proxy"] = noProxy
	} else if existingNoProxy != "" {
		// Keep existing
		env["no_proxy"] = existingNoProxy
	} else {
		// Set empty
		env["NO_PROXY"] = ""
		env["no_proxy"] = ""
	}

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

	return result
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
