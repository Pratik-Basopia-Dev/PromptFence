package main

import (
	"strings"
	"testing"
)

func TestBuildEnv(t *testing.T) {
	t.Run("sets all proxy and CA env vars", func(t *testing.T) {
		base := []string{"PATH=/usr/bin", "HOME=/home/test"}
		proxy := "127.0.0.1:8080"
		caCert := "/path/to/ca-cert.pem"
		noProxy := ""

		env, _ := buildEnv(base, proxy, caCert, noProxy)

		want := map[string]string{
			"PATH":                 "/usr/bin",
			"HOME":                 "/home/test",
			"HTTP_PROXY":           "http://127.0.0.1:8080",
			"HTTPS_PROXY":          "http://127.0.0.1:8080",
			"http_proxy":           "http://127.0.0.1:8080",
			"https_proxy":          "http://127.0.0.1:8080",
			"NO_PROXY":             "",
			"no_proxy":             "",
			"NODE_EXTRA_CA_CERTS":  "/path/to/ca-cert.pem",
			"REQUESTS_CA_BUNDLE":   "/path/to/ca-cert.pem",
			"SSL_CERT_FILE":        "/path/to/ca-cert.pem",
			"CURL_CA_BUNDLE":       "/path/to/ca-cert.pem",
			"GIT_SSL_CAINFO":       "/path/to/ca-cert.pem",
		}

		got := envToMap(env)
		for k, v := range want {
			if got[k] != v {
				t.Errorf("env[%s] = %q, want %q", k, got[k], v)
			}
		}
	})

	t.Run("overrides existing keys exactly once, no duplicates", func(t *testing.T) {
		base := []string{
			"HTTP_PROXY=old_value",
			"http_proxy=old_value",
			"NODE_EXTRA_CA_CERTS=old_cert",
			"PATH=/usr/bin",
		}
		proxy := "localhost:9090"
		caCert := "/new/ca-cert.pem"

		env, _ := buildEnv(base, proxy, caCert, "")

		// Count occurrences of each key
		counts := make(map[string]int)
		for _, pair := range env {
			key := strings.SplitN(pair, "=", 2)[0]
			counts[key]++
		}

		// Every key must appear exactly once
		for key, count := range counts {
			if count != 1 {
				t.Errorf("key %q appears %d times, want exactly 1", key, count)
			}
		}

		// Check that values are the new ones
		got := envToMap(env)
		if got["HTTP_PROXY"] != "http://localhost:9090" {
			t.Errorf("HTTP_PROXY = %q, want http://localhost:9090", got["HTTP_PROXY"])
		}
		if got["NODE_EXTRA_CA_CERTS"] != "/new/ca-cert.pem" {
			t.Errorf("NODE_EXTRA_CA_CERTS = %q, want /new/ca-cert.pem", got["NODE_EXTRA_CA_CERTS"])
		}
	})

	t.Run("empty caCert omits CA env vars", func(t *testing.T) {
		base := []string{"PATH=/usr/bin"}
		proxy := "127.0.0.1:8080"
		caCert := ""

		env, _ := buildEnv(base, proxy, caCert, "")

		got := envToMap(env)
		caVars := []string{
			"NODE_EXTRA_CA_CERTS",
			"REQUESTS_CA_BUNDLE",
			"SSL_CERT_FILE",
			"CURL_CA_BUNDLE",
			"GIT_SSL_CAINFO",
		}
		for _, v := range caVars {
			if _, exists := got[v]; exists {
				t.Errorf("CA var %q should not be set when caCert is empty", v)
			}
		}

		// Proxy vars should still be set
		if got["HTTP_PROXY"] != "http://127.0.0.1:8080" {
			t.Errorf("HTTP_PROXY should still be set")
		}
	})

	t.Run("NO_PROXY merges with existing", func(t *testing.T) {
		base := []string{"NO_PROXY=localhost,127.0.0.1"}
		proxy := "127.0.0.1:8080"
		caCert := ""
		noProxy := "example.com,internal.local"

		env, _ := buildEnv(base, proxy, caCert, noProxy)

		got := envToMap(env)
		// Should contain both old and new values
		noProxyVal := got["NO_PROXY"]
		if !strings.Contains(noProxyVal, "localhost") {
			t.Errorf("NO_PROXY should contain old value 'localhost', got %q", noProxyVal)
		}
		if !strings.Contains(noProxyVal, "example.com") {
			t.Errorf("NO_PROXY should contain new value 'example.com', got %q", noProxyVal)
		}
	})

	t.Run("proxy without scheme gets http:// prefix", func(t *testing.T) {
		base := []string{}
		proxy := "127.0.0.1:8080"

		env, _ := buildEnv(base, proxy, "", "")

		got := envToMap(env)
		if got["HTTP_PROXY"] != "http://127.0.0.1:8080" {
			t.Errorf("HTTP_PROXY = %q, want http://127.0.0.1:8080", got["HTTP_PROXY"])
		}
	})

	t.Run("proxy with scheme is left as-is", func(t *testing.T) {
		base := []string{}
		proxy := "http://proxy.example.com:3128"

		env, _ := buildEnv(base, proxy, "", "")

		got := envToMap(env)
		if got["HTTP_PROXY"] != "http://proxy.example.com:3128" {
			t.Errorf("HTTP_PROXY = %q, want http://proxy.example.com:3128", got["HTTP_PROXY"])
		}
	})

	t.Run("NO_PROXY without existing value uses new value", func(t *testing.T) {
		base := []string{}
		proxy := "127.0.0.1:8080"
		noProxy := "localhost,.local"

		env, _ := buildEnv(base, proxy, "", noProxy)

		got := envToMap(env)
		if got["NO_PROXY"] != "localhost,.local" {
			t.Errorf("NO_PROXY = %q, want localhost,.local", got["NO_PROXY"])
		}
		if got["no_proxy"] != "localhost,.local" {
			t.Errorf("no_proxy = %q, want localhost,.local", got["no_proxy"])
		}
	})
}

func TestBuildEnvEdgeCases(t *testing.T) {
	t.Run("handles base env with no equals sign", func(t *testing.T) {
		base := []string{"INVALID", "PATH=/usr/bin"}
		env, _ := buildEnv(base, "127.0.0.1:8080", "", "")

		// Should still work, just skips the invalid entry
		got := envToMap(env)
		if got["HTTP_PROXY"] != "http://127.0.0.1:8080" {
			t.Errorf("HTTP_PROXY should still be set")
		}
	})

	t.Run("handles equals in value", func(t *testing.T) {
		base := []string{"PATH=/usr/bin:/usr/local/bin", "VAR=key=value"}
		env, _ := buildEnv(base, "127.0.0.1:8080", "", "")

		got := envToMap(env)
		if got["VAR"] != "key=value" {
			t.Errorf("VAR = %q, want key=value", got["VAR"])
		}
	})

	t.Run("proxy with https scheme", func(t *testing.T) {
		base := []string{}
		proxy := "https://secure-proxy.example.com:8443"

		env, _ := buildEnv(base, proxy, "", "")

		got := envToMap(env)
		if got["HTTP_PROXY"] != "https://secure-proxy.example.com:8443" {
			t.Errorf("HTTP_PROXY = %q, want https://secure-proxy.example.com:8443", got["HTTP_PROXY"])
		}
	})

	t.Run("empty base env", func(t *testing.T) {
		env, _ := buildEnv([]string{}, "127.0.0.1:8080", "/ca.pem", "")

		got := envToMap(env)
		if got["HTTP_PROXY"] != "http://127.0.0.1:8080" {
			t.Errorf("HTTP_PROXY should be set")
		}
		if got["NODE_EXTRA_CA_CERTS"] != "/ca.pem" {
			t.Errorf("NODE_EXTRA_CA_CERTS should be set")
		}
	})

	t.Run("NO_PROXY with empty existing value", func(t *testing.T) {
		base := []string{"NO_PROXY="}
		noProxy := "localhost"

		env, _ := buildEnv(base, "127.0.0.1:8080", "", noProxy)

		got := envToMap(env)
		// Empty existing + new should result in ",localhost"
		if !strings.Contains(got["NO_PROXY"], "localhost") {
			t.Errorf("NO_PROXY = %q, should contain localhost", got["NO_PROXY"])
		}
	})

	t.Run("all CA vars are set when caCert provided", func(t *testing.T) {
		base := []string{}
		caCert := "/path/to/ca-cert.pem"

		env, _ := buildEnv(base, "127.0.0.1:8080", caCert, "")

		got := envToMap(env)
		caVars := []string{
			"NODE_EXTRA_CA_CERTS",
			"REQUESTS_CA_BUNDLE",
			"SSL_CERT_FILE",
			"CURL_CA_BUNDLE",
			"GIT_SSL_CAINFO",
		}
		for _, varName := range caVars {
			if got[varName] != caCert {
				t.Errorf("%s = %q, want %q", varName, got[varName], caCert)
			}
		}
	})

	t.Run("proxy vars are all set with same value", func(t *testing.T) {
		base := []string{}
		proxy := "proxy.example.com:8888"

		env, _ := buildEnv(base, proxy, "", "")

		got := envToMap(env)
		expectedVal := "http://proxy.example.com:8888"
		proxyVars := []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"}
		for _, varName := range proxyVars {
			if got[varName] != expectedVal {
				t.Errorf("%s = %q, want %q", varName, got[varName], expectedVal)
			}
		}
	})
}

func TestBuildEnvFiltersNoProxy(t *testing.T) {
	t.Run("strips inherited provider host, keeps others", func(t *testing.T) {
		base := []string{"NO_PROXY=api.openai.com,localhost"}
		env, stripped := buildEnv(base, "127.0.0.1:8080", "", "")

		got := envToMap(env)
		if strings.Contains(got["NO_PROXY"], "api.openai.com") {
			t.Errorf("NO_PROXY must not contain provider host, got %q", got["NO_PROXY"])
		}
		if !strings.Contains(got["NO_PROXY"], "localhost") {
			t.Errorf("NO_PROXY should keep localhost, got %q", got["NO_PROXY"])
		}
		if got["no_proxy"] != got["NO_PROXY"] {
			t.Errorf("no_proxy %q != NO_PROXY %q", got["no_proxy"], got["NO_PROXY"])
		}
		if len(stripped) != 1 || stripped[0] != "api.openai.com" {
			t.Errorf("stripped = %v, want [api.openai.com]", stripped)
		}
	})

	t.Run("strips wildcard", func(t *testing.T) {
		base := []string{"NO_PROXY=*"}
		env, stripped := buildEnv(base, "127.0.0.1:8080", "", "")

		got := envToMap(env)
		if strings.Contains(got["NO_PROXY"], "*") {
			t.Errorf("NO_PROXY must not contain '*', got %q", got["NO_PROXY"])
		}
		if len(stripped) != 1 || stripped[0] != "*" {
			t.Errorf("stripped = %v, want [*]", stripped)
		}
	})

	t.Run("no-proxy flag cannot reintroduce provider host", func(t *testing.T) {
		env, stripped := buildEnv([]string{}, "127.0.0.1:8080", "", "api.openai.com,corp.internal")

		got := envToMap(env)
		if strings.Contains(got["NO_PROXY"], "api.openai.com") {
			t.Errorf("flag must not reintroduce provider host, got %q", got["NO_PROXY"])
		}
		if !strings.Contains(got["NO_PROXY"], "corp.internal") {
			t.Errorf("NO_PROXY should keep corp.internal, got %q", got["NO_PROXY"])
		}
		if len(stripped) != 1 || stripped[0] != "api.openai.com" {
			t.Errorf("stripped = %v, want [api.openai.com]", stripped)
		}
	})
}

// envToMap converts []string env to map for easier testing
func envToMap(env []string) map[string]string {
	m := make(map[string]string)
	for _, pair := range env {
		parts := strings.SplitN(pair, "=", 2)
		if len(parts) == 2 {
			m[parts[0]] = parts[1]
		}
	}
	return m
}
