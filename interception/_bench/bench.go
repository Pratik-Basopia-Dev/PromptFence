// Go stdlib regexp benchmark: scan one input against N patterns.
// Two modes: "seq" (N separate regexps, linear in N) and "alt" (one big alternation).
// Usage: bench <patterns_file> <input_file> <seq|alt>
package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

func readLines(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "usage: bench patterns input seq|alt")
		os.Exit(2)
	}
	pats := readLines(os.Args[1])
	inb, err := os.ReadFile(os.Args[2])
	if err != nil {
		panic(err)
	}
	mode := os.Args[3]
	N := len(pats)
	inputBytes := len(inb)

	const workCapBytes = 64 * 1024 * 1024 // cap engine-bytes for one measured pass

	switch mode {
	case "alt":
		t0 := time.Now()
		re := regexp.MustCompile(strings.Join(pats, "|"))
		compileMs := float64(time.Since(t0).Microseconds()) / 1000.0

		matches := len(re.FindAllIndex(inb, -1)) // warmup + count
		var iters int
		var matchesN int
		b0 := time.Now()
		for time.Since(b0).Seconds() < 1.0 && iters < 500 {
			matchesN = len(re.FindAllIndex(inb, -1))
			iters++
		}
		el := time.Since(b0).Seconds()
		mbps := float64(inputBytes) * float64(iters) / (1024 * 1024) / el
		perScanMs := el / float64(iters) * 1000.0
		_ = matches
		fmt.Printf("engine=go-alt patterns=%d input_bytes=%d compile_ms=%.2f per_scan_ms=%.4f mbps=%.1f matches=%d iters=%d\n",
			N, inputBytes, compileMs, perScanMs, mbps, matchesN, iters)

	case "seq":
		t0 := time.Now()
		res := make([]*regexp.Regexp, N)
		for i, p := range pats {
			res[i] = regexp.MustCompile(p)
		}
		compileMs := float64(time.Since(t0).Microseconds()) / 1000.0

		// Bound work: scan at most maxPat patterns over the full input in one measured pass,
		// then extrapolate the per-full-scan time to all N (cost is linear in N).
		maxPat := N
		if inputBytes > 0 {
			cap := workCapBytes / inputBytes
			if cap < 1 {
				cap = 1
			}
			if cap < maxPat {
				maxPat = cap
			}
		}
		var matches int
		b0 := time.Now()
		for i := 0; i < maxPat; i++ {
			matches += len(res[i].FindAllIndex(inb, -1))
		}
		el := time.Since(b0).Seconds()
		perPatMs := el / float64(maxPat) * 1000.0
		fullScanMs := perPatMs * float64(N) // time to scan input once vs all N patterns
		// throughput as input-bytes/sec when scanning once against all N patterns
		mbps := float64(inputBytes) / (1024 * 1024) / (fullScanMs / 1000.0)
		extrap := ""
		if maxPat < N {
			extrap = fmt.Sprintf(" (extrapolated from %d/%d patterns)", maxPat, N)
		}
		fmt.Printf("engine=go-seq patterns=%d input_bytes=%d compile_ms=%.2f per_scan_ms=%.4f mbps=%.1f matches~=%d%s\n",
			N, inputBytes, compileMs, fullScanMs, mbps, matches, extrap)

	default:
		fmt.Fprintln(os.Stderr, "mode must be seq or alt")
		os.Exit(2)
	}
}
