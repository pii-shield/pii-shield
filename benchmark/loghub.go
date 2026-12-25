//go:build ignore

// Command loghub counts the lines that the scanner changes in 16 public log
// samples. The samples hold no planted secrets, so nearly every changed line is
// a false positive.
//
//	go run benchmark/loghub.go            # counts per system and per detector
//	go run benchmark/loghub.go -show 5    # and five changed lines per system
//	go run benchmark/loghub.go -max 4156  # fail when more lines than that change
//
// The samples come from Loghub (https://github.com/logpai/loghub), 2,000 lines
// each, at a pinned commit. They are downloaded on the first run into a cache
// directory and are not part of this repository: their license asks to cite
// Jieming Zhu et al., "Loghub: A Large Collection of System Log Datasets for
// AI-driven Log Analytics", ISSRE 2023.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pii-shield/pii-shield/v3/pkg/scanner"
)

const (
	commit  = "dd61d0952749ee7963bde24220d1be5ede023033"
	baseURL = "https://raw.githubusercontent.com/logpai/loghub/" + commit
	rounds  = 3 // the fastest one counts
)

// Rules are written while looking at the tune group only. The check group shows
// whether they hold on logs they were not written for.
var groups = []struct {
	name    string
	systems []string
}{
	{"tune", []string{"Android", "BGL", "HDFS", "Hadoop", "HealthApp", "Mac", "OpenStack", "Zookeeper"}},
	{"check", []string{"Apache", "HPC", "Linux", "OpenSSH", "Proxifier", "Spark", "Thunderbird", "Windows"}},
}

var marker = regexp.MustCompile(`\[HIDDEN:([^:\]]+):[^\]]*\]`)

func main() {
	log.SetFlags(0)
	cache, err := os.UserCacheDir()
	if err != nil {
		cache = os.TempDir()
	}
	dir := flag.String("dir", filepath.Join(cache, "pii-shield-loghub", commit[:8]), "directory with the samples; missing ones are downloaded")
	show := flag.Int("show", 0, "print this many changed lines per system")
	limit := flag.Int("max", -1, "exit with an error when more lines than this change")
	flag.Parse()

	// The defaults, whatever PII_* variables are set, with a fixed salt so that
	// two runs give the same markers.
	cfg := scanner.DefaultConfig()
	cfg.Salt = []byte("loghub-false-positive-benchmark")
	cfg.EntityTypeLabels = true
	s := scanner.NewScanner(cfg)

	var changed, total, size int
	var elapsed time.Duration
	detectors := map[string]int{}
	for _, g := range groups {
		groupChanged, groupTotal := 0, 0
		for _, system := range g.systems {
			lines, err := load(*dir, system)
			if err != nil {
				log.Fatal(err)
			}
			n := 0
			for _, line := range lines {
				size += len(line) + 1
				out := s.ScanAndRedactText(line)
				if out == line {
					continue
				}
				if n < *show {
					fmt.Printf("  - %s\n  + %s\n", line, out)
				}
				n++
				seen := map[string]bool{}
				for _, m := range marker.FindAllStringSubmatch(out, -1) {
					if !seen[m[1]] {
						seen[m[1]] = true
						detectors[m[1]]++
					}
				}
			}
			elapsed += fastest(s, lines)
			fmt.Printf("%-6s %-12s %6d of %d\n", g.name, system, n, len(lines))
			groupChanged += n
			groupTotal += len(lines)
		}
		fmt.Printf("%-6s %-12s %6d of %d (%.1f%%)\n\n", g.name, "all", groupChanged, groupTotal, percent(groupChanged, groupTotal))
		changed += groupChanged
		total += groupTotal
	}
	fmt.Printf("changed %d of %d lines (%.1f%%), %.1f MiB/s line by line on one core\n",
		changed, total, percent(changed, total), float64(size)/(1<<20)/elapsed.Seconds())

	names := make([]string, 0, len(detectors))
	for name := range detectors {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return detectors[names[i]] > detectors[names[j]] })
	fmt.Println("changed lines by detector (a line can count for several):")
	for _, name := range names {
		fmt.Printf("  %-10s %6d\n", name, detectors[name])
	}
	if *limit >= 0 && changed > *limit {
		log.Fatalf("%d changed lines, the limit is %d", changed, *limit)
	}
}

func percent(n, of int) float64 { return 100 * float64(n) / float64(of) }

func fastest(s *scanner.Scanner, lines []string) time.Duration {
	best := time.Duration(0)
	for i := 0; i < rounds; i++ {
		start := time.Now()
		for _, line := range lines {
			s.ScanAndRedactText(line)
		}
		if d := time.Since(start); i == 0 || d < best {
			best = d
		}
	}
	return best
}

// load returns the lines of one sample without their line endings.
func load(dir, system string) ([]string, error) {
	path := filepath.Join(dir, system+"_2k.log")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		if data, err = download(system); err == nil {
			if err = os.MkdirAll(dir, 0o755); err == nil {
				err = os.WriteFile(path, data, 0o644)
			}
		}
	}
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, "\r")
	}
	return lines, nil
}

func download(system string) ([]byte, error) {
	url := fmt.Sprintf("%s/%s/%s_2k.log", baseURL, system, system)
	client := http.Client{Timeout: time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return io.ReadAll(resp.Body)
}
