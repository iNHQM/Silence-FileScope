package main

import (
	"bufio"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const version = "1.0.0"

//go:embed report.html
var assets embed.FS
var page = makePage()

func makePage() *template.Template {
	data, err := assets.ReadFile("report.html")
	if err != nil {
		panic(err)
	}
	source := strings.ReplaceAll(string(data), "\r\n", "\n")
	_, tail, ok := strings.Cut(source, "<script>")
	script, _, end := strings.Cut(tail, "</script>")
	if !ok || !end {
		panic("missing embedded report script")
	}
	sum := sha256.Sum256([]byte(script))
	source = strings.Replace(source, "SCRIPTHASH", base64.StdEncoding.EncodeToString(sum[:]), 1)
	return template.Must(template.New("report").Parse(source))
}

type Problem struct{ Path, Reason string }
type Report struct {
	Version, Started, Duration string
	Files                      []File
	Errors                     []Problem
	Flagged, Duplicates        int
	Bands                      [8]int
}

func pathKey(path string) string {
	path = filepath.Clean(path)
	if runtime.GOOS == "windows" {
		return strings.ToLower(path)
	}
	return path
}

func scan(paths []string, limit int64, maxEntries int, progress io.Writer) Report {
	start := time.Now()
	report := Report{Version: version, Started: start.UTC().Format(time.RFC3339), Files: []File{}, Errors: []Problem{}}
	seen, first := map[string]bool{}, map[string]string{}
	entries := 0
	for _, root := range paths {
		absolute, err := filepath.Abs(root)
		if err != nil {
			report.Errors = append(report.Errors, Problem{root, err.Error()})
			continue
		}
		err = filepath.WalkDir(absolute, func(path string, d os.DirEntry, e error) error {
			entries++
			if entries > maxEntries {
				return fmt.Errorf("scan entry limit reached (%d)", maxEntries)
			}
			if e != nil {
				report.Errors = append(report.Errors, Problem{path, e.Error()})
				return nil
			}
			if d.IsDir() {
				return nil
			}
			key := pathKey(path)
			if seen[key] {
				return nil
			}
			seen[key] = true
			fmt.Fprintf(progress, "Scanning %q\n", path)
			file, e := analyze(path, limit)
			if e != nil {
				report.Errors = append(report.Errors, Problem{path, e.Error()})
				return nil
			}
			if prior, ok := first[file.SHA256]; ok {
				file.DuplicateOf = prior
				report.Duplicates++
			} else {
				first[file.SHA256] = path
			}
			if len(file.Indicators) > 0 {
				report.Flagged++
			}
			report.Bands[min(7, int(file.Entropy))]++
			report.Files = append(report.Files, file)
			return nil
		})
		if err != nil {
			report.Errors = append(report.Errors, Problem{absolute, err.Error()})
		}
		if entries > maxEntries {
			break
		}
	}
	report.Duration = time.Since(start).Round(time.Millisecond).String()
	return report
}

// Write only to a new destination. Delete a partial report on an encoding or close error.
func writeNew(path string, write func(io.Writer) error) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	buf := bufio.NewWriter(f)
	err = write(buf)
	if err == nil {
		err = buf.Flush()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

func run(args []string, input io.Reader, status io.Writer) int {
	flags := flag.NewFlagSet("filescope", flag.ContinueOnError)
	flags.SetOutput(status)
	html := flags.String("html", "", "new offline HTML report path (default: timestamped filename)")
	js := flags.String("json", "", "optional new JSON output path")
	limit := flags.Int64("max-mib", 4096, "maximum MiB per file (1–1048576)")
	entries := flags.Int("max-entries", 10000, "maximum visited entries (1–100000)")
	showVersion := flags.Bool("version", false, "show version")
	flags.Usage = func() {
		fmt.Fprintln(status, "Silence FileScope • filescope [options] [--] [file or directory ...]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	fmt.Fprintf(status, "SILENCE / FileScope %s\n", version)
	if *showVersion {
		return 0
	}
	if *limit < 1 || *limit > 1048576 || *entries < 1 || *entries > 100000 {
		fmt.Fprintln(status, "Invalid scan limit; see -help")
		return 2
	}
	paths := flags.Args()
	if len(paths) == 0 {
		fmt.Fprint(status, "File or directory: ")
		line, err := bufio.NewReader(input).ReadString('\n')
		path := strings.Trim(strings.TrimSpace(line), "\"")
		if path == "" || (err != nil && err != io.EOF) {
			fmt.Fprintln(status, "A path is required")
			return 2
		}
		paths = []string{path}
	}
	if *html == "" {
		*html = "filescope-" + time.Now().UTC().Format("20060102-150405.000000000") + ".html"
	}
	dest := map[string]bool{}
	for _, p := range []string{*html, *js} {
		if p == "" {
			continue
		}
		abs, err := filepath.Abs(p)
		if err != nil || dest[pathKey(abs)] {
			fmt.Fprintln(status, "Invalid or repeated output path")
			return 2
		}
		dest[pathKey(abs)] = true
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			fmt.Fprintf(status, "Output unavailable or already exists: %q\n", p)
			return 2
		}
	}
	report := scan(paths, *limit<<20, *entries, status)
	for _, problem := range report.Errors {
		fmt.Fprintf(status, "Skipped %q: %q\n", problem.Path, problem.Reason)
	}
	if err := writeNew(*html, func(w io.Writer) error { return page.Execute(w, report) }); err != nil {
		fmt.Fprintf(status, "HTML report failed: %q\n", err.Error())
		return 2
	}
	fmt.Fprintf(status, "HTML report: %q\n", *html)
	if *js != "" {
		if err := writeNew(*js, func(w io.Writer) error { enc := json.NewEncoder(w); enc.SetIndent("", "  "); return enc.Encode(report) }); err != nil {
			fmt.Fprintf(status, "JSON report failed: %q\n", err.Error())
			return 2
		}
		fmt.Fprintf(status, "JSON report: %q\n", *js)
	}
	fmt.Fprintf(status, "%d analyzed, %d flagged, %d errors in %s\n", len(report.Files), report.Flagged, len(report.Errors), report.Duration)
	if len(report.Errors) > 0 {
		return 1
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stderr)) }
