package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestKnownHashesAndEmpty(t *testing.T) {
	dir := t.TempDir()
	result, err := analyze(fixture(t, dir, "abc.txt", []byte("abc")), 3)
	if err != nil {
		t.Fatal(err)
	}
	if result.SHA256 != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" ||
		result.SHA512 != "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f" ||
		result.Bytes != 3 || result.Entropy < 1.5849 || result.Entropy > 1.5851 {
		t.Fatalf("unexpected analysis: %+v", result)
	}
	empty, err := analyze(fixture(t, dir, "empty", nil), 0)
	if err != nil || empty.Format != "Empty" || empty.Entropy != 0 {
		t.Fatal(empty, err)
	}
}

func TestSignaturesAndMetadata(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewGray(image.Rect(0, 0, 2, 3))); err != nil {
		t.Fatal(err)
	}
	result, err := analyze(fixture(t, dir, "photo.txt", buf.Bytes()), 1<<20)
	if err != nil || result.Format != "PNG" || len(result.Indicators) != 1 || !strings.Contains(strings.Join(result.Metadata, " "), "2 × 3") {
		t.Fatal(result, err)
	}
	pe := make([]byte, 70024)
	copy(pe, "MZ")
	binary.LittleEndian.PutUint32(pe[60:], 70000)
	copy(pe[70000:], "PE\x00\x00")
	result, err = analyze(fixture(t, dir, "app.exe", pe), 1<<20)
	if err != nil || result.Format != "Windows PE" {
		t.Fatal(result, err)
	}
	copy(pe[70000:], "xxxx")
	if s := identify(pe[:64], bytes.NewReader(pe), int64(len(pe))); s.name == "Windows PE" {
		t.Fatal("accepted invalid PE marker")
	}
}

func TestEntropyAndLimits(t *testing.T) {
	dir := t.TempDir()
	data := make([]byte, 256*2048)
	for i := range data {
		data[i] = byte(i)
	}
	path := fixture(t, dir, "uniform", data)
	result, err := analyze(path, int64(len(data)))
	if err != nil || result.Entropy != 8 || len(result.Indicators) != 1 {
		t.Fatal(result, err)
	}
	if _, err = analyze(path, 1024); err == nil {
		t.Fatal("size limit ignored")
	}
	r := scan([]string{dir}, 1024, 1, &bytes.Buffer{})
	if len(r.Errors) != 1 || len(r.Files) != 0 {
		t.Fatal(r)
	}
}

func TestBatchReportsAndEscaping(t *testing.T) {
	input, out := t.TempDir(), t.TempDir()
	body := []byte("<script>alert('fixture')</script>")
	path := fixture(t, input, "one.txt", body)
	fixture(t, input, "two.txt", body)
	htmlPath, jsonPath := filepath.Join(out, "report.html"), filepath.Join(out, "report.json")
	args := []string{"-html", htmlPath, "-json", jsonPath, input, path, filepath.Join(out, "missing")}
	var status bytes.Buffer
	if code := run(args, strings.NewReader(""), &status); code != 1 {
		t.Fatalf("%d %s", code, status.String())
	}
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var r Report
	if err = json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Files) != 2 || len(r.Errors) != 1 || r.Duplicates != 1 || r.Files[1].DuplicateOf != path {
		t.Fatal(r)
	}
	html, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(html, body) || !bytes.Contains(html, []byte("&lt;script&gt;")) {
		t.Fatal("excerpt escaping failed")
	}
	_, tail, ok := strings.Cut(string(html), "<script>")
	script, _, end := strings.Cut(tail, "</script>")
	digest := sha256.Sum256([]byte(script))
	if !ok || !end || !strings.Contains(string(html), "sha256-"+base64.StdEncoding.EncodeToString(digest[:])) {
		t.Fatal("inline script CSP hash mismatch")
	}
	if code := run(args, nil, &status); code != 2 {
		t.Fatal("overwrote existing report")
	}
}

func TestInteractive(t *testing.T) {
	dir := t.TempDir()
	path := fixture(t, dir, "sample", []byte("sample"))
	var status bytes.Buffer
	if code := run([]string{"-html", filepath.Join(dir, "out.html")}, strings.NewReader(path+"\n"), &status); code != 0 {
		t.Fatal(code, status.String())
	}
}
