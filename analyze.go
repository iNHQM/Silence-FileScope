package main

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type File struct {
	Path, Format, MIME, Modified, Mode string
	Bytes                              int64
	Entropy                            float64
	MD5, SHA1, SHA256, SHA512          string
	Metadata, Indicators, Strings      []string
	DuplicateOf                        string
}

type signature struct{ name, mime, suffixes, magic string }

var signatures = []signature{
	{"PNG", "image/png", ".png", "\x89PNG\r\n\x1a\n"},
	{"JPEG", "image/jpeg", ".jpg .jpeg .jpe .jfif", "\xff\xd8\xff"},
	{"GIF", "image/gif", ".gif", "GIF89a"},
	{"GIF", "image/gif", ".gif", "GIF87a"},
	{"PDF", "application/pdf", ".pdf", "%PDF-"},
	{"ZIP container", "application/zip", ".zip .jar .docx .xlsx .pptx .apk .epub .odt .ods .vsix .whl", "PK\x03\x04"},
	{"ZIP container", "application/zip", ".zip", "PK\x05\x06"},
	{"GZIP", "application/gzip", ".gz .tgz", "\x1f\x8b\x08"},
	{"7-Zip", "application/x-7z-compressed", ".7z", "7z\xbc\xaf\x27\x1c"},
	{"ELF", "application/x-elf", "", "\x7fELF"},
	{"SQLite", "application/vnd.sqlite3", ".db .sqlite .sqlite3", "SQLite format 3\x00"},
}

func identify(prefix []byte, r io.ReaderAt, size int64) signature {
	if bytes.HasPrefix(prefix, []byte("MZ")) && len(prefix) >= 64 {
		offset := int64(binary.LittleEndian.Uint32(prefix[60:64]))
		var header [24]byte
		if offset >= 64 && offset <= size-24 {
			if _, err := r.ReadAt(header[:], offset); err == nil && string(header[:4]) == "PE\x00\x00" {
				return signature{"Windows PE", "application/vnd.microsoft.portable-executable", ".exe .dll .sys .scr .ocx .cpl .efi .pyd", ""}
			}
		}
	}
	for _, s := range signatures {
		if bytes.HasPrefix(prefix, []byte(s.magic)) {
			return s
		}
	}
	if len(prefix) == 0 {
		return signature{"Empty", "application/octet-stream", "", ""}
	}
	return signature{"Unrecognized signature", http.DetectContentType(prefix), "", ""}
}

var printable = regexp.MustCompile("[ -~]{6,}")

func analyze(path string, limit int64) (File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return File{}, err
	}
	if !before.Mode().IsRegular() || before.Size() > limit {
		return File{}, fmt.Errorf("non-regular file or exceeds byte limit")
	}
	f, err := os.Open(path)
	if err != nil {
		return File{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return File{}, err
	}
	if !os.SameFile(before, info) || !info.Mode().IsRegular() || info.Size() > limit {
		return File{}, fmt.Errorf("file changed before opening")
	}

	h1, h2, h3, h4 := md5.New(), sha1.New(), sha256.New(), sha512.New()
	hashes := io.MultiWriter(h1, h2, h3, h4)
	var counts [256]int64
	var total int64
	buf := make([]byte, 128*1024)
	var prefix []byte
	reader := io.LimitReader(f, info.Size()+1)
	for {
		n, readErr := reader.Read(buf)
		data := buf[:n]
		total += int64(n)
		hashes.Write(data)
		for _, b := range data {
			counts[b]++
		}
		if len(prefix) < 65536 {
			prefix = append(prefix, data[:min(n, 65536-len(prefix))]...)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return File{}, readErr
		}
	}
	s := identify(prefix, f, total)
	out := File{Path: path, Format: s.name, MIME: s.mime, Bytes: total, Modified: info.ModTime().UTC().Format(time.RFC3339Nano), Mode: info.Mode().String(),
		MD5: fmt.Sprintf("%x", h1.Sum(nil)), SHA1: fmt.Sprintf("%x", h2.Sum(nil)), SHA256: fmt.Sprintf("%x", h3.Sum(nil)), SHA512: fmt.Sprintf("%x", h4.Sum(nil))}
	for _, count := range counts {
		if count > 0 {
			p := float64(count) / float64(total)
			out.Entropy -= p * math.Log2(p)
		}
	}
	ext := strings.ToLower(filepath.Ext(path))
	if s.suffixes != "" && ext != "" && !strings.Contains(" "+s.suffixes+" ", " "+ext+" ") {
		out.Indicators = append(out.Indicators, "Extension differs from known suffixes for "+s.name)
	}
	if total >= 4096 && out.Entropy >= 7.5 {
		out.Indicators = append(out.Indicators, "High byte entropy; compressed or encrypted data can produce this result")
	}
	if strings.ContainsAny(filepath.Base(path), "\u202a\u202b\u202d\u202e\u2066\u2067\u2068") {
		out.Indicators = append(out.Indicators, "Filename contains bidirectional formatting controls")
	}
	if s.name == "Windows PE" {
		offset := int64(binary.LittleEndian.Uint32(prefix[60:64]))
		var coff [24]byte
		if _, err := f.ReadAt(coff[:], offset); err != nil {
			return File{}, err
		}
		out.Metadata = append(out.Metadata, fmt.Sprintf("COFF machine 0x%04x, %d declared sections", binary.LittleEndian.Uint16(coff[4:6]), binary.LittleEndian.Uint16(coff[6:8])))
	}
	if s.name == "PNG" || s.name == "GIF" || s.name == "JPEG" {
		if c, _, e := image.DecodeConfig(bytes.NewReader(prefix)); e == nil {
			out.Metadata = append(out.Metadata, fmt.Sprintf("Dimensions %d × %d px", c.Width, c.Height))
		} else {
			out.Metadata = append(out.Metadata, "Dimensions unavailable from the first 64 KiB")
		}
	}
	for _, m := range printable.FindAllIndex(prefix, 8) {
		out.Strings = append(out.Strings, string(prefix[m[0]:min(m[1], m[0]+96)]))
	}
	after, err := f.Stat()
	if err != nil {
		return File{}, err
	}
	if total != info.Size() || after.Size() != total || !after.ModTime().Equal(info.ModTime()) {
		return File{}, fmt.Errorf("file changed during scan")
	}
	return out, nil
}
