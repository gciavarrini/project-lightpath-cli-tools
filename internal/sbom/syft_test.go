package sbom

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunScansValidatesFirst(t *testing.T) {
	err := RunScans([]Scan{{Scheme: "registry", Path: "/x", Output: "/y"}}, "/src", io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "unsupported scan scheme") {
		t.Fatalf("err = %v, want unsupported scan scheme", err)
	}
}

// TestRunScansScanDir runs the real library over a small Go module, the
// way the pipeline scans a source checkout. No fake runner needed: there is
// no subprocess to intercept anymore.
func TestRunScansScanDir(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "go.mod"), "module example.com/demo\n\ngo 1.26\n")
	write(t, filepath.Join(dir, "main.go"), "package main\n\nfunc main() {}\n")
	out := filepath.Join(t.TempDir(), "sbom.json")

	err := RunScans([]Scan{{Scheme: "dir", Path: dir, Output: out}}, dir, io.Discard, io.Discard)
	if err != nil {
		t.Fatalf("RunScans: %v", err)
	}

	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("reading output: %v", err)
	}
	var doc struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Name string `json:"name"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if doc.BOMFormat != "CycloneDX" {
		t.Errorf("bomFormat = %q, want CycloneDX", doc.BOMFormat)
	}
	if doc.SpecVersion != "1.6" {
		t.Errorf("specVersion = %q, want 1.6", doc.SpecVersion)
	}
	if len(doc.Components) == 0 {
		t.Error("no components in the scanned SBOM")
	}
}

// TestRunScansStopsAtFirstFailure: a first scan over a missing path must
// fail the run before the second output is written.
func TestRunScansStopsAtFirstFailure(t *testing.T) {
	outDir := t.TempDir()
	scans := []Scan{
		{Scheme: "dir", Path: filepath.Join(outDir, "does-not-exist"), Output: filepath.Join(outDir, "first.json")},
		{Scheme: "dir", Path: outDir, Output: filepath.Join(outDir, "second.json")},
	}
	err := RunScans(scans, outDir, io.Discard, io.Discard)
	if err == nil {
		t.Fatal("expected an error for the missing scan path")
	}
	if _, statErr := os.Stat(filepath.Join(outDir, "second.json")); !os.IsNotExist(statErr) {
		t.Error("second output written despite first scan failing")
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}
