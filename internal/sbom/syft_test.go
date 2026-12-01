package sbom

import (
	"errors"
	"io"
	"strings"
	"testing"
)

// recorded is a fake runner: it notes every invocation and can fail on
// demand, so RunScans is covered without syft on PATH.
type recorded struct {
	calls  [][]string
	dirs   []string
	envs   [][]string
	failOn string
}

func (r *recorded) install(t *testing.T) {
	t.Helper()
	orig := run
	run = func(dir string, env []string, stdout, stderr io.Writer, name string, args ...string) error {
		call := append([]string{name}, args...)
		r.calls = append(r.calls, call)
		r.dirs = append(r.dirs, dir)
		r.envs = append(r.envs, env)
		if r.failOn != "" && strings.Contains(strings.Join(call, " "), r.failOn) {
			return errors.New("syft exploded")
		}
		return nil
	}
	t.Cleanup(func() { run = orig })
}

func TestRunScansSequence(t *testing.T) {
	var r recorded
	r.install(t)

	scans := []Scan{
		{Scheme: "dir", Path: "/src", Output: "/out/source.json"},
		{Scheme: "oci-dir", Path: "/layout", Output: "/out/image.json"},
	}
	if err := RunScans(scans, "/src", io.Discard, io.Discard); err != nil {
		t.Fatalf("RunScans: %v", err)
	}
	if len(r.calls) != 2 {
		t.Fatalf("got %d syft invocations, want 2", len(r.calls))
	}
	want := []string{
		"syft dir:/src --output cyclonedx-json@1.6=/out/source.json",
		"syft oci-dir:/layout --output cyclonedx-json@1.6=/out/image.json",
	}
	for i, w := range want {
		if got := strings.Join(r.calls[i], " "); got != w {
			t.Errorf("call %d = %q, want %q", i, got, w)
		}
	}
	for _, dir := range r.dirs {
		if dir != "/src" {
			t.Errorf("working dir = %q, want /src", dir)
		}
	}
	for _, env := range r.envs {
		if !hasEnv(env, "SYFT_CHECK_FOR_APP_UPDATE=false") {
			t.Errorf("env lacks SYFT_CHECK_FOR_APP_UPDATE=false: %v", env)
		}
	}
}

func hasEnv(env []string, want string) bool {
	for _, e := range env {
		if e == want {
			return true
		}
	}
	return false
}

func TestRunScansValidatesFirst(t *testing.T) {
	var r recorded
	r.install(t)

	err := RunScans([]Scan{{Scheme: "registry", Path: "/x", Output: "/y"}}, "/src", io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "unsupported scan scheme") {
		t.Fatalf("err = %v, want unsupported scan scheme", err)
	}
	if len(r.calls) != 0 {
		t.Errorf("ran %d invocations before validating, want 0", len(r.calls))
	}
}

func TestRunScansStopsAtFirstFailure(t *testing.T) {
	var r recorded
	r.failOn = "/src"
	r.install(t)

	scans := []Scan{
		{Scheme: "dir", Path: "/src", Output: "/out/source.json"},
		{Scheme: "oci-dir", Path: "/layout", Output: "/out/image.json"},
	}
	err := RunScans(scans, "/src", io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "syft dir:/src") {
		t.Fatalf("err = %v, want failure naming the first scan", err)
	}
	if len(r.calls) != 1 {
		t.Errorf("ran %d invocations after a failure, want 1", len(r.calls))
	}
}
