package forge

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newGitHubTestServer serves a fake GitHub REST API for one repository
// ("acme/app"), recording requests for assertions.
func newGitHubTestServer(t *testing.T) (*httptest.Server, *githubRecorder) {
	t.Helper()
	rec := &githubRecorder{t: t}
	mux := http.NewServeMux()

	// List PRs filtered by head. The query string is part of the pattern, so
	// the test controls exactly which head branch is being looked up.
	mux.HandleFunc("/repos/acme/app/pulls", func(w http.ResponseWriter, r *http.Request) {
		rec.checkAuth(r)
		switch r.Method {
		case http.MethodGet:
			head := r.URL.Query().Get("head")
			if rec.openHead != "" && head == rec.openHead {
				writeJSON(t, w, []ghPR{{
					Number:  7,
					HTMLURL: "https://github.com/acme/app/pull/7",
					State:   "open",
					Title:   "Remediate CVE-2026-1234: bump org.foo:bar",
					Head: struct {
						Ref string `json:"ref"`
					}{Ref: "remediation/cve-2026-1234-org.foo-bar"},
				}})
				return
			}
			writeJSON(t, w, []ghPR{})
		case http.MethodPost:
			var body map[string]string
			readJSON(t, r, &body)
			rec.created = body
			writeJSON(t, w, ghPR{
				Number:  42,
				HTMLURL: "https://github.com/acme/app/pull/42",
				State:   "open",
				Title:   body["title"],
			})
		default:
			t.Errorf("unexpected method %s on /pulls", r.Method)
		}
	})

	mux.HandleFunc("/repos/acme/app/pulls/7", func(w http.ResponseWriter, r *http.Request) {
		rec.checkAuth(r)
		if r.Method != http.MethodPatch {
			t.Errorf("unexpected method %s on /pulls/7", r.Method)
		}
		var body map[string]string
		readJSON(t, r, &body)
		rec.updated = body
		writeJSON(t, w, ghPR{
			Number:  7,
			HTMLURL: "https://github.com/acme/app/pull/7",
			State:   "open",
			Title:   body["title"],
		})
	})

	// An endpoint that always rejects, to see auth failures surface.
	mux.HandleFunc("/repos/acme/denied/pulls", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		writeBody(t, w, `{"message":"Bad credentials"}`)
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, rec
}

type githubRecorder struct {
	t        *testing.T
	openHead string // head branch with an open PR; empty = none open
	created  map[string]string
	updated  map[string]string
}

func (rec *githubRecorder) checkAuth(r *http.Request) {
	if got := r.Header.Get("Authorization"); got != "Bearer sekrit" {
		rec.t.Errorf("Authorization header = %q, want Bearer sekret", got)
	}
}

func writeJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Fatalf("encoding response: %v", err)
	}
}

// writeBody writes a fixed response body, reporting a failed write to the
// test rather than discarding it: a fixture that fails to answer is a broken
// fixture, not a passing test.
func writeBody(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()
	if _, err := io.WriteString(w, body); err != nil {
		t.Errorf("writing response body: %v", err)
	}
}

func readJSON(t *testing.T, r *http.Request, v any) {
	t.Helper()
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		t.Fatalf("decoding request body: %v", err)
	}
}

func TestGitHubFindOpenPRFound(t *testing.T) {
	srv, rec := newGitHubTestServer(t)
	rec.openHead = "acme:remediation/cve-2026-1234-org.foo-bar"

	g := NewGitHub(srv.URL, "sekrit", "acme/app")
	pr, err := g.FindOpenPR(context.Background(), "remediation/cve-2026-1234-org.foo-bar")
	if err != nil {
		t.Fatalf("FindOpenPR: %v", err)
	}
	if pr.Number != 7 || pr.URL != "https://github.com/acme/app/pull/7" || pr.State != "open" {
		t.Errorf("got %+v", pr)
	}
}

func TestGitHubFindOpenPRNone(t *testing.T) {
	srv, _ := newGitHubTestServer(t)
	g := NewGitHub(srv.URL, "sekrit", "acme/app")
	_, err := g.FindOpenPR(context.Background(), "remediation/other")
	if err != ErrNoOpenPR {
		t.Errorf("got %v, want ErrNoOpenPR", err)
	}
}

func TestGitHubCreatePR(t *testing.T) {
	srv, rec := newGitHubTestServer(t)
	g := NewGitHub(srv.URL, "sekrit", "acme/app")

	pr, err := g.CreatePR(context.Background(), CreateRequest{
		Title: "Remediate CVE-2026-1234",
		Body:  "body",
		Head:  "remediation/cve-2026-1234",
		Base:  "main",
	})
	if err != nil {
		t.Fatalf("CreatePR: %v", err)
	}
	if pr.Number != 42 || pr.URL == "" {
		t.Errorf("got %+v", pr)
	}
	want := map[string]string{
		"title": "Remediate CVE-2026-1234",
		"body":  "body",
		"head":  "remediation/cve-2026-1234",
		"base":  "main",
	}
	for k, v := range want {
		if rec.created[k] != v {
			t.Errorf("created PR %s = %q, want %q", k, rec.created[k], v)
		}
	}
}

func TestGitHubUpdatePR(t *testing.T) {
	srv, rec := newGitHubTestServer(t)
	g := NewGitHub(srv.URL, "sekrit", "acme/app")

	pr, err := g.UpdatePR(context.Background(), 7, "new title", "new body")
	if err != nil {
		t.Fatalf("UpdatePR: %v", err)
	}
	if pr.Number != 7 {
		t.Errorf("got %+v", pr)
	}
	if rec.updated["title"] != "new title" || rec.updated["body"] != "new body" {
		t.Errorf("update payload = %v", rec.updated)
	}
}

func TestGitHubAuthErrorIsClear(t *testing.T) {
	srv, _ := newGitHubTestServer(t)
	g := NewGitHub(srv.URL, "sekrit", "acme/denied")

	_, err := g.CreatePR(context.Background(), CreateRequest{Title: "t", Head: "h", Base: "main"})
	if err == nil {
		t.Fatal("expected an error")
	}
	// The failure must name the status and GitHub's message, so an expired
	// token is diagnosable from the task log alone.
	for _, want := range []string{"401", "Bad credentials"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}
