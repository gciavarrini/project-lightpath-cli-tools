package forge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newGitLabTestServer serves a fake GitLab REST API for one project
// ("acme/app"), recording requests for assertions.
func newGitLabTestServer(t *testing.T) (*httptest.Server, *gitlabRecorder) {
	t.Helper()
	rec := &gitlabRecorder{t: t}
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v4/projects/acme%2Fapp/merge_requests", func(w http.ResponseWriter, r *http.Request) {
		rec.checkAuth(r)
		switch r.Method {
		case http.MethodGet:
			if rec.openBranch != "" && r.URL.Query().Get("source_branch") == rec.openBranch &&
				r.URL.Query().Get("state") == "opened" {
				writeJSON(t, w, []glMR{{
					IID:    7,
					WebURL: "https://gitlab.example.com/acme/app/-/merge_requests/7",
					State:  "opened",
					Title:  "Remediate CVE-2026-1234",
				}})
				return
			}
			writeJSON(t, w, []glMR{})
		case http.MethodPost:
			var body map[string]string
			readJSON(t, r, &body)
			rec.created = body
			writeJSON(t, w, glMR{
				IID:    42,
				WebURL: "https://gitlab.example.com/acme/app/-/merge_requests/42",
				State:  "opened",
				Title:  body["title"],
			})
		default:
			t.Errorf("unexpected method %s on /merge_requests", r.Method)
		}
	})

	mux.HandleFunc("/api/v4/projects/acme%2Fapp/merge_requests/7", func(w http.ResponseWriter, r *http.Request) {
		rec.checkAuth(r)
		if r.Method != http.MethodPut {
			t.Errorf("unexpected method %s on /merge_requests/7", r.Method)
		}
		var body map[string]string
		readJSON(t, r, &body)
		rec.updated = body
		writeJSON(t, w, glMR{
			IID:    7,
			WebURL: "https://gitlab.example.com/acme/app/-/merge_requests/7",
			State:  "opened",
			Title:  body["title"],
		})
	})

	// Nested-group project, to prove the path escaping.
	mux.HandleFunc("/api/v4/projects/group%2Fsub%2Fapp/merge_requests", func(w http.ResponseWriter, r *http.Request) {
		rec.checkAuth(r)
		writeJSON(t, w, []glMR{})
	})

	// A project that always rejects, to see auth failures surface.
	mux.HandleFunc("/api/v4/projects/denied%2Fapp/merge_requests", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		writeBody(t, w, `{"message":"401 Unauthorized"}`)
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, rec
}

type gitlabRecorder struct {
	t          *testing.T
	openBranch string // source branch with an open MR; empty = none open
	created    map[string]string
	updated    map[string]string
}

func (rec *gitlabRecorder) checkAuth(r *http.Request) {
	if got := r.Header.Get("PRIVATE-TOKEN"); got != "sekrit" {
		rec.t.Errorf("PRIVATE-TOKEN header = %q, want sekrit", got)
	}
}

func TestGitLabFindOpenPRFound(t *testing.T) {
	srv, rec := newGitLabTestServer(t)
	rec.openBranch = "remediation/cve-2026-1234"

	g := NewGitLab(srv.URL, "sekrit", "acme/app")
	pr, err := g.FindOpenPR(context.Background(), "remediation/cve-2026-1234")
	if err != nil {
		t.Fatalf("FindOpenPR: %v", err)
	}
	if pr.Number != 7 || pr.State != "opened" ||
		pr.URL != "https://gitlab.example.com/acme/app/-/merge_requests/7" {
		t.Errorf("got %+v", pr)
	}
}

func TestGitLabFindOpenPRNone(t *testing.T) {
	srv, _ := newGitLabTestServer(t)
	g := NewGitLab(srv.URL, "sekrit", "acme/app")
	if _, err := g.FindOpenPR(context.Background(), "remediation/other"); err != ErrNoOpenPR {
		t.Errorf("got %v, want ErrNoOpenPR", err)
	}
}

func TestGitLabCreatePRFieldNames(t *testing.T) {
	srv, rec := newGitLabTestServer(t)
	g := NewGitLab(srv.URL, "sekrit", "acme/app")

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
	// GitLab's field names, not GitHub's: description, source_branch,
	// target_branch. A silent mix-up opens an MR with an empty description
	// and no branch.
	for k, v := range map[string]string{
		"title":         "Remediate CVE-2026-1234",
		"description":   "body",
		"source_branch": "remediation/cve-2026-1234",
		"target_branch": "main",
	} {
		if rec.created[k] != v {
			t.Errorf("created MR %s = %q, want %q", k, rec.created[k], v)
		}
	}
	if _, ok := rec.created["body"]; ok {
		t.Error("payload contains GitHub's body field")
	}
}

func TestGitLabUpdatePR(t *testing.T) {
	srv, rec := newGitLabTestServer(t)
	g := NewGitLab(srv.URL, "sekrit", "acme/app")

	pr, err := g.UpdatePR(context.Background(), 7, "new title", "new body")
	if err != nil {
		t.Fatalf("UpdatePR: %v", err)
	}
	if pr.Number != 7 {
		t.Errorf("got %+v", pr)
	}
	if rec.updated["title"] != "new title" || rec.updated["description"] != "new body" {
		t.Errorf("update payload = %v", rec.updated)
	}
}

func TestGitLabNestedProjectPath(t *testing.T) {
	srv, _ := newGitLabTestServer(t)
	g := NewGitLab(srv.URL, "sekrit", "group/sub/app")
	if _, err := g.FindOpenPR(context.Background(), "any"); err != ErrNoOpenPR {
		t.Errorf("nested project path: %v", err)
	}
}

func TestGitLabAuthErrorIsClear(t *testing.T) {
	srv, _ := newGitLabTestServer(t)
	g := NewGitLab(srv.URL, "sekrit", "denied/app")

	_, err := g.CreatePR(context.Background(), CreateRequest{Title: "t", Head: "h", Base: "main"})
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"401", "401 Unauthorized"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

// The public-instance default URL must land on the v4 API root.
func TestGitLabDefaultAPIURL(t *testing.T) {
	g := NewGitLab("", "t", "acme/app")
	if !strings.HasPrefix(g.apiURL, "https://gitlab.com/api/v4") {
		t.Errorf("apiURL = %q", g.apiURL)
	}
}
