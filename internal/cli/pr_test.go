package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/project-lightpath/cli-tools/internal/forge"
)

// prTestEnv is a full `tssc pr create` environment with no network and no
// real forge: a git repo with a bare remote, and an httptest server playing
// the GitHub API.
type prTestEnv struct {
	t       *testing.T
	dir     string // the checkout
	results string // Tekton results dir

	srv      *httptest.Server
	forge    *fakeForge
	openHead string // when set, FindOpenPR reports an open PR for this head
}

func newPRTestEnv(t *testing.T) *prTestEnv {
	t.Helper()
	env := &prTestEnv{t: t, forge: &fakeForge{}}

	env.dir = t.TempDir()
	env.results = t.TempDir()

	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = env.dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-b", "main")
	write(t, filepath.Join(env.dir, "pom.xml"), "<project/>")
	write(t, filepath.Join(env.dir, "src", "test", "java", "ReproTest.java"), "test")
	run("add", "-A")
	run("commit", "-m", "init")

	// A file:// remote lets push work offline. Its URL cannot be parsed into
	// owner/repo, which is exactly what --slug exists for. The bare remote's
	// default branch must match the checkout's, or ls-remote HEAD reports
	// nothing and the default-branch probe fails.
	remote := t.TempDir()
	run("init", "--bare", "-b", "main", remote)
	run("remote", "add", "origin", remote)

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/acme/app/pulls", func(w http.ResponseWriter, r *http.Request) {
		env.forge.record(r)
		switch r.Method {
		case http.MethodGet:
			head := r.URL.Query().Get("head")
			if env.openHead != "" && head == env.openHead {
				writeBody(t, w, `[{"number":7,"html_url":"https://forge/acme/app/pull/7","state":"open","title":"t"}]`)
				return
			}
			writeBody(t, w, `[]`)
		case http.MethodPost:
			env.forge.createCalls++
			writeBody(t, w, `{"number":42,"html_url":"https://forge/acme/app/pull/42","state":"open"}`)
		}
	})
	mux.HandleFunc("/repos/acme/app/pulls/7", func(w http.ResponseWriter, r *http.Request) {
		env.forge.record(r)
		env.forge.updateCalls++
		writeBody(t, w, `{"number":7,"html_url":"https://forge/acme/app/pull/7","state":"open"}`)
	})

	// GitLab-shaped routes over the same repository, so the same environment
	// exercises either forge.
	mux.HandleFunc("/api/v4/projects/acme%2Fapp/merge_requests", func(w http.ResponseWriter, r *http.Request) {
		env.forge.record(r)
		switch r.Method {
		case http.MethodGet:
			if env.openHead != "" && r.URL.Query().Get("source_branch") == env.openHead {
				writeBody(t, w, `[{"iid":7,"web_url":"https://forge/acme/app/-/merge_requests/7","state":"opened"}]`)
				return
			}
			writeBody(t, w, `[]`)
		case http.MethodPost:
			env.forge.createCalls++
			writeBody(t, w, `{"iid":42,"web_url":"https://forge/acme/app/-/merge_requests/42","state":"opened"}`)
		}
	})
	mux.HandleFunc("/api/v4/projects/acme%2Fapp/merge_requests/7", func(w http.ResponseWriter, r *http.Request) {
		env.forge.record(r)
		env.forge.updateCalls++
		writeBody(t, w, `{"iid":7,"web_url":"https://forge/acme/app/-/merge_requests/7","state":"opened"}`)
	})
	env.srv = httptest.NewServer(mux)
	t.Cleanup(env.srv.Close)

	return env
}

type fakeForge struct {
	auth        []string
	createCalls int
	updateCalls int
	lastBody    map[string]string
}

func (f *fakeForge) record(r *http.Request) {
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	var body map[string]string
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.lastBody = body
}

// run executes the command with the standard flags of the remediation
// pipeline, on top of any overrides.
func (e *prTestEnv) run(extra ...string) (prResult, error) {
	e.t.Helper()

	args := []string{
		"pr", "create",
		"--repo", e.dir,
		"--cve", "CVE-2026-1234",
		"--package", "org.foo:bar",
		"--version", "1.2.3",
		"--ticket", "ACME-9",
		"--slug", "acme/app",
		"--api-url", e.srv.URL,
		"--token", "sekrit",
		"--results-dir", e.results,
	}
	args = append(args, extra...)

	var res prResult
	out, err := executeForTest(args)
	if err != nil {
		return res, err
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		e.t.Fatalf("decoding JSON output %q: %v", out, err)
	}
	return res, nil
}

// executeForTest runs the command tree with stdout captured, so the JSON
// result can be decoded and asserted on.
func executeForTest(args []string) (string, error) {
	root := NewRootCmd()
	var buf strings.Builder
	root.SetOut(&buf)
	root.SetArgs(append(args, "--json"))
	err := root.Execute()
	return buf.String(), err
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// writeBody writes a fixed HTTP response body, reporting a failed write to
// the test rather than discarding it: a fixture that fails to answer is a
// broken fixture, not a passing test.
func writeBody(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()
	if _, err := io.WriteString(w, body); err != nil {
		t.Errorf("writing response body: %v", err)
	}
}

func TestPRCreateOpensPRWithDeterministicBranch(t *testing.T) {
	env := newPRTestEnv(t)
	write(t, filepath.Join(env.dir, "pom.xml"), "<project>bumped</project>")

	res, err := env.run()
	if err != nil {
		t.Fatalf("pr create: %v", err)
	}

	// Deterministic branch from CVE + package.
	wantBranch := "remediation/cve-2026-1234-org.foo-bar"
	if res.Branch != wantBranch {
		t.Errorf("branch = %q, want %q", res.Branch, wantBranch)
	}
	if !res.Committed || !res.Pushed || res.Action != "created" {
		t.Errorf("result = %+v", res)
	}
	if res.PRNumber != 42 || res.PRURL == "" {
		t.Errorf("PR = %+v", res)
	}
	if env.forge.createCalls != 1 {
		t.Errorf("create calls = %d", env.forge.createCalls)
	}

	// The PR body carries the CVE, the package move, and the ticket.
	body := env.forge.lastBody["body"]
	for _, want := range []string{"CVE-2026-1234", "org.foo:bar", "1.2.3", "ACME-9"} {
		if !strings.Contains(body, want) {
			t.Errorf("PR body missing %q:\n%s", want, body)
		}
	}

	// Tekton results were emitted.
	assertResult(t, env.results, "pr-url", res.PRURL)
	assertResult(t, env.results, "pr-number", "42")

	// The branch was pushed to the remote (a bare repo, so --git-dir is the
	// remote's directory itself).
	cmd := exec.Command("git", "--git-dir", remoteURL(t, env), "rev-parse", "--verify", "refs/heads/"+wantBranch)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("remote does not hold the branch: %v\n%s", err, out)
	}
}

func TestPRCreateWithGitLabForge(t *testing.T) {
	env := newPRTestEnv(t)
	write(t, filepath.Join(env.dir, "pom.xml"), "<project>bumped</project>")

	res, err := env.run("--forge", "gitlab")
	if err != nil {
		t.Fatalf("pr create --forge gitlab: %v", err)
	}
	if res.Action != "created" || res.PRNumber != 42 {
		t.Errorf("result = %+v", res)
	}
	if !strings.HasPrefix(res.PRURL, "https://forge/acme/app/-/merge_requests/") {
		t.Errorf("PR URL = %q", res.PRURL)
	}
	// The MR payload must use GitLab's field names.
	if env.forge.lastBody["description"] == "" {
		t.Errorf("MR description missing: %v", env.forge.lastBody)
	}
	if env.forge.lastBody["source_branch"] != "remediation/cve-2026-1234-org.foo-bar" {
		t.Errorf("source_branch = %v", env.forge.lastBody["source_branch"])
	}

	// Idempotency holds on GitLab too: an open MR for the branch is updated,
	// not duplicated. GitLab matches on the bare branch name.
	env.openHead = "remediation/cve-2026-1234-org.foo-bar"
	res, err = env.run("--forge", "gitlab")
	if err != nil {
		t.Fatalf("second gitlab run: %v", err)
	}
	if res.Action != "updated" || res.PRNumber != 7 {
		t.Errorf("result = %+v", res)
	}
	if env.forge.createCalls != 1 {
		t.Errorf("a duplicate MR was opened: create calls = %d", env.forge.createCalls)
	}
}

func TestPRCreateIsIdempotent(t *testing.T) {
	env := newPRTestEnv(t)
	write(t, filepath.Join(env.dir, "pom.xml"), "<project>bumped</project>")

	if _, err := env.run(); err != nil {
		t.Fatalf("first run: %v", err)
	}
	created := env.forge.createCalls

	// Second run: the forge now reports an open PR for the branch.
	env.openHead = "acme:remediation/cve-2026-1234-org.foo-bar"
	write(t, filepath.Join(env.dir, "pom.xml"), "<project>bumped again</project>")

	res, err := env.run()
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if res.Action != "updated" {
		t.Errorf("action = %q, want updated", res.Action)
	}
	if res.PRNumber != 7 {
		t.Errorf("PR number = %d, want the existing 7", res.PRNumber)
	}
	if env.forge.createCalls != created {
		t.Errorf("a duplicate PR was opened: create calls = %d", env.forge.createCalls)
	}
	if env.forge.updateCalls != 1 {
		t.Errorf("update calls = %d, want 1", env.forge.updateCalls)
	}
}

func TestPRCreateNoChangesIsCleanReRun(t *testing.T) {
	env := newPRTestEnv(t)
	env.openHead = "acme:remediation/cve-2026-1234-org.foo-bar" // PR already open

	// No file modified: nothing to commit, existing PR updated, exit 0.
	res, err := env.run()
	if err != nil {
		t.Fatalf("run with no changes: %v", err)
	}
	if res.Committed {
		t.Error("reported a commit with a clean tree")
	}
	if res.Action != "updated" {
		t.Errorf("action = %q", res.Action)
	}
}

func TestPRCreateDryRunTouchesNothing(t *testing.T) {
	env := newPRTestEnv(t)
	write(t, filepath.Join(env.dir, "pom.xml"), "<project>bumped</project>")

	res, err := env.run("--dry-run")
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if res.Action != "dry-run" || res.Pushed {
		t.Errorf("result = %+v", res)
	}
	if env.forge.createCalls != 0 {
		t.Errorf("dry run contacted the forge")
	}
	if _, err := os.Stat(filepath.Join(env.results, "pr-url")); !os.IsNotExist(err) {
		t.Errorf("dry run wrote Tekton results")
	}
}

func TestPRCreateAuthFailureIsClear(t *testing.T) {
	env := newPRTestEnv(t)
	write(t, filepath.Join(env.dir, "pom.xml"), "<project>bumped</project>")

	// Point at a URL that answers 401 on every route.
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		writeBody(t, w, `{"message":"Bad credentials"}`)
	}))
	t.Cleanup(denied.Close)

	_, err := env.run("--api-url", denied.URL)
	if err == nil {
		t.Fatal("expected an auth error")
	}
	if !strings.Contains(err.Error(), "Bad credentials") {
		t.Errorf("error does not carry the forge message: %v", err)
	}
}

func TestPRCreateRequiresCVEOrBranch(t *testing.T) {
	env := newPRTestEnv(t)
	if _, err := env.run("--cve", ""); err == nil {
		t.Fatal("expected an error with neither --cve nor --branch")
	}
}

func TestRemediationBranchDeterminism(t *testing.T) {
	a := remediationBranch("CVE-2026-1234", "org.foo:bar")
	b := remediationBranch("CVE-2026-1234", "org.foo:bar")
	if a != b {
		t.Errorf("same inputs gave %q and %q", a, b)
	}
	if got := remediationBranch("CVE-2026-1234", ""); got != "remediation/cve-2026-1234" {
		t.Errorf("cve-only branch = %q", got)
	}
	if got := remediationBranch("", "org.foo:bar"); got != "remediation/org.foo-bar" {
		t.Errorf("package-only branch = %q", got)
	}
}

func TestSlugFromRemote(t *testing.T) {
	for _, tc := range []struct {
		url, forge, want string
	}{
		{"https://github.com/acme/app.git", "github", "acme/app"},
		{"https://github.com/acme/app", "github", "acme/app"},
		{"git@github.com:acme/app.git", "github", "acme/app"},
		{"ssh://git@forge.example.com/acme/app.git", "github", "acme/app"},
		{"https://forge.example.com/acme/app", "github", "acme/app"},
		// GitLab allows nested groups; the remote path is the project path.
		{"https://gitlab.com/group/sub/app.git", "gitlab", "group/sub/app"},
		{"git@gitlab.com:group/sub/app.git", "gitlab", "group/sub/app"},
	} {
		got, err := slugFromRemote(tc.url, tc.forge)
		if err != nil {
			t.Errorf("%s (%s): %v", tc.url, tc.forge, err)
			continue
		}
		if got != tc.want {
			t.Errorf("slugFromRemote(%q, %s) = %q, want %q", tc.url, tc.forge, got, tc.want)
		}
	}

	if _, err := slugFromRemote("/tmp/some-bare-dir", "github"); err == nil {
		t.Error("expected an error for an unparseable remote")
	}
	if _, err := slugFromRemote("file:///tmp/some-bare-dir", "github"); err == nil {
		t.Error("expected an error for a file:// remote")
	}
	// GitHub is owner/repo exactly; nested paths are a GitLab concept.
	if _, err := slugFromRemote("https://gitlab.com/group/sub/app.git", "github"); err == nil {
		t.Error("expected an error for a three-segment path on github")
	}
}

func TestRedactURL(t *testing.T) {
	got := redactURL("https://user:sekrit@github.com/acme/app.git")
	if strings.Contains(got, "sekrit") {
		t.Errorf("credentials leaked: %q", got)
	}
	if !strings.Contains(got, "github.com/acme/app.git") {
		t.Errorf("rest of the URL mangled: %q", got)
	}
	if got := redactURL("https://github.com/acme/app.git"); got != "https://github.com/acme/app.git" {
		t.Errorf("URL without credentials changed: %q", got)
	}
	// A URL url.Parse rejects must not be returned raw: it can still carry
	// credentials, which would flow straight into an error message.
	bad := "https://user:sekrit@github.com/%zz"
	got = redactURL(bad)
	if strings.Contains(got, "sekrit") {
		t.Errorf("credentials leaked from unparseable URL: %q", got)
	}
	if _, err := slugFromRemote(bad, "github"); err != nil && strings.Contains(err.Error(), "sekrit") {
		t.Errorf("credentials leaked through slugFromRemote error: %v", err)
	}
}

func TestForgeInterfaceSatisfied(t *testing.T) {
	var _ forge.Forge = forge.NewGitHub("", "t", "a/b")
	var _ forge.Forge = forge.NewGitLab("", "t", "a/b")
}

func assertResult(t *testing.T, dir, name, want string) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("Tekton result %s: %v", name, err)
	}
	if string(got) != want {
		t.Errorf("result %s = %q, want %q", name, got, want)
	}
}

func remoteURL(t *testing.T, env *prTestEnv) string {
	t.Helper()
	cmd := exec.Command("git", "remote", "get-url", "origin")
	cmd.Dir = env.dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}
