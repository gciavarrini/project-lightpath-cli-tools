package gitx

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// newRepo builds a repository with one commit and a file to change.
func newRepo(t *testing.T) (*Repo, string) {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-b", "main")
	// No identity is configured on purpose: the production code must work
	// in pipeline checkouts that have none, so the tests must not mask that.
	// Only the setup commands below get one, via the env vars above, the way
	// Commit and IntegrateRemote pass -c flags for theirs.
	if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("<project/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "-A")
	run("commit", "-m", "init")

	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return r, dir
}

func modify(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("changed "+name), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCommitReportsNothingToCommit(t *testing.T) {
	r, _ := newRepo(t)
	committed, err := r.Commit("empty")
	if err != nil {
		t.Fatalf("commit with clean tree: %v", err)
	}
	if committed {
		t.Error("clean tree reported a commit")
	}
}

func TestStageAndCommit(t *testing.T) {
	r, dir := newRepo(t)
	modify(t, dir, "pom.xml")

	if err := r.Stage(nil); err != nil {
		t.Fatalf("stage: %v", err)
	}
	committed, err := r.Commit("bump")
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	if !committed {
		t.Fatal("staged change not committed")
	}

	// A second commit of the same tree must be a clean no-op.
	committed, err = r.Commit("again")
	if err != nil || committed {
		t.Errorf("re-commit: committed=%v err=%v", committed, err)
	}
}

func TestStageSpecificFiles(t *testing.T) {
	r, dir := newRepo(t)
	modify(t, dir, "pom.xml")
	modify(t, dir, "unrelated.txt")

	if err := r.Stage([]string{"pom.xml"}); err != nil {
		t.Fatalf("stage: %v", err)
	}
	committed, err := r.Commit("only pom")
	if err != nil || !committed {
		t.Fatalf("commit: committed=%v err=%v", committed, err)
	}
	status, err := r.Run("status", "--porcelain")
	if err != nil {
		t.Fatal(err)
	}
	if status != "?? unrelated.txt" {
		t.Errorf("unrelated.txt should be the only remaining change, status = %q", status)
	}
}

func TestCheckoutBranchCarriesUncommittedChanges(t *testing.T) {
	r, dir := newRepo(t)
	modify(t, dir, "pom.xml") // the uncommitted manifest bump

	// Creating the branch keeps the working-tree change: the bump must
	// survive into the branch commit.
	if err := r.CheckoutBranch("remediation/cve-1"); err != nil {
		t.Fatalf("create branch: %v", err)
	}
	if b, _ := r.CurrentBranch(); b != "remediation/cve-1" {
		t.Errorf("on branch %q", b)
	}
	status, err := r.Run("status", "--porcelain")
	if err != nil {
		t.Fatal(err)
	}
	if status != "M pom.xml" {
		t.Errorf("uncommitted change lost across branch creation; status = %q", status)
	}

	// Re-running while already on the branch is a no-op.
	if err := r.CheckoutBranch("remediation/cve-1"); err != nil {
		t.Fatalf("no-op checkout: %v", err)
	}
	if status, _ := r.Run("status", "--porcelain"); status != "M pom.xml" {
		t.Errorf("no-op checkout changed the tree; status = %q", status)
	}
}

// A retained local branch keeps its commits when a later run switches to
// it: checkout -B used to reset it to the current HEAD, silently discarding
// anything a previous run had committed but failed to push.
func TestCheckoutBranchKeepsUnpushedCommits(t *testing.T) {
	r, dir := newRepo(t)

	// A previous run's commit on the branch -- pushed nowhere.
	if err := r.CheckoutBranch("remediation/cve-1"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "pom.xml"), "dependency-version=1.1")
	if err := r.Stage(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Commit("unpushed bump"); err != nil {
		t.Fatal(err)
	}
	oldCommit, err := r.Run("rev-parse", "remediation/cve-1")
	if err != nil {
		t.Fatal(err)
	}

	// A later run, back on main with a fresh uncommitted bump.
	if _, err := r.Run("checkout", "main"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "pom.xml"), "dependency-version=1.2")

	if err := r.CheckoutBranch("remediation/cve-1"); err != nil {
		t.Fatalf("switch to retained branch: %v", err)
	}
	if got, err := r.Run("rev-parse", "remediation/cve-1"); err != nil || got != oldCommit {
		t.Errorf("unpushed commit lost: branch = %q, want %q (err %v)", got, oldCommit, err)
	}
	if b, _ := r.CurrentBranch(); b != "remediation/cve-1" {
		t.Errorf("on branch %q", b)
	}
	// The incoming uncommitted bump carried across the switch.
	content, err := os.ReadFile(filepath.Join(dir, "pom.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "dependency-version=1.2" {
		t.Errorf("working tree = %q, want the incoming 1.2 bump", content)
	}
}

// When the retained branch's committed content clashes with the incoming
// uncommitted edits, the incoming edits win -- the newest run is
// authoritative, the same policy IntegrateRemote applies.
func TestCheckoutBranchConflictPrefersIncomingEdits(t *testing.T) {
	r, dir := newRepo(t)

	// The branch holds a committed manifest.
	if err := r.CheckoutBranch("remediation/cve-1"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "pom.xml"), "dependency-version=1.1")
	if err := r.Stage(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Commit("old bump"); err != nil {
		t.Fatal(err)
	}

	// A later run on main edits the same line differently, uncommitted.
	if _, err := r.Run("checkout", "main"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "pom.xml"), "dependency-version=1.2")

	if err := r.CheckoutBranch("remediation/cve-1"); err != nil {
		t.Fatalf("switch with conflicting edits: %v", err)
	}
	content, err := os.ReadFile(filepath.Join(dir, "pom.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "dependency-version=1.2" {
		t.Errorf("working tree = %q, want the incoming 1.2 edit to win", content)
	}
	// Nothing left in the stash: the conflict was consumed.
	if out, err := r.Run("stash", "list"); err != nil || out != "" {
		t.Errorf("stash left behind: %q (err %v)", out, err)
	}
}

// An untracked incoming file that the retained branch already tracks would
// make the stash restore refuse with "already exists" and kill the run
// before the push (CodeRabbit's reproduction). The incoming file must win,
// and the branch's committed copy must survive in its history.
func TestCheckoutBranchUntrackedCollisionPrefersIncoming(t *testing.T) {
	r, dir := newRepo(t)

	// The previous run committed a generated test on the branch.
	if err := r.CheckoutBranch("remediation/cve-1"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "src", "test", "Gen.java"), "old generated")
	if err := r.Stage(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Commit("generated test"); err != nil {
		t.Fatal(err)
	}
	oldCommit, err := r.Run("rev-parse", "remediation/cve-1")
	if err != nil {
		t.Fatal(err)
	}

	// A later run on main produces its own version at the same path,
	// untracked, alongside an unrelated uncommitted bump.
	if _, err := r.Run("checkout", "main"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "pom.xml"), "dependency-version=1.2")
	writeFile(t, filepath.Join(dir, "src", "test", "Gen.java"), "new generated")

	if err := r.CheckoutBranch("remediation/cve-1"); err != nil {
		t.Fatalf("switch with colliding untracked file: %v", err)
	}
	if got, err := r.Run("rev-parse", "remediation/cve-1"); err != nil || got != oldCommit {
		t.Errorf("branch commit lost: %q, want %q (err %v)", got, oldCommit, err)
	}
	content, err := os.ReadFile(filepath.Join(dir, "src", "test", "Gen.java"))
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "new generated" {
		t.Errorf("incoming file = %q, want the incoming %q to win", content, "new generated")
	}
	if out, err := r.Run("stash", "list"); err != nil || out != "" {
		t.Errorf("stash left behind: %q (err %v)", out, err)
	}
}

func TestIntegrateRemoteKeepsPushFastForward(t *testing.T) {
	r, dir := newRepo(t)

	remote := t.TempDir()
	if _, err := r.Run("init", "--bare", "-b", "main", remote); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run("remote", "add", "origin", remote); err != nil {
		t.Fatal(err)
	}
	branch := "remediation/cve-1"

	// First run: commit the bump on the branch and push it.
	if err := r.CheckoutBranch(branch); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "pom.xml"), "bump1")
	if err := r.Stage(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Commit("first bump"); err != nil {
		t.Fatal(err)
	}
	if err := r.Push("origin", branch, ""); err != nil {
		t.Fatal(err)
	}

	// Second run from a fresh-clone-equivalent state: the local branch is
	// gone (a fresh clone would not have it), carrying a NEW change (say,
	// a generated test file). Without integrating the remote branch, the
	// push would be a non-fast-forward and git would reject it.
	if _, err := r.Run("checkout", "main"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run("branch", "-D", branch); err != nil {
		t.Fatal(err)
	}
	if err := r.CheckoutBranch(branch); err != nil { // recreated from main
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "src", "test", "Gen.java"), "generated")
	if err := r.Stage(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Commit("add generated test"); err != nil {
		t.Fatal(err)
	}

	if err := r.IntegrateRemote("origin", branch, ""); err != nil {
		t.Fatalf("IntegrateRemote: %v", err)
	}
	if err := r.Push("origin", branch, ""); err != nil {
		t.Fatalf("push after integration: %v", err)
	}

	// The remote branch must now hold both commits; git log lists newest
	// first, so the generated-test commit must appear before the first bump.
	log, err := r.Run("--git-dir", remote, "log", "--format=%s", branch)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log, "add generated test") || !strings.Contains(log, "first bump") {
		t.Errorf("remote branch log = %q, want both commits", log)
	}
	if strings.Index(log, "add generated test") > strings.Index(log, "first bump") {
		t.Errorf("commits out of order on the remote: %q", log)
	}
}

// A re-run whose bump touches the same manifest line as the previous run's
// must not stall on a rebase conflict: the newest remediation is
// authoritative, so the remote ends up with this run's version.
func TestIntegrateRemotePrefersNewRunOnConflict(t *testing.T) {
	r, dir := newRepo(t)

	remote := t.TempDir()
	if _, err := r.Run("init", "--bare", "-b", "main", remote); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run("remote", "add", "origin", remote); err != nil {
		t.Fatal(err)
	}
	branch := "remediation/cve-1"

	// First run: bump the same manifest line to 1.1 and push.
	if err := r.CheckoutBranch(branch); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "pom.xml"), "dependency-version=1.1")
	if err := r.Stage(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Commit("first bump"); err != nil {
		t.Fatal(err)
	}
	if err := r.Push("origin", branch, ""); err != nil {
		t.Fatal(err)
	}

	// Second run from a fresh-clone-equivalent state: the local branch is
	// gone (a fresh clone would not have it), so it is recreated from main,
	// whose manifest is the original one again, and bumped to 1.2 -- the
	// same line the remote's commit set to 1.1.
	if _, err := r.Run("checkout", "main"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run("branch", "-D", branch); err != nil {
		t.Fatal(err)
	}
	if err := r.CheckoutBranch(branch); err != nil { // recreated from main
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "pom.xml"), "dependency-version=1.2")
	if err := r.Stage(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Commit("second bump"); err != nil {
		t.Fatal(err)
	}

	if err := r.IntegrateRemote("origin", branch, ""); err != nil {
		t.Fatalf("IntegrateRemote: %v", err)
	}
	if err := r.Push("origin", branch, ""); err != nil {
		t.Fatalf("push after integration: %v", err)
	}
	out, err := r.Run("--git-dir", remote, "show", branch+":pom.xml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "dependency-version=1.2" {
		t.Errorf("remote manifest = %q, want this run's 1.2 bump", out)
	}
}

func TestIntegrateRemoteNoRemoteBranch(t *testing.T) {
	r, _ := newRepo(t)
	remote := t.TempDir()
	if _, err := r.Run("init", "--bare", "-b", "main", remote); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run("remote", "add", "origin", remote); err != nil {
		t.Fatal(err)
	}

	// First run: no remote branch exists; integration must be a clean no-op.
	if err := r.IntegrateRemote("origin", "remediation/cve-1", ""); err != nil {
		t.Errorf("first-run integration: %v", err)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPushToFileRemote(t *testing.T) {
	r, dir := newRepo(t)

	// A bare "remote" is a plain directory; pushing to it exercises the
	// refspec plumbing without any network or credentials.
	remote := t.TempDir()
	if _, err := r.Run("init", "--bare", remote); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run("remote", "add", "origin", remote); err != nil {
		t.Fatal(err)
	}

	modify(t, dir, "pom.xml")
	if err := r.Stage(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Commit("bump"); err != nil {
		t.Fatal(err)
	}

	if err := r.Push("origin", "main", ""); err != nil {
		t.Fatalf("push: %v", err)
	}
	rev, err := r.Run("rev-parse", "main")
	if err != nil {
		t.Fatal(err)
	}
	pushed, err := r.Run("--git-dir", remote, "rev-parse", "refs/heads/main")
	if err != nil {
		t.Fatalf("reading bare remote: %v", err)
	}
	if rev != pushed {
		t.Errorf("remote head %s != local %s", pushed, rev)
	}
}

func TestPushAuthenticatesAgainstPushURLs(t *testing.T) {
	r, _ := newRepo(t)

	// Push auth must be scoped to the push URL, which can differ from the
	// fetch URL. A server that records the Authorization header and rejects
	// the push proves the header reached the push URL -- before this used
	// the fetch URL, git's URL matching silently dropped the header and the
	// server never saw one.
	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		gotHeader = req.Header.Get("Authorization")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)

	if _, err := r.Run("remote", "add", "origin", "https://fetch.example.com/acme/app.git"); err != nil {
		t.Fatal(err)
	}
	// Two push URLs: git pushes to EVERY configured one, so auth must cover
	// each, and PushURLs must report both rather than only the first.
	if _, err := r.Run("remote", "set-url", "--push", "origin", srv.URL+"/one.git"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run("remote", "set-url", "--add", "--push", "origin", "https://two.example.com/app.git"); err != nil {
		t.Fatal(err)
	}

	urls, err := r.PushURLs("origin")
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) != 2 || urls[0] != srv.URL+"/one.git" || urls[1] != "https://two.example.com/app.git" {
		t.Errorf("PushURLs = %q, want [%q %q]", urls, srv.URL+"/one.git", "https://two.example.com/app.git")
	}

	header := "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:sekrit"))
	err = r.Push("origin", "main", header)
	if err == nil {
		t.Fatal("push against a non-git server unexpectedly succeeded")
	}
	if gotHeader != "Basic "+base64.StdEncoding.EncodeToString([]byte("x-access-token:sekrit")) {
		t.Errorf("push URL saw Authorization %q, want the configured header", gotHeader)
	}
}

// A multi-URL push cannot be exercised end to end against two servers -- git
// stops at the first failure -- so the per-URL scoping of the header is
// verified through git's own config resolution: every configured URL must
// resolve the header, and an unlisted URL must not see it.
func TestRunAuthedScopesHeaderToEveryURL(t *testing.T) {
	r, _ := newRepo(t)
	url1 := "https://one.example.com/a.git"
	url2 := "https://two.example.com/b.git"
	header := "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:sekrit"))

	for _, u := range []string{url1, url2} {
		out, err := r.RunAuthed([]string{"config", "--get-urlmatch", "http.extraheader", u}, header, url1, url2)
		if err != nil {
			t.Fatal(err)
		}
		if out != header {
			t.Errorf("git resolves no header for %s: %q, want %q", u, out, header)
		}
	}

	// An URL outside the configured set must not get the header: scoping
	// that leaks would mean credentials sent to the wrong host. --get-urlmatch
	// exits 1 when nothing is set, which is exactly the wanted outcome.
	out, err := r.RunAuthed([]string{"config", "--get-urlmatch", "http.extraheader", "https://three.example.com/c.git"}, header, url1, url2)
	if err != nil && out != "" {
		t.Fatal(err)
	}
	if out != "" {
		t.Errorf("unconfigured URL resolves header %q, want none", out)
	}
}
