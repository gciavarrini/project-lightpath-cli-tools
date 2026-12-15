// Package gitx runs git against a local checkout for the PR-creation
// subcommand: branch, stage, commit, push.
//
// Everything is plain `git` via os/exec — no library — because the checkout
// is already a git repository the pipeline cloned, and every operation here
// is one git invocation. The one piece of policy is authentication: a token
// is passed through git's environment-variable configuration
// (GIT_CONFIG_COUNT), never on the command line, so it never appears in a
// process listing or in an error message quoting the command.
package gitx

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Repo is a git checkout.
type Repo struct {
	dir string
}

// Open verifies dir is inside a git repository and returns a handle to it.
func Open(dir string) (*Repo, error) {
	r := &Repo{dir: dir}
	if _, err := r.Run("rev-parse", "--git-dir"); err != nil {
		return nil, fmt.Errorf("%s is not a git repository: %w", dir, err)
	}
	return r, nil
}

// Run executes git with args in the repository and returns trimmed stdout.
func (r *Repo) Run(args ...string) (string, error) {
	return r.run(args, nil)
}

// RunAuthed executes git with an Authorization header scoped to every given
// remote URL, configured out-of-band through git's env-var configuration so
// the token never appears in a process listing.
//
// The header key must carry the remote's full URL: git's URL matching
// silently ignores broader forms (http.https://.extraHeader), which an
// end-to-end GIT_CURL_VERBOSE trace confirmed -- the header just never got
// sent. Scoped to the exact URL, git sends it. One key per URL, because git
// pushes to every configured push URL and a later URL would silently miss
// a header scoped only to the first.
func (r *Repo) RunAuthed(args []string, authHeader string, remoteURLs ...string) (string, error) {
	env := append(os.Environ(), fmt.Sprintf("GIT_CONFIG_COUNT=%d", len(remoteURLs)))
	for i, u := range remoteURLs {
		env = append(env,
			fmt.Sprintf("GIT_CONFIG_KEY_%d=http.%s.extraHeader", i, u),
			fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, authHeader),
		)
	}
	out, err := r.run(args, func(cmd *exec.Cmd) {
		cmd.Env = env
	})
	if err != nil {
		return out, fmt.Errorf("%s", redact(err.Error(), authHeader))
	}
	return out, nil
}

func (r *Repo) run(args []string, setup func(*exec.Cmd)) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = r.dir
	if setup != nil {
		setup(cmd)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		// Return the partial stdout too: some commands report state there
		// even while failing (git stash pop prints "CONFLICT" on stdout),
		// and callers need it to tell failure modes apart.
		return strings.TrimSpace(string(out)), fmt.Errorf("git %s: %s", strings.Join(args, " "), msg)
	}
	return strings.TrimSpace(string(out)), nil
}

func redact(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "***")
}

// CurrentBranch returns the checked-out branch name ("HEAD" when detached).
func (r *Repo) CurrentBranch() (string, error) {
	return r.Run("rev-parse", "--abbrev-ref", "HEAD")
}

// CheckoutBranch puts the repository on branch, without losing anything a
// previous run may have left behind. Already on it: nothing to do.
//
// Branch absent (the fresh-checkout case, the common one): it is created at
// the current HEAD with checkout -B, so uncommitted edits -- the manifest
// bump and generated tests -- carry across untouched.
//
// Branch present: it is checked out as-is, NOT reset. checkout -B would
// reset it to the current HEAD and silently discard commits a previous run
// had committed but failed to push; IntegrateRemote re-integrates what the
// remote holds, but only the remote's copy -- unpushed local commits would
// be gone for good. Dirty edits that clash with the branch's content are
// stashed across the switch and restored afterwards; a restore conflict
// resolves in favor of the incoming edits, the same newest-run-wins policy
// IntegrateRemote applies.
func (r *Repo) CheckoutBranch(name string) error {
	cur, err := r.CurrentBranch()
	if err != nil {
		return err
	}
	if cur == name {
		return nil
	}
	if _, err := r.Run("rev-parse", "--verify", "--quiet", "refs/heads/"+name); err != nil {
		// rev-parse failing means the branch does not exist yet: create it
		// where we stand, keeping the working tree (and its uncommitted
		// bump) exactly as it is.
		_, err = r.Run("checkout", "-B", name)
		return err
	}

	stashOut, err := r.Run("stash", "push", "--include-untracked",
		"-m", "tssc: carry uncommitted edits across branch switch")
	if err != nil {
		return fmt.Errorf("stashing local changes to reach branch %s: %w", name, err)
	}
	nothingStashed := strings.Contains(stashOut, "No local changes to save")
	if _, err := r.Run("checkout", name); err != nil {
		if !nothingStashed {
			// We never switched: put the edits back where they were.
			_, _ = r.Run("stash", "pop")
		}
		return err
	}
	if nothingStashed {
		return nil
	}
	// The stash's untracked files (its third parent) restore into the
	// working tree at their original paths. When the branch already tracks
	// a file at such a path, pop refuses with "already exists" and the run
	// dies before the push. The incoming file is authoritative -- the same
	// newest-run-wins policy -- so remove the branch's copy first; its
	// committed content stays in the branch history either way, and Stage
	// records the incoming content as a modification.
	if untracked, uerr := r.Run("ls-tree", "-r", "--name-only", "stash@{0}^3"); uerr == nil {
		for _, path := range strings.Split(untracked, "\n") {
			if path == "" {
				continue
			}
			// Only files the branch actually tracks can collide; the
			// checkout left them in the working tree.
			if tracked, terr := r.Run("ls-files", "--", path); terr == nil && tracked != "" {
				if err := os.Remove(filepath.Join(r.dir, path)); err != nil && !os.IsNotExist(err) {
					return fmt.Errorf("clearing %s for the incoming %s: %w", path, name, err)
				}
			}
		}
	}
	popOut, popErr := r.Run("stash", "pop")
	if popErr == nil {
		return nil
	}
	// git reports merge conflicts on stdout, not stderr, so popOut -- not
	// the error text -- is where "CONFLICT" shows up.
	if !strings.Contains(popOut, "CONFLICT") {
		return fmt.Errorf("restoring local changes on branch %s: %w", name, popErr)
	}
	// The branch's content conflicts with the incoming edits. The newest
	// run is authoritative: take the stashed (incoming) side everywhere.
	if _, err := r.Run("checkout", "--theirs", "--", "."); err != nil {
		return fmt.Errorf("resolving restored changes on branch %s: %w", name, err)
	}
	if _, err := r.Run("add", "-A"); err != nil {
		return fmt.Errorf("staging resolved changes on branch %s: %w", name, err)
	}
	// pop leaves the stash entry behind when it conflicts; ours is the top
	// of the stack because nothing else ran in between.
	if _, err := r.Run("stash", "drop"); err != nil {
		return fmt.Errorf("dropping consumed stash on branch %s: %w", name, err)
	}
	return nil
}

// Stage records paths (relative to the repo root) in the index. Empty paths
// means "stage every change in the working tree" — the manifest bump and any
// generated tests, without the caller having to enumerate them.
func (r *Repo) Stage(paths []string) error {
	args := append([]string{"add", "--"}, paths...)
	if len(paths) == 0 {
		args = []string{"add", "-A"}
	}
	_, err := r.Run(args...)
	return err
}

// Commit commits the staged index. It reports whether a commit was made;
// nothing to commit is not an error, it is a re-run.
func (r *Repo) Commit(message string) (bool, error) {
	// Check the index first, not the commit's failure: a clean index is
	// proof of "nothing to commit", while sorting out a failed commit's
	// stderr is locale-dependent guessing. git diff --cached --quiet exits
	// 0 exactly when nothing is staged.
	if _, err := r.Run("diff", "--cached", "--quiet"); err == nil {
		return false, nil
	}
	// The pipeline runs without a configured identity; give git a
	// deterministic one rather than depending on the checkout's config.
	// A commit that fails with something staged is a real failure (hook
	// rejection, index lock, bad identity) and is returned as-is.
	args := []string{
		"-c", "user.name=tssc-remediation",
		"-c", "user.email=tssc-remediation@localhost",
		"commit", "-m", message,
	}
	if _, err := r.Run(args...); err != nil {
		return false, err
	}
	return true, nil
}

// RemoteURL returns the fetch URL of the named remote.
func (r *Repo) RemoteURL(name string) (string, error) {
	return r.Run("remote", "get-url", name)
}

// PushURLs returns every URL git pushes to for the named remote: the
// pushurl list when one is configured -- git pushes to ALL of them -- and
// the fetch URL otherwise. Push authentication must be scoped to each of
// these, not to the fetch URL: git's URL matching silently ignores the
// header when the URLs differ, and the push then fails authentication.
// Fetching keeps using RemoteURL.
func (r *Repo) PushURLs(name string) ([]string, error) {
	out, err := r.Run("remote", "get-url", "--push", "--all", name)
	if err != nil {
		return nil, err
	}
	var urls []string
	for _, line := range strings.Split(out, "\n") {
		if line != "" {
			urls = append(urls, line)
		}
	}
	return urls, nil
}

// IntegrateRemote rebases the committed branch onto the remote's copy of the
// same branch, when one exists, so the push that follows is a fast-forward.
//
// Without this, a re-run against a fresh clone recreates the branch from the
// default branch and pushes a commit with no ancestor in common with the
// pushed one -- git rejects the non-fast-forward and the remediation stalls.
// Replaying this run's commit on top of the remote branch keeps the PR's
// history growing forward instead.
func (r *Repo) IntegrateRemote(remote, branch, authHeader string) error {
	remoteURL, err := r.RemoteURL(remote)
	if err != nil {
		return fmt.Errorf("reading remote %q: %w", remote, err)
	}
	run := func(args ...string) (string, error) {
		if authHeader != "" {
			return r.RunAuthed(args, authHeader, remoteURL)
		}
		return r.Run(args...)
	}

	// No remote branch yet: the first run, nothing to integrate. Probing
	// first (rather than catching the fetch's error) keeps "branch missing"
	// distinct from "remote unreachable".
	out, err := run("ls-remote", "--heads", remote, "refs/heads/"+branch)
	if err != nil {
		return fmt.Errorf("checking remote %s for branch %s: %w", remote, branch, err)
	}
	if out == "" {
		return nil
	}
	if _, err := run("fetch", remote, branch); err != nil {
		return fmt.Errorf("fetching %s/%s: %w", remote, branch, err)
	}
	// Rebasing replays the commits, so like Commit it needs an identity the
	// pipeline's checkout does not have; give it the same one.
	//
	// -X theirs: a re-run whose manifest bump touches the same line as the
	// previous run's must not stall the pipeline with a conflict -- the
	// newest remediation is authoritative by definition, so overlapping
	// hunks resolve in this run's favor and the push can proceed.
	if _, err := r.Run(
		"-c", "user.name=tssc-remediation",
		"-c", "user.email=tssc-remediation@localhost",
		"rebase", "-X", "theirs", "FETCH_HEAD"); err != nil {
		// Leave the checkout as it was; a half-finished rebase is worse
		// than the failure that stopped it.
		_, _ = r.Run("rebase", "--abort")
		return fmt.Errorf("integrating this run's changes with the existing remote branch %s: %w "+
			"(the branch moved in a way this run's changes conflict with)", branch, err)
	}
	return nil
}

// Push pushes the local branch to the same name on the remote. authHeader is
// the Authorization header value git should use over HTTPS (see
// BasicAuthHeader); empty means authenticate as the environment's user, which
// is right for file:// and ssh:// remotes.
func (r *Repo) Push(remote, branch, authHeader string) error {
	remoteURLs, err := r.PushURLs(remote)
	if err != nil {
		return fmt.Errorf("reading push URLs of remote %q: %w", remote, err)
	}
	refspec := fmt.Sprintf("refs/heads/%s:refs/heads/%s", branch, branch)
	args := []string{"push", remote, refspec}
	if authHeader != "" {
		_, err = r.RunAuthed(args, authHeader, remoteURLs...)
	} else {
		_, err = r.Run(args...)
	}
	return err
}

// BasicAuthHeader is the Authorization header value git uses to push over
// HTTPS with a forge token: the token carried as the password of a
// placeholder user that each forge specifies. GitHub wants
// "x-access-token", GitLab "oauth2"; the password is the token either way.
func BasicAuthHeader(user, token string) string {
	return "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+token))
}
