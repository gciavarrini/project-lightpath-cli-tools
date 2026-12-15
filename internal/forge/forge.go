// Package forge abstracts the git hosting services ("forges") the pipeline
// opens pull requests against.
//
// The pipeline logic must not know which forge it is talking to: the MVP runs
// against one forge, but the design explicitly leaves room for a second
// (GitHub today, GitLab later, or the reverse) without touching anything
// above this package. Everything a caller needs is the small Forge interface
// and the PullRequest value it returns.
package forge

import (
	"context"
	"errors"
)

// ErrNoOpenPR is returned by FindOpenPR when no open pull request exists for
// the head branch. It is a normal outcome, not a failure: the caller's next
// step is to create the PR.
var ErrNoOpenPR = errors.New("no open pull request for head branch")

// PullRequest is the subset of pull-request state the pipeline consumes.
// Number and URL are what gets emitted as a Tekton result; State is what
// idempotency decisions are made on.
type PullRequest struct {
	Number int
	URL    string
	State  string
	Title  string
}

// CreateRequest describes a pull request to open.
type CreateRequest struct {
	Title string
	Body  string
	Head  string // branch carrying the change
	Base  string // branch to merge into
}

// Forge is a git hosting service that can host pull requests.
//
// Implementations must be safe for concurrent use and must not mutate global
// state; configuration (token, endpoint, repository) is bound at construction.
type Forge interface {
	// FindOpenPR returns the open pull request whose head is the given
	// branch, or ErrNoOpenPR when there is none. Any other error (auth,
	// network, API) is returned as-is.
	FindOpenPR(ctx context.Context, head string) (*PullRequest, error)

	// CreatePR opens a new pull request.
	CreatePR(ctx context.Context, req CreateRequest) (*PullRequest, error)

	// UpdatePR rewrites the title and body of an existing pull request,
	// keeping it as the single source of remediation context.
	UpdatePR(ctx context.Context, number int, title, body string) (*PullRequest, error)
}
