package forge

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// GitLab is the Forge implementation for gitlab.com (and self-hosted GitLab,
// via a different API base URL). Like GitHub it speaks REST directly with a
// personal access token, for the same keep-the-image-slim reason.
//
// The project is identified by its full path (e.g. "acme/app"), which is
// what a git remote URL carries; the API wants it percent-encoded within the
// path, handled here once so callers never think about it.
type GitLab struct {
	apiURL  string // e.g. https://gitlab.com/api/v4
	token   string
	project string // "acme/app" or "group/subgroup/app"

	client *http.Client
}

// NewGitLab builds a GitLab forge. apiURL may be empty for the public
// https://gitlab.com; it must NOT include the /api/v4 suffix, which is
// appended here so the flag value can be just the instance root.
func NewGitLab(apiURL, token, project string) *GitLab {
	if apiURL == "" {
		apiURL = "https://gitlab.com"
	}
	apiURL = strings.TrimSuffix(apiURL, "/") + "/api/v4"
	return &GitLab{
		apiURL:  apiURL,
		token:   token,
		project: strings.Trim(project, "/"),
		client:  &http.Client{},
	}
}

// GitLab calls pull requests "merge requests"; the rest of the interface and
// the pipeline above it keep saying pull request.
type glMR struct {
	IID    int    `json:"iid"`
	WebURL string `json:"web_url"`
	State  string `json:"state"`
	Title  string `json:"title"`
}

func (g *GitLab) FindOpenPR(ctx context.Context, head string) (*PullRequest, error) {
	// Source branch, not head: GitLab scopes the search to the project, so
	// no fork-owner qualification exists. state=opened is GitLab's spelling.
	path := fmt.Sprintf("/projects/%s/merge_requests?source_branch=%s&state=opened",
		g.escapedProject(), url.QueryEscape(head))

	var mrs []glMR
	if err := g.do(ctx, http.MethodGet, path, nil, &mrs); err != nil {
		return nil, err
	}
	if len(mrs) == 0 {
		return nil, ErrNoOpenPR
	}
	mr := mrs[0]
	return &PullRequest{Number: mr.IID, URL: mr.WebURL, State: mr.State, Title: mr.Title}, nil
}

func (g *GitLab) CreatePR(ctx context.Context, req CreateRequest) (*PullRequest, error) {
	// "description", not "body": GitLab's field name for the same thing.
	body, err := json.Marshal(map[string]string{
		"title":         req.Title,
		"description":   req.Body,
		"source_branch": req.Head,
		"target_branch": req.Base,
	})
	if err != nil {
		return nil, err
	}
	var mr glMR
	if err := g.do(ctx, http.MethodPost, "/projects/"+g.escapedProject()+"/merge_requests", body, &mr); err != nil {
		return nil, err
	}
	return &PullRequest{Number: mr.IID, URL: mr.WebURL, State: mr.State, Title: mr.Title}, nil
}

func (g *GitLab) UpdatePR(ctx context.Context, number int, title, body string) (*PullRequest, error) {
	payload, err := json.Marshal(map[string]string{
		"title":       title,
		"description": body,
	})
	if err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/projects/%s/merge_requests/%d", g.escapedProject(), number)
	var mr glMR
	if err := g.do(ctx, http.MethodPut, path, payload, &mr); err != nil {
		return nil, err
	}
	return &PullRequest{Number: mr.IID, URL: mr.WebURL, State: mr.State, Title: mr.Title}, nil
}

func (g *GitLab) escapedProject() string {
	// The project path lives inside one path segment, so its own slashes
	// must be escaped; url.PathEscape does exactly that (QueryEscape would
	// also escape "+" and be wrong for a path segment).
	return url.PathEscape(g.project)
}

// do performs one API request. GitLab authenticates with PRIVATE-TOKEN
// (Bearer also works; PRIVATE-TOKEN is the documented form for PATs).
func (g *GitLab) do(ctx context.Context, method, path string, body []byte, out any) error {
	reqURL := g.apiURL + path
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("PRIVATE-TOKEN", g.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := g.client.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%s %s: reading response: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, glMessage(raw))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s %s: decoding response: %w", method, path, err)
	}
	return nil
}

// glMessage pulls the human-readable message out of a GitLab error body.
// GitLab reports errors under "message" or "error" depending on endpoint.
func glMessage(raw []byte) string {
	var e struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(raw, &e); err == nil {
		if e.Message != "" {
			return e.Message
		}
		if e.Error != "" {
			return e.Error
		}
	}
	if len(raw) == 0 {
		return "(empty body)"
	}
	return string(raw)
}
