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

// GitHub is the Forge implementation for github.com (and GitHub Enterprise,
// via a different API base URL). It speaks the REST API directly with a
// personal access token; there is no SDK dependency, which keeps the slim
// container image slim.
type GitHub struct {
	apiURL string // e.g. https://api.github.com
	token  string
	slug   string // "owner/repo"

	client *http.Client
}

// NewGitHub builds a GitHub forge. apiURL may be empty for the public
// https://api.github.com; slug must be "owner/repo".
func NewGitHub(apiURL, token, slug string) *GitHub {
	if apiURL == "" {
		apiURL = "https://api.github.com"
	}
	apiURL = strings.TrimSuffix(apiURL, "/")
	return &GitHub{
		apiURL: apiURL,
		token:  token,
		slug:   slug,
		client: &http.Client{},
	}
}

type ghPR struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
	State   string `json:"state"`
	Title   string `json:"title"`
	Head    struct {
		Ref string `json:"ref"`
	} `json:"head"`
}

func (g *GitHub) FindOpenPR(ctx context.Context, head string) (*PullRequest, error) {
	// The list endpoint filters server-side by head and state; GitHub wants
	// the head qualified with the owner of the fork the branch lives in.
	// We only push to the same repository, so the slug's owner is it.
	// The query is built with url.Values so the head value -- which contains
	// a colon and may contain any ref-legal character, '+' included -- is
	// encoded; a hand-built query string would turn '+' into a space and
	// silently miss existing PRs.
	owner, _, _ := strings.Cut(g.slug, "/")
	q := url.Values{}
	q.Set("head", owner+":"+head)
	q.Set("state", "open")
	path := "/repos/" + g.slug + "/pulls?" + q.Encode()

	var prs []ghPR
	if err := g.do(ctx, http.MethodGet, path, nil, &prs); err != nil {
		return nil, err
	}
	if len(prs) == 0 {
		return nil, ErrNoOpenPR
	}
	pr := prs[0]
	return &PullRequest{Number: pr.Number, URL: pr.HTMLURL, State: pr.State, Title: pr.Title}, nil
}

func (g *GitHub) CreatePR(ctx context.Context, req CreateRequest) (*PullRequest, error) {
	body, err := json.Marshal(map[string]string{
		"title": req.Title,
		"body":  req.Body,
		"head":  req.Head,
		"base":  req.Base,
	})
	if err != nil {
		return nil, err
	}
	var pr ghPR
	if err := g.do(ctx, http.MethodPost, "/repos/"+g.slug+"/pulls", body, &pr); err != nil {
		return nil, err
	}
	return &PullRequest{Number: pr.Number, URL: pr.HTMLURL, State: pr.State, Title: pr.Title}, nil
}

func (g *GitHub) UpdatePR(ctx context.Context, number int, title, body string) (*PullRequest, error) {
	payload, err := json.Marshal(map[string]string{
		"title": title,
		"body":  body,
	})
	if err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/repos/%s/pulls/%d", g.slug, number)
	var pr ghPR
	if err := g.do(ctx, http.MethodPatch, path, payload, &pr); err != nil {
		return nil, err
	}
	return &PullRequest{Number: pr.Number, URL: pr.HTMLURL, State: pr.State, Title: pr.Title}, nil
}

// do performs one API request. Non-2xx responses become errors that name the
// status and the body's message, because "403 Forbidden" on its own is not
// enough to tell an expired token from a wrong slug.
func (g *GitHub) do(ctx context.Context, method, path string, body []byte, out any) error {
	url := g.apiURL + path
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+g.token)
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
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, ghMessage(raw))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s %s: decoding response: %w", method, path, err)
	}
	return nil
}

// ghMessage pulls the "message" field out of a GitHub error body for the
// error string; the raw body is kept as fallback since not all error
// responses are JSON.
func ghMessage(raw []byte) string {
	var e struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(raw, &e); err == nil && e.Message != "" {
		return e.Message
	}
	if len(raw) == 0 {
		return "(empty body)"
	}
	return string(raw)
}
