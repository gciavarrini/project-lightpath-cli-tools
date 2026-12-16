package sbom

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The fixtures are hand-rolled OCI layouts: index.json pointing at a
// manifest blob pointing at a config blob with Labels, the same shape
// buildah and skopeo write. The cases mirror what AddImageLabels exists
// for: syft 1.19 wrote these properties itself, newer releases do not.

// writeLayout writes an OCI layout whose image config carries labels.
// Nil labels write a config without any; nested wraps the manifest one
// level deeper in an index, the shape a multi-arch layout has.
func writeLayout(t *testing.T, labels map[string]string, nested bool) string {
	t.Helper()
	dir := t.TempDir()
	blobs := filepath.Join(dir, "blobs", "sha256")
	if err := os.MkdirAll(blobs, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name string, v any) string {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(blobs, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return "sha256:" + name
	}

	configDigest := write("config", map[string]any{
		"architecture": "amd64",
		"config":       map[string]any{"Labels": labels},
	})
	manifestDigest := write("manifest", map[string]any{
		"mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config":    map[string]any{"digest": configDigest},
	})
	top := manifestDigest
	if nested {
		top = write("index", map[string]any{
			"mediaType": "application/vnd.oci.image.index.v1+json",
			"manifests": []any{map[string]any{"digest": manifestDigest}},
		})
	}
	index := map[string]any{"manifests": []any{map[string]any{"digest": top}}}
	b, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func properties(t *testing.T, doc []byte) map[string]string {
	t.Helper()
	var d struct {
		Metadata struct {
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatalf("SBOM is not valid JSON: %v", err)
	}
	out := map[string]string{}
	for _, p := range d.Metadata.Properties {
		out[p.Name] = p.Value
	}
	return out
}

func TestAddImageLabelsAddsProperties(t *testing.T) {
	layout := writeLayout(t, map[string]string{
		"org.opencontainers.image.source":   "https://github.com/org/app",
		"org.opencontainers.image.revision": "83b6f93",
	}, false)
	doc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6",` +
		`"metadata":{"component":{"type":"container","name":"x"}},"components":[]}`)

	labeled, err := AddImageLabels(doc, layout)
	if err != nil {
		t.Fatalf("AddImageLabels: %v", err)
	}
	props := properties(t, labeled)
	if got := props["syft:image:labels:org.opencontainers.image.source"]; got != "https://github.com/org/app" {
		t.Errorf("source label = %q, want the image config value", got)
	}
	if got := props["syft:image:labels:org.opencontainers.image.revision"]; got != "83b6f93" {
		t.Errorf("revision label = %q, want the image config value", got)
	}
}

func TestAddImageLabelsKeepsExistingMetadata(t *testing.T) {
	layout := writeLayout(t, map[string]string{"a": "1"}, false)
	doc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6",` +
		`"metadata":{"timestamp":"2026-11-27T00:00:00Z",` +
		`"tools":{"components":[{"type":"application","name":"syft"}]},` +
		`"component":{"type":"container","name":"quay.io/org/app:1.0"},` +
		`"properties":[{"name":"syft:distro:id","value":"rhel"}]},` +
		`"components":[{"type":"library","name":"keep"}]}`)

	labeled, err := AddImageLabels(doc, layout)
	if err != nil {
		t.Fatalf("AddImageLabels: %v", err)
	}
	props := properties(t, labeled)
	if props["syft:distro:id"] != "rhel" {
		t.Errorf("pre-existing property was dropped: %v", props)
	}
	if props["syft:image:labels:a"] != "1" {
		t.Errorf("label property missing: %v", props)
	}

	// Sibling metadata fields must survive.
	var d struct {
		Metadata struct {
			Timestamp string `json:"timestamp"`
			Component struct {
				Type string `json:"type"`
				Name string `json:"name"`
			} `json:"component"`
			Tools struct {
				Components []struct {
					Name string `json:"name"`
				} `json:"components"`
			} `json:"tools"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(labeled, &d); err != nil {
		t.Fatalf("SBOM is not valid JSON: %v", err)
	}
	if d.Metadata.Timestamp != "2026-11-27T00:00:00Z" {
		t.Errorf("metadata.timestamp = %q, want it preserved", d.Metadata.Timestamp)
	}
	if d.Metadata.Component.Name != "quay.io/org/app:1.0" || d.Metadata.Component.Type != "container" {
		t.Errorf("metadata.component = %v, want it preserved", d.Metadata.Component)
	}
	if len(d.Metadata.Tools.Components) != 1 || d.Metadata.Tools.Components[0].Name != "syft" {
		t.Errorf("metadata.tools = %v, want it preserved", d.Metadata.Tools)
	}
	if !strings.Contains(string(labeled), `"keep"`) {
		t.Error("components were dropped from the SBOM")
	}
}

func TestAddImageLabelsIsIdempotent(t *testing.T) {
	layout := writeLayout(t, map[string]string{"a": "1"}, false)
	doc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6",` +
		`"metadata":{"properties":[{"name":"syft:image:labels:a","value":"1"}]},"components":[]}`)

	labeled, err := AddImageLabels(doc, layout)
	if err != nil {
		t.Fatalf("AddImageLabels: %v", err)
	}
	props := properties(t, labeled)
	if len(props) != 1 {
		t.Errorf("properties = %v, want the single existing entry untouched", props)
	}
}

func TestAddImageLabelsFollowsNestedIndex(t *testing.T) {
	layout := writeLayout(t, map[string]string{"a": "1"}, true)
	doc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6",` +
		`"metadata":{"component":{"type":"container","name":"x"}},"components":[]}`)

	labeled, err := AddImageLabels(doc, layout)
	if err != nil {
		t.Fatalf("AddImageLabels: %v", err)
	}
	if got := properties(t, labeled)["syft:image:labels:a"]; got != "1" {
		t.Errorf("label property = %q, want it found through the index", got)
	}
}

func TestAddImageLabelsWithoutLabelsIsNoop(t *testing.T) {
	layout := writeLayout(t, nil, false)
	doc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{},"components":[]}`)

	labeled, err := AddImageLabels(doc, layout)
	if err != nil {
		t.Fatalf("AddImageLabels: %v", err)
	}
	if string(labeled) != string(doc) {
		t.Error("SBOM whose image has no labels should come back unchanged")
	}
}
