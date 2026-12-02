package sbom

import (
	"context"
	"fmt"
	"io"
	"os"

	// The pure-Go sqlite driver the RPM cataloger needs for newer RPM
	// databases. syft's own main imports it; as a library it is the
	// embedder's job. Pure Go on purpose: no cgo, so the binary still
	// cross-compiles.
	_ "modernc.org/sqlite"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/format"
	"github.com/anchore/syft/syft/format/cyclonedxjson"

	"github.com/project-lightpath/cli-tools/internal/version"
)

// OutputFormat is the syft output format every SBOM this tool writes uses.
//
// CycloneDX 1.6, not 1.5: RHTPA Exploit Intelligence accepts CycloneDX 1.6
// or SPDX 2.3 only, and silently has nothing to work with otherwise. 1.6 is
// a superset here -- RHTPA ingests it the same way, and the
// syft:image:labels:* properties carried over from the image labels are
// identical. This is deliberately not a flag: a per-run choice is one
// misconfigured run away from an SBOM the scanner cannot read.
const OutputFormat = "cyclonedx-json@1.6"

// Scan is one scan: what to scan and where the SBOM goes.
//
// Scheme is restricted to the two the pipeline uses: "dir" for a source
// checkout and "oci-dir" for an OCI image layout on disk. The restriction is
// deliberate -- a typo'd scheme would otherwise fall through to another
// source provider, and a scheme like "registry" would turn a build step
// into a network fetch.
type Scan struct {
	Scheme string
	Path   string
	Output string
}

func (s Scan) validate() error {
	switch s.Scheme {
	case "dir", "oci-dir":
	default:
		return fmt.Errorf("unsupported scan scheme %q (want dir or oci-dir)", s.Scheme)
	}
	if s.Path == "" || s.Output == "" {
		return fmt.Errorf("a %s scan needs both a path and an output", s.Scheme)
	}
	return nil
}

// RunScans runs each scan with the syft library, in order, stopping at the
// first failure.
//
// The dir argument is accepted for signature compatibility with the CLI
// wrapper. The syft CLI used it to pick up a repository's .syft.yaml (only
// read from the working directory, anchore/syft#2465); the library resolves
// no such config file, so a repository shipping one now gets default
// cataloging. Same for stdout/stderr: the library logs nowhere by default
// and the SBOM is returned in memory.
func RunScans(scans []Scan, _ string, _, _ io.Writer) error {
	for _, s := range scans {
		if err := s.validate(); err != nil {
			return err
		}
		if err := runScan(s); err != nil {
			return fmt.Errorf("syft %s:%s: %w", s.Scheme, s.Path, err)
		}
	}
	return nil
}

// runScan is one library invocation of syft: resolve the source, catalog
// it, encode CycloneDX 1.6, write the output file.
func runScan(s Scan) error {
	ctx := context.Background()

	// Only the named provider may resolve the input, and it gets the bare
	// path: the scheme prefix is how the CLI selects a provider, not part
	// of the input the library expects. Without the named provider the
	// library tries providers in turn, and "registry:" would mean a
	// network fetch from inside a build step.
	srcCfg := syft.DefaultGetSourceConfig().WithSources(s.Scheme)
	src, err := syft.GetSource(ctx, s.Path, srcCfg)
	if err != nil {
		return err
	}
	defer src.Close()

	sbomCfg := syft.DefaultCreateSBOMConfig().
		WithTool("tssc", version.Version, nil)
	doc, err := sbomCfg.Create(ctx, src)
	if err != nil {
		return err
	}

	encCfg := cyclonedxjson.DefaultEncoderConfig()
	encCfg.Version = "1.6"
	encoder, err := cyclonedxjson.NewFormatEncoderWithConfig(encCfg)
	if err != nil {
		return err
	}
	out, err := format.Encode(*doc, encoder)
	if err != nil {
		return err
	}
	return os.WriteFile(s.Output, out, 0o644)
}
