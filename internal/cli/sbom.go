package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/project-lightpath/cli-tools/internal/sbom"
)

func newSbomCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sbom",
		Short: "Merge CycloneDX SBOMs",
	}
	cmd.AddCommand(newSbomMergeCmd())
	return cmd
}

type sbomMergeOpts struct {
	imageSBOM  string
	sourceSBOM string
	image      string
	output     string
	sbomsDir   string
	ociDir     string
}

func newSbomMergeCmd() *cobra.Command {
	var o sbomMergeOpts

	cmd := &cobra.Command{
		Use:   "merge",
		Short: "Merge source and image SBOMs into one CycloneDX document",
		Long: `Merges the SBOM of a source checkout into the SBOM of the image built
from it, deduplicating components by purl, and writes the merged document.

When --oci-dir is set, the image's config labels are added to the image SBOM
first, as syft:image:labels:<name> metadata properties -- newer syft releases
stopped writing them, and RHTPA reads org.opencontainers.image.source/revision
from them.

The output goes to --output and, when --sboms-dir is set, a copy named
sbom-cyclonedx.json lands there too -- that fixed name is what the
downstream tasks consume. The SBOM_BLOB_URL Tekton result records where the
merged SBOM would live as a registry blob.`,
		Args: cobra.NoArgs,
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			return bindEnv(cmd, map[string]string{
				"image-sbom":  "IMAGE_SBOM",
				"source-sbom": "SOURCE_SBOM",
				"image":       "IMAGE",
				"output":      "SBOM_OUTPUT",
				"sboms-dir":   "SBOMS_DIR",
				"oci-dir":     "OCI_DIR",
			})
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runSbomMerge(cmd, &o)
		},
	}

	f := cmd.Flags()
	f.StringVar(&o.imageSBOM, "image-sbom", "sbom-image.json", "path to the image SBOM")
	f.StringVar(&o.sourceSBOM, "source-sbom", "sbom-source.json", "path to the source SBOM")
	f.StringVar(&o.image, "image", "", "image reference the SBOMs describe (required)")
	f.StringVar(&o.output, "output", "sbom-cyclonedx.json", "where the merged SBOM goes")
	f.StringVar(&o.sbomsDir, "sboms-dir", "",
		"also copy the merged SBOM here as sbom-cyclonedx.json")
	f.StringVar(&o.ociDir, "oci-dir", "",
		"OCI image layout the image SBOM was scanned from; its config labels are restored into the image SBOM for the merge")
	_ = cmd.MarkFlagRequired("image")
	return cmd
}

func runSbomMerge(cmd *cobra.Command, o *sbomMergeOpts) error {
	imageDoc, err := os.ReadFile(o.imageSBOM)
	if err != nil {
		return fmt.Errorf("reading image SBOM: %w", err)
	}
	if o.ociDir != "" {
		// In memory: the syft step may have written the scan as a
		// different user than this container runs as.
		imageDoc, err = sbom.AddImageLabels(imageDoc, o.ociDir)
		if err != nil {
			return err
		}
	}
	sourceDoc, err := os.ReadFile(o.sourceSBOM)
	if err != nil {
		return fmt.Errorf("reading source SBOM: %w", err)
	}

	merged, err := sbom.Merge(imageDoc, sourceDoc)
	if err != nil {
		return err
	}
	if err := os.WriteFile(o.output, merged, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", o.output, err)
	}
	if o.sbomsDir != "" {
		if err := os.MkdirAll(o.sbomsDir, 0o755); err != nil {
			return fmt.Errorf("creating %s: %w", o.sbomsDir, err)
		}
		dest := filepath.Join(o.sbomsDir, "sbom-cyclonedx.json")
		if err := os.WriteFile(dest, merged, 0o644); err != nil {
			return fmt.Errorf("writing %s: %w", dest, err)
		}
	}

	url, err := sbom.BlobURL(o.image, merged)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(cmd.OutOrStdout(), url); err != nil {
		return err
	}
	return newResults().Write("SBOM_BLOB_URL", url)
}
