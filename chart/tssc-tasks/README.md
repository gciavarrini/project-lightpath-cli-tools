# tssc-tasks

Tekton task wrappers from [cli-tools](https://github.com/project-lightpath/cli-tools).

The split is deliberate: tool invocation stays in the task (the build step
runs buildah, the SBOM step runs syft, each from its own image), while the
logic that needs tests lives in the `tssc` binary. Swapping or upgrading a
tool is a values change, not a rebuild.

Tasks included:

- `buildah-rhtap` — build an image with buildah, push it, generate and merge
  CycloneDX 1.6 SBOMs (source and image). Params and results match the task
  of the same name from tssc-validated-pattern, plus `NETWORK`, minus the
  cosign upload step. The build and scan steps carry the same scripts the
  demo's task carries; the merge step calls `tssc sbom merge`, which
  replaces the demo's inline Python with tested Go.

  Set `NETWORK` to `none` for a hermetic build: the build's RUN steps get
  no network, and a missing dependency fails the build instead of being
  downloaded. This also runs the RUN steps in an isolated container,
  which is what makes `--network` take effect. Leave `NETWORK` empty for
  the regular online build.

- `tssc-prefetch` — warm a Maven local repository from the Artifactory mirror
  into `dependencies/m2` inside the source workspace, for a hermetic build to
  consume offline. The cache is mounted read-only at `/root/.m2/repository`
  (Maven's default, so a Containerfile needs no `-Dmaven.repo.local`).
  Resolves only through the required `maven-settings` workspace: a dependency
  missing from the mirror fails the prefetch, never the build.

- `tssc-pr-create` — commit remediation changes (dependency manifest and
  generated tests, when present) to a deterministic branch and open one
  pull request per CVE, via `tssc pr create`. Idempotent: an existing open
  remediation PR is updated in place. The step image is the tssc binary
  image, which carries git for this task.

## Running the task

All steps of a TaskRun share one pod, so they share the UID the cluster's
SCC assigns it. The buildah step still needs room to work: it writes to a
`/var/lib/containers` volume and adds the `SETFCAP` capability, so the
ServiceAccount running the pipeline must be bound to an SCC that allows
that (on OpenShift, the `pipeline` ServiceAccount that Tekton creates
per namespace works, as used in the tssc-validated-pattern demo). The SBOM
steps need nothing beyond a plain pod.

The task has been exercised end to end with buildah and syft outside a
cluster (see the cli-tools README); a PipelineRun on a real cluster is the
remaining verification step.

The chart is published as an OCI artifact to
`quay.io/project-lightpath/tssc-tasks` on `v*` tags, versioned in lockstep
with the image (the release workflow checks `Chart.yaml` matches the tag).
Consume it pinned by version, for example with Helm:

    helm upgrade --install tssc-tasks \
      oci://quay.io/project-lightpath/tssc-tasks --version 0.1.0

Or as a chart dependency from the consuming pattern's `Chart.yaml`. The
merge step's image defaults to `quay.io/project-lightpath/tssc-cli-tools:latest`;
set `image.digest` to pin it to the exact digest printed in the release
job's summary (the digest wins over the tag when both are set). The buildah
and syft step images are digest-pinned in `values.yaml`; override
`buildahImage` or `syftImage` to swap or upgrade either tool.
