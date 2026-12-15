# tssc-cli-tools

Supply-chain security tools for the [tssc-validated-pattern][pattern] pipelines,
built as one Go binary in one container image.

[pattern]: https://github.com/project-lightpath/tssc-validated-pattern

## Layout

```
cmd/tssc/            single entrypoint
internal/
  cli/               subcommand wiring, flag surface, env fallbacks
  forge/             git-forge interface (find/create/update PR); GitHub and GitLab impls
  gitx/              git plumbing: branch, stage, commit, push
  imageref/          image-reference syntax used by the sbom subcommand
  maven/             pom parsing for tssc bump maven
  sbom/              CycloneDX merging and image labels (tssc sbom ...)
  tekton/            result files, CA bundle
  version/           build metadata stamped in by the linker
chart/tssc-tasks/    Helm chart: Task wrappers around the binary and the tools
```

The image also installs busybox-style symlinks, so a Task can call
`rhtpa-analyze` instead of `tssc rhtpa analyze`. See
`internal/cli/root.go:argv0Aliases`.

## Conventions

- Every flag also accepts an environment variable (e.g. `--component` /
  `COMPONENT_NAME`); flags win when both are set. The mapping is declared
  per command.
- Tekton results are written to `/tekton/results` when it exists, and
  skipped otherwise.
- Task wrappers run the tools from their own images and call `tssc` for the
  logic. Tool invocation (buildah, syft) stays as task steps, each with its
  own image configurable through the chart values; the logic that needs
  tests (SBOM merge, image labels) is `tssc` subcommands. They live as chart
  templates in `chart/tssc-tasks/`, one source of truth, rather than as
  loose YAML next to a separate chart copy.

## Published image

`quay.io/project-lightpath/tssc-cli-tools`, built for `linux/amd64` and
`linux/arm64`. CI publishes on every merge to `main` and on `v*` tags. Release
tags must use the `vMAJOR.MINOR.PATCH` form, such as `v1.2.3`:

| tag | meaning |
|---|---|
| `sha-<full-commit>-run-<run-id>-<attempt>` | one workflow attempt for a commit; unique across reruns and release events |
| `latest` | newest `main` commit whose serialized promotion passed the freshness check |
| `vX.Y.Z` | release tag for a `vMAJOR.MINOR.PATCH` push |

Pin by digest in a Tekton Task rather than by tag — the digest is printed in
the publish job's summary:

```yaml
image: quay.io/project-lightpath/tssc-cli-tools@sha256:...
```

The digest-pinned consumer is
[`tssc-bump-maven`][consumer] in tssc-validated-pattern; update that Task's
digest when you publish.

[consumer]: https://github.com/project-lightpath/tssc-validated-pattern/blob/main/pipelines/tasks/tssc-bump-maven.yaml

The task's other step images (buildah, syft) are digest-pinned in the
chart's `values.yaml`. The syft default is the Red Hat GA package on
`registry.access.redhat.com` (`hi/syft`, component hummingbird); that
registry is anonymous, so a TaskRun needs no registry credentials to pull
it. Override `syftImage` in the chart values to point the task at a
different scanner, or bump its digest to upgrade.

## Published chart

The Task wrappers ship as the [`tssc-tasks`][chart] Helm chart, published as
an OCI artifact to `quay.io/project-lightpath/tssc-tasks` on `v*` tags,
versioned in lockstep with the image (CI refuses a release whose tag does not
match `Chart.yaml`). Consume it pinned by version, e.g.:

    helm pull oci://quay.io/project-lightpath/tssc-tasks --version 0.1.0

See `chart/tssc-tasks/README.md` for the values (the tssc image reference,
its digest pin, and the buildah and syft step images).

[chart]: chart/tssc-tasks/

## Development

```
make            # tidy, vet, test, build
make test       # go test ./... -race
make image      # podman build
```
