# 0020. Upload the release SBOMs to a Forewarn service, one product per target

- Status: accepted
- Date: 2026-11-30

## Context

The CI templates of `examples/ci/` tell vendors to upload the SBOM of each tagged release to a Forewarn service, but
the release workflow of this repository (ADRs 0015, 0016) only attaches its SBOMs to the GitHub release. It writes one
SBOM per target, four, all describing the product `forewarn` at the version of the tag; the upload route is per
product and version (`specs/upload-api.md`), so four uploads under the same names replace each other and the service
keeps only the last. The upload runs after the GitHub release is published, which cannot be undone, and the repository
is public: the endpoint and the token stay secrets.

## Decision

- **One product per target**: each SBOM is uploaded with `--product forewarn-<target>` and the version of its
  `metadata.component`, so the service keeps the inventory of each binary. Uploading one target only would leave the
  platform-specific crates of the others out; merging the four SBOMs into one would need another `jq` program for an
  inventory no binary has.
- **A job of its own**, `upload`, after the job `release`, on a tag only: it runs the `forewarn` of the commit (the
  `x86_64-unknown-linux-musl` archive the workflow built) with `FOREWARN_ENDPOINT` and `FOREWARN_TOKEN` read from
  secrets, with no permission but reading the contents. A failed upload fails that job, not the release already
  published, and the job is re-run alone (`gh run rerun --failed`), `forewarn upload` never retrying itself.
- **Each SBOM is uploaded even when another fails**; the job fails once all were tried.
- **Skipped with a notice** while either secret is unset (a fork, before the account exists).

## Consequences

- The project runs its own upload path on each release, against a real service.
- The service lists four products, `forewarn-<target>`, rather than one `forewarn`.
- `crates/forewarn/tests/release_workflow.rs` runs the upload script of that step, `.github/upload-sboms.sh`, against
  the binary of the commit and a loopback service.
