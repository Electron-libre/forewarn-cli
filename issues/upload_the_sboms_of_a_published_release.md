---
priority: medium
why: 'the service holds no SBOM of the current release until one is uploaded; nothing else is blocked, the daily watch covers the release meanwhile'
---
# Upload the SBOMs of a published release without a new release

# Goal
The job `upload` of `.github/workflows/release.yml` sends the SBOMs of a release to the Forewarn service only on the
push of its tag. A release published before that job existed, or whose upload failed or was skipped (secrets unset,
service down), can only reach the service through a new release. Add a workflow run by hand on GitHub that uploads the
SBOMs a published release attached, with the secrets of the repository, so that the service holds the inventory of a
released version without cutting another one.

# Findings
* v0.7.0 (release run 44695832832, 2026-11-20) was published before the commit adding the job `upload` (`55ab718`):
  its four SBOMs (`forewarn-<target>.cdx.json`) are attached to the GitHub release and were never uploaded.
* The secrets `FOREWARN_ENDPOINT` and `FOREWARN_TOKEN` are set on the repository (commits `ea412a0`, `e54e1a3`); they
  cannot be read outside a workflow run.
* No workflow uploads outside a tag: `release.yml` runs on a tag push only, `watch.yml` (`workflow_dispatch` and a
  schedule) downloads the latest release and checks it against `SHA256SUMS` and its build provenance, but uploads
  nothing.
* A local run on 2026-11-30: the four SBOMs of v0.7.0 downloaded with `gh release download` match `SHA256SUMS`, and
  `forewarn upload --dry-run --product forewarn-<target>` accepts each (product `forewarn-<target>`, version `0.7.0`).

# Approach
1. A new workflow `.github/workflows/upload.yml`, `workflow_dispatch` only, with an input `tag` (the latest release
   when empty): download the `x86_64-unknown-linux-musl` archive, the SBOMs and `SHA256SUMS` of that release, check
   them and their build provenance as `watch.yml` does, install its `forewarn`, then run the loop of the job `upload`
   of `release.yml` (`--product forewarn-<target>`, each SBOM tried, the job failing once all were).
2. Or a `workflow_dispatch` on `release.yml` running only the job `upload` on the assets of the tag given: fewer files,
   but the release workflow then serves two purposes and its other jobs need a guard each.
3. Share the upload loop between the two workflows (a script under `.github/`) or keep it duplicated and checked equal
   by a test.
4. Test it in `crates/forewarn/tests/release_workflow.rs` or `ci_templates.rs` as the job `upload` is (the step run
   with `bash` against the binary of the commit and a loopback service), and document it in `docs/user-guide.md`
   (the release section) and `CLAUDE.md`.

# Resources
* `.github/workflows/release.yml` (job `upload`), `.github/workflows/watch.yml` (download and checks)
* ADRs [0015](../docs/adr/0015-distribute-release-binaries-on-github-before-crates-io.md),
  [0020](../docs/adr/0020-upload-the-release-sboms-one-product-per-target.md)
* `specs/cli-upload.md`, `specs/upload-api.md`
* `crates/forewarn/tests/release_workflow.rs`, `crates/forewarn/tests/ci_templates.rs`
* `issues/done/upload_the_release_sboms_to_the_service.md`

# Hints
* This repository is public: the endpoint stays in a secret, never in the workflow, a log or the docs.
* The `forewarn` used must be that of the release (checked against its provenance), like `watch.yml`: an option given
  to it must exist in that release.
* Uploading the same product and version again replaces the stored SBOM (`200`): re-running is safe.
* Once merged, run it on v0.7.0: `gh workflow run upload.yml -f tag=v0.7.0`.
