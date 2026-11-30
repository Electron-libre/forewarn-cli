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
* ADRs [0015](../../docs/adr/0015-distribute-release-binaries-on-github-before-crates-io.md),
  [0020](../../docs/adr/0020-upload-the-release-sboms-one-product-per-target.md)
* `specs/cli-upload.md`, `specs/upload-api.md`
* `crates/forewarn/tests/release_workflow.rs`, `crates/forewarn/tests/ci_templates.rs`
* `issues/done/upload_the_release_sboms_to_the_service.md`

# Hints
* This repository is public: the endpoint stays in a secret, never in the workflow, a log or the docs.
* The `forewarn` used must be that of the release (checked against its provenance), like `watch.yml`: an option given
  to it must exist in that release.
* Uploading the same product and version again replaces the stored SBOM (`200`): re-running is safe.
* Once merged, run it on v0.7.0: `gh workflow run upload.yml -f tag=v0.7.0`.

# Tracking

Plan: validated by Cedric Brancourt <cedric.brancourt@gmail.com> on 2026-11-30

## Understanding
A workflow `.github/workflows/upload.yml`, run by hand (`workflow_dispatch`, input `tag`, the latest release when
empty), downloads the archive, SBOMs and `SHA256SUMS` of that release, checks them and their build provenance as
`watch.yml` does, then uploads each SBOM with that release's `forewarn` as `release.yml` does. Out of scope: a spec (no
spec covers the workflows), `watch.yml`, a retry, a new ADR (ADR 0020 holds; the guide names the workflow).

## Plan
1. [x] Move the upload loop of the job `upload` of `release.yml` into `.github/upload-sboms.sh <directory>` (the job
   checks out the tag and runs it), no change of behaviour; verified by `release_workflow.rs`: the three tests of the
   step run the script, and the job runs it on `notices/sbom`. (autonomous)
2. [x] `.github/workflows/upload.yml`: `workflow_dispatch` only, input `tag` passed through `env` (latest when empty,
   resolved to its tag name), the downloads checked with `sha256sum` and `gh attestation verify` (signer
   `release.yml`, source ref the tag), its `forewarn` installed and checked to print the tag's version, then
   `upload-sboms.sh` on the downloaded SBOMs with the secrets; the guide (release section) and `CLAUDE.md`; verified by
   `release_workflow.rs`: triggered by hand only, secrets from `secrets.`, it runs the shared script, downloads files
   the release publishes (the check of `watch.yml` shared) and the `forewarn` options it gives exist. (autonomous)
3. [x] The fixes of the `high` review of the issue: a tag older than v0.4.0 (no `forewarn upload`) refused before any
   download, the tag input never printed before it is checked, the options of the script checked against those of
   v0.4.0, the constants of the Linux and Unix runs under their `cfg`, `step_run` stopping at the next step, ADR 0020
   naming the script; verified by `upload_workflow.rs`, `ci_templates.rs`, `release_workflow.rs`. (autonomous)

## Decisions
- Mode: autonomous
- Base commit: d4d60ab02401e989cad9178bea781541cc71bb0d
- The upload loop shared in a script `.github/upload-sboms.sh` both workflows run (1 a).
- A workflow of its own, `upload.yml`, `release.yml` untouched but for the script (2 a).
- The provenance verified against the tag (`--source-ref`) and the binary checked to print its version (3 a).

## Deliverable 1
done: the upload loop of the job `upload` of `release.yml` moved to `.github/upload-sboms.sh <directory>`, the job
checking out the repository before its downloads and running it on `notices/sbom`; the step tests run the script.

| check | result |
|---|---|
| tests | pass (`release_workflow.rs` 15) |
| lint | pass |
| specs | n/a (no spec covers the workflows) |
| docs | `CLAUDE.md` (the release paragraph); the guide unchanged (same behaviour); ADR 0020 left as written |
| code review | see below |

red: none traced (no spec): the four tests failed with `.github/upload-sboms.sh: No such file or directory`
Code review: no findings

not verified: the job on GitHub itself (the checkout before the downloads), first run at the next tag

decisions needed: none

## Deliverable 2
done: `.github/workflows/upload.yml` (by hand, input `tag` through `env`, the latest release when empty, refused
unless `v<X.Y.Z>`, the files checked against `SHA256SUMS` and their provenance at the tag, the binary checked to print
the tag's version, then `upload-sboms.sh`); its runs in `upload_workflow.rs` (Linux: GNU `sha256sum`), the download
check of `watch.yml` in `ci_templates.rs` extended to it and the options of the script checked; `step_run` shared in
`ci_template`; the guide (Install), `CLAUDE.md`, the docs map.

| check | result |
|---|---|
| tests | pass (`upload_workflow.rs` 7, `ci_templates.rs` 6, `release_workflow.rs` 15) |
| lint | pass |
| specs | n/a (no spec covers the workflows) |
| docs | guide (Install), `CLAUDE.md`, `.claude/update-docs-map.md` |
| code review | see below |

red: none traced (no spec): the seven tests of `upload_workflow.rs` and the download check failed with
`.github/workflows/upload.yml: No such file or directory`
Code review: no findings

not verified: the workflow on GitHub itself (`gh release view`, `gh attestation verify --source-ref`, the secrets),
first run on v0.7.0 once merged: `gh workflow run upload.yml -f tag=v0.7.0`

decisions needed: none

## High review of the issue
Code review: 6 findings, all fixed in deliverable 3: `upload.yml` accepted v0.1.0 to v0.3.0, which have no
`forewarn upload` (checked in `CHANGELOG.md`: it arrived in 0.4.0); the options of the script were checked against the
binary of the commit only, not the oldest release it runs; `DOWNLOAD`, `UPLOAD` and `UPLOAD_SCRIPT` unused on macOS or
Windows; `step_run` could read the `run:` of a later step; the raw tag input printed in an `::error::` line; ADR 0020
still naming the upload step.

## Deliverable 3
done: the six fixes of the `high` review; the guide names 0.4.0 as the oldest release the workflow uploads.

| check | result |
|---|---|
| tests | pass (`upload_workflow.rs` 7, `ci_templates.rs` 7, `release_workflow.rs` 15) |
| lint | pass |
| specs | n/a |
| docs | guide (Install), ADR 0020 (Consequences), the comment of `upload.yml` |
| code review | see below |

red: none traced (no spec): `v0.3.0` was downloaded (`release download v0.3.0 …` in the log of `gh`) instead of refused
Code review: no findings

not verified: the workflow on GitHub itself, first run on v0.7.0 once merged: `gh workflow run upload.yml -f tag=v0.7.0`

decisions needed: none

All deliverables done.
