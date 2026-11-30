---
priority: medium
why: 'the project should use the upload it tells vendors to run in their CI; nothing is blocked without it, the daily watch already covers the releases'
---
# Upload the SBOMs of each release to a Forewarn service

# Goal
The CI templates tell vendors to upload the SBOM of each tagged release to a Forewarn service (`forewarn upload`), but
the release workflow of this repository never does: its SBOMs are only attached to the GitHub release. Upload them on
each tag, as a vendor would, so that the project runs its own upload path against a real service, under an account of
its own, and that service keeps the inventory of every released version.

# Findings
* `.github/workflows/release.yml` writes one completed SBOM per target (`sbom/forewarn-<target>.cdx.json`, four
  targets) in the job `notices` and attaches them in the job `release`; no step calls `forewarn upload`.
* `.github/workflows/watch.yml` matches those SBOMs each day and keeps reports and drafts as artifacts; it uploads
  nothing either.
* `examples/ci/github-actions.yml` uploads on a tag with the secrets `FOREWARN_ENDPOINT` and `FOREWARN_TOKEN`.
* The upload route is per product and version (`specs/upload-api.md`): the four SBOMs share the product `forewarn`
  and the version of the tag, so four uploads under the same names replace each other (a `200`, the SBOM of a known
  version replaced, `specs/upload-api.md` and the CUP-12 scenario of `specs/cli-upload.md`) and only the last target
  is kept.

# Approach
1. Add a step to the job `release`, after the GitHub release is created, that runs the `forewarn` of the commit (the
   `x86_64-unknown-linux-musl` archive of `dist/`) on the SBOMs, with `FOREWARN_ENDPOINT` and `FOREWARN_TOKEN` read
   from secrets, and skipped with a notice while either is unset (forks, before the account exists).
2. Choose how the four targets map to products, to decide at step 1 of the workflow:
   a. one product per target, `--product forewarn-<target>`;
   b. upload only one target's SBOM (they differ only by platform-specific crates);
   c. merge them into one SBOM of the product (more work, a new `jq` program).
3. Decide whether a failed upload fails the release job (after the GitHub release exists) or only warns: the
   release is already published at that point.
4. Document the secrets and the product names in `docs/user-guide.md` (the release section) and check the step in
   `crates/forewarn/tests/release_workflow.rs`.

# Resources
* `.github/workflows/release.yml`, `.github/workflows/watch.yml`, `examples/ci/github-actions.yml`
* `specs/cli-upload.md`, `specs/upload-api.md`, `specs/sbom-upload.md`
* ADRs 0015, 0016, 0018
* `crates/forewarn/tests/release_workflow.rs`, `crates/forewarn/tests/ci_templates.rs`

# Hints
* This repository is public: the endpoint stays in a secret, never in the workflow, a log or the docs.
* `forewarn upload` exits with 8 to 11 when the SBOM is not stored; a `503` says a retry is safe, the command never
  retries itself.
* A pull request runs `release.yml` without publishing: the upload step must only run on a tag.

# Tracking

Plan: validated by Cedric Brancourt <cedric.brancourt@gmail.com> on 2026-11-30

## Understanding
On each tag, upload the four release SBOMs to a Forewarn service with the `forewarn` the workflow built, endpoint and
token from secrets, skipped with a notice when either is unset. Out of scope: `watch.yml`, a retry, merging the SBOMs.
Means: a job `upload` of its own after `release` (re-runnable alone, the release untouched), one product
`forewarn-<target>` per SBOM (ADR [0020](../../docs/adr/0020-upload-the-release-sboms-one-product-per-target.md)).

## Plan
1. [x] Share the loopback service stub of `crates/forewarn/tests/upload.rs` in a test module of its own, no change of
   behaviour; verified by `cargo test` (the upload tests unchanged and green). (autonomous)
2. [x] The job `upload` of `.github/workflows/release.yml`, the release section of `docs/user-guide.md` (secrets,
   product names), ADR 0020 accepted; verified by `release_workflow.rs`: the upload step run with `bash` against the
   binary of the commit and the stub uploads each SBOM under `forewarn-<target>` and its version and fails after
   trying all when one is refused, prints a notice and sends nothing without the secrets, and the job runs on a tag
   only, after `release`, its endpoint and token from `secrets.`. (autonomous)
3. [x] The fixes of the `high` review of the issue: the comment of the job `upload`, `workflow_job` stopping at the
   comment of the next job, a test that the job installs an archive the release builds and reads the SBOMs where it
   downloads them, the refusal shown in the log; verified by `release_workflow.rs`. (autonomous)

## Decisions
- Mode: autonomous
- Base commit: 24e885ad0e1805bf443128975fd7a7036dc8838d
- Products: one per target, `forewarn-<target>` (1 a).
- A failed upload fails the job `upload` once every SBOM was tried; the release stays published (2 a).

## Deliverable 1
done: the loopback service of the upload tests moved to `crates/forewarn/tests/service/mod.rs`, `upload.rs` using it.

| check | result |
|---|---|
| tests | pass (`upload.rs` 18 unchanged) |
| lint | pass |
| specs | unchanged |
| docs | none (test helper; ADR 0020 draft committed with it) |
| code review | see below |

red: none (a move, no new behaviour)
Code review: no findings (test files and the ADR draft only)

not verified: none

decisions needed: none

## Deliverable 2
done: the job `upload` of `release.yml` (after `release`, on a tag, secrets, one product `forewarn-<target>`, every
SBOM tried, a notice without the secrets), its tests in `release_workflow.rs`, ADR 0020 accepted, the guide (Install),
`CLAUDE.md` and the ADR table of `docs/architecture.md`.

| check | result |
|---|---|
| tests | pass (`release_workflow.rs` 13, the upload step run with `bash` on Unix) |
| lint | pass |
| specs | n/a (no spec covers the release workflow) |
| docs | guide, `CLAUDE.md`, architecture, ADR 0020 |
| code review | see below |

red: none traced (no spec): the four new tests failed with `the release workflow has no job upload`
Code review: no findings

not verified: the job on GitHub itself (artifact download, `GITHUB_PATH`, the secrets), first run at the next tag

decisions needed: none

## High review of the issue
Code review: 4 findings, all fixed in deliverable 3: the comment of the job `upload` said the uploads replace each
other; nothing checked the install step and the `notices` path; `workflow_job` kept the comment of the next job; the
refusal test did not check the reason reaches the log.

## Deliverable 3
done: the four fixes of the `high` review.

| check | result |
|---|---|
| tests | pass (`release_workflow.rs` 14) |
| lint | pass |
| specs | n/a |
| docs | the comment of the job `upload` |
| code review | see below |

red: none (guards of the existing job: the install test and the refusal reason pass on the job as written)
Code review: no findings

not verified: the job on GitHub itself, first run at the next tag

decisions needed: none

All deliverables done. The secrets `FOREWARN_ENDPOINT` (the hosted beta) and `FOREWARN_TOKEN` (an account of the
project there) are set (2026-11-30); the first upload runs at the next tag.
