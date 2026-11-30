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
