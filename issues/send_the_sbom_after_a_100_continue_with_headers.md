---
priority: high
depends_on: [cli_upload_command, tell_refused_credentials_answered_before_the_body]
why: 'no release can upload its SBOMs to a service whose 100 Continue carries headers: the job upload of release.yml and upload.yml fail on every target'
---
# Send the SBOM after a 100 Continue that carries headers

# Goal
An upload sends `Expect: 100-continue` (UPL-14). When the service answers `100 Continue` with header fields, which
RFC 9110 (section 15.2) allows on an interim response, `ureq-proto` 0.7.1 refuses it with
`Error::HeadersWith100` (`src/client/recvresp.rs`), `ureq` 3.5.2 returns `Error::Protocol`, and `upload` in
`crates/forewarn-upload/src/send.rs` maps it to `Unreachable`: the SBOM never reaches a service that is up and ready
to read it. The upload should store the SBOM on such a service, and a release carrying the fix should upload its own
SBOMs.

# Findings
* 2026-11-30, run `46393660834` of `.github/workflows/upload.yml` for `v0.7.0` on the Forewarn service of the
  repository secrets: the release downloaded, checked and installed, then each of the 4 SBOMs failed with
  `error: cannot reach the service at ***: protocol: received headers with 100-continue response`.
* `ureq` 3.5.2 and `ureq-proto` 0.7.1 are the newest versions on crates.io (`cargo update --dry-run` changes
  nothing): no upstream fix to take.
* Every release with `forewarn upload` (v0.4.0 to v0.7.0) sends the expectation, and `upload.yml` runs the forewarn
  of the release it uploads: a fix on `main` uploads only the releases that carry it.
* The loopback servers of `crates/forewarn-upload/tests/upload.rs` answer `HTTP/1.1 100 Continue` without headers, so
  no test covers this answer.

# Approach
1. Reproduce first: a loopback server answering `100 Continue` with a header field (e.g. `Server`), then `201`.
2. Candidates, to choose from after the measure:
   1. On `Error::Protocol(HeadersWith100)`, send the request once more without `Expect: 100-continue`, as UPL-15
      does after a `417`: the body was not sent, the service processed nothing. Check whether `ureq_proto::Error`
      can be matched from `forewarn-upload` (`ureq` re-exports it inside `Error::Protocol`; a direct dependency on
      `ureq-proto` may be needed).
   2. Report upstream (`algesten/ureq`) that an interim `100` with header fields is valid HTTP/1.1, and drop the
      fallback once a fixed `ureq-proto` is released.
   3. Drop `Expect: 100-continue`: loses UPL-14 (refused credentials read before the body), not wanted.
3. Then release, and check the job `upload` of `release.yml` stores the SBOMs of each target.

# Specs
* `specs/sbom-upload.md`: amend UPL-15 (or add a requirement) for a `100 Continue` the client cannot read, with a
  scenario; amend the non-goal on a retry, which names only the `417`.

# Resources
* `crates/forewarn-upload/src/send.rs` (`upload`, `agent`), `crates/forewarn-upload/tests/upload.rs`.
* `specs/sbom-upload.md` UPL-14, UPL-15; ADR 0018.
* `.github/workflows/upload.yml`, `.github/upload-sboms.sh`.
* `issues/done/tell_refused_credentials_answered_before_the_body.md`: why the expectation is sent.

# Hints
* The endpoint is a secret: the run log shows `***`, nothing about the service may be named in this repository.
* Keep the fallback to one more request, never a loop: the non-goal on retries stands for any other failure.
