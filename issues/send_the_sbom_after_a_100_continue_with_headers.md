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

# Tracking

Plan: validated by Cedric Brancourt <cedric.brancourt@gmail.com> on 2026-11-30

## Understanding
A `100 Continue` with header fields makes `ureq-proto` fail before the body is sent: send the request once more
without the expectation (candidate 2.1, UPL-16), matching `ureq_proto::Error::HeadersWith100` through a direct
dependency on `ureq-proto` (`ureq` does not re-export it). Out of scope: the upstream report and the release, the user's.

## Plan
1. [x] Fallback on a `100 Continue` with headers: the loopback server of `tests/upload.rs` gains a mode answering
   `100 Continue` with a `Server` field, `upload` sends once more without `Expect` on `HeadersWith100`, ADR 0018 and
   the docs say so; verified by the two UPL-16 scenarios in `crates/forewarn-upload/tests/upload.rs`; makes true UPL-16. (autonomous)
2. [x] Fixes of the `high` review: no second request for a `100 Continue` with headers once the SBOM may be sent
   (after the 1 s wait), no third request on a `417` to the second; verified by two more UPL-16 tests; makes true UPL-16. (autonomous)

## Decisions
- Mode: autonomous
- Base commit: e95a1ee9333260c04e16c169109b56b342babd95
- Upstream report: not in this issue (answer 1 a).
- Release and the check of the job `upload`: after the close, on the trunk (answer 2 a).

## Deliverable 1 summary
done: `upload` sends the request once more without `Expect` when `ureq-proto` refuses a `100 Continue` with header
fields (UPL-16); spec, ADR 0018, user guide and `CLAUDE.md` say so.

| check | result |
|---|---|
| tests | `cardinal run project-check` passes |
| lint | clippy pedantic clean |
| specs | `check-specs` clean, `sbom-upload` accepted |
| docs | user guide, `CLAUDE.md`, ADR 0018 |
| code review | `low`: no findings |

red: UPL-16: `stored: Unreachable { endpoint: "http://127.0.0.1:39251", reason: "protocol: received headers with 100-continue response" }`
Code review: no findings
not verified: a real service answering `100 Continue` with headers (only the loopback server); waits for a release.
decisions needed: none

## Deliverable 2 summary
done: the fallback of UPL-16 only within 1 s of the start of the request (later, the SBOM may be sent: unreachable,
no other request), the `417` resend only for a request that asked the expectation; spec, ADR 0018, user guide.

| check | result |
|---|---|
| tests | `cardinal run project-check` passes |
| lint | clippy pedantic clean |
| specs | `check-specs` clean, `sbom-upload` accepted |
| docs | user guide, ADR 0018, `Cargo.toml` comment |
| code review | `low`: 1 finding |

red: UPL-16: `assertion left == right failed` (3 requests for 2) and `the upload fails: Created(...)` (the SBOM sent twice)

`high` review of deliverable 1: 4 findings, all fixed here (late `100` with headers sent twice; third request on a
`417`; `ureq-proto` bound to the version `ureq` uses, said in `Cargo.toml` and ADR 0018 rather than pinning `ureq`,
which would hold back its fixes; the tests of both cases).
Code review: 1 finding
- nit, the 1 s counts the connection (DNS, TCP, TLS) too: kept, `ureq` does not expose when the head is sent; UPL-16
  and ADR 0018 say "of the start of the request". A slow handshake only fails as before, never sends twice.
not verified: a real service answering `100 Continue` with headers, and its handshake time against the 1 s; waits for
a release.
decisions needed: none

## State
Done: both deliverables committed. Left: the release and the check of the job `upload` of `release.yml`, on the trunk after the merge.
