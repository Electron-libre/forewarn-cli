#!/usr/bin/env bash
# Uploads each SBOM `forewarn-<target>.cdx.json` of the directory given to the Forewarn service of FOREWARN_ENDPOINT,
# with the token of FOREWARN_TOKEN, as the product `forewarn-<target>` (ADR 0020), by the `forewarn` on PATH: that of
# the release, so an option given here must exist in the releases it uploads. Run by the job `upload` of release.yml
# and by upload.yml. Each SBOM is uploaded even when another fails; the script fails once all were tried. Without the
# endpoint or the token (a fork), it uploads nothing and says so with a notice.
set -eu

dir=$1
if [ -z "${FOREWARN_ENDPOINT:-}" ] || [ -z "${FOREWARN_TOKEN:-}" ]; then
  echo "::notice::FOREWARN_ENDPOINT or FOREWARN_TOKEN is not set: the SBOMs are not uploaded"
  exit 0
fi
failed=0
for sbom in "$dir"/forewarn-*.cdx.json; do
  forewarn upload --product "$(basename "$sbom" .cdx.json)" "$sbom" || failed=1
done
exit "$failed"
