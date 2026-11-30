//! The workflow run by hand that uploads the SBOMs of a published release, `.github/workflows/upload.yml`: a release
//! published before the job `upload` of the release workflow existed, or whose upload failed, reaches the Forewarn
//! service without a new release (ADR 0020). It runs by hand only, with the secrets of the repository, the tag given
//! through the environment; its download step runs here with `bash` against a stub of `gh` serving a release of the
//! binary of this commit, then its upload step against a loopback service.

#[cfg(target_os = "linux")]
mod ci_template;
#[cfg(target_os = "linux")]
mod common;
#[cfg(target_os = "linux")]
mod service;

use std::fs;
use std::path::{Path, PathBuf};

const WORKFLOW: &str = ".github/workflows/upload.yml";

/// The step that downloads the release and installs its `forewarn`.
#[cfg(target_os = "linux")]
const DOWNLOAD: &str = "Download the release and install its forewarn";

/// The step that uploads the SBOMs.
#[cfg(target_os = "linux")]
const UPLOAD: &str = "Upload the SBOM of each target";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the crate lives two levels below the workspace root")
        .to_path_buf()
}

fn read(relative: &str) -> String {
    let path = workspace_root().join(relative);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The keys of the `on:` block of the workflow, trimmed.
fn triggers(workflow: &str) -> Vec<String> {
    workflow
        .lines()
        .skip_while(|line| *line != "on:")
        .skip(1)
        .take_while(|line| line.is_empty() || line.starts_with(' '))
        .map(|line| line.trim().to_owned())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

#[test]
fn the_upload_workflow_runs_by_hand_only_for_the_tag_given() {
    let workflow = read(WORKFLOW);
    let triggers = triggers(&workflow);

    assert_eq!(
        triggers.first().map(String::as_str),
        Some("workflow_dispatch:"),
        "{triggers:?}"
    );
    assert!(
        triggers.iter().all(
            |key| !["push:", "pull_request:", "schedule:", "workflow_run:"].contains(&key.as_str())
        ),
        "{triggers:?}"
    );
    assert!(triggers.contains(&"tag:".to_owned()), "{triggers:?}");
    // The tag reaches the shell through the environment only, never written into a script.
    let uses: Vec<&str> = workflow
        .lines()
        .map(str::trim)
        .filter(|line| line.contains("inputs.tag"))
        .collect();
    assert_eq!(uses, ["TAG: ${{ inputs.tag }}"]);
}

#[test]
fn the_upload_workflow_uploads_with_the_secrets_and_the_shared_script() {
    let workflow = read(WORKFLOW);
    let keys: Vec<&str> = workflow.lines().map(str::trim).collect();

    assert!(
        keys.contains(&"FOREWARN_ENDPOINT: ${{ secrets.FOREWARN_ENDPOINT }}"),
        "{workflow}"
    );
    assert!(
        keys.contains(&"FOREWARN_TOKEN: ${{ secrets.FOREWARN_TOKEN }}"),
        "{workflow}"
    );
    assert!(keys.contains(&"- uses: actions/checkout@v4"), "{workflow}");
    assert!(
        keys.contains(&"run: bash .github/upload-sboms.sh \"$RUNNER_TEMP/release\""),
        "{workflow}"
    );
}

#[cfg(target_os = "linux")]
mod run {
    //! `sha256sum` is that of GNU coreutils, which macOS lacks: these runs are Linux only.

    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;

    use serde_json::json;
    use tempfile::TempDir;

    use super::{DOWNLOAD, UPLOAD, WORKFLOW, read, workspace_root};
    use crate::ci_template::step_run;
    use crate::common::{Run, run_command};
    use crate::service::Service;

    /// The version of the binary of this commit, that of the release the stub serves.
    const VERSION: &str = env!("CARGO_PKG_VERSION");

    /// A `gh` that logs its arguments to `$GH_LOG`, prints `$GH_LATEST` as the tag of the latest release, copies the
    /// files of `$GH_RELEASE` for the release `$GH_RELEASE_TAG` only, and finds every attestation valid.
    const GH: &str = r#"#!/bin/bash
echo "$*" >> "$GH_LOG"
case "$1 $2" in
  "release view") echo "$GH_LATEST" ;;
  "release download")
    [ "$3" = "$GH_RELEASE_TAG" ] || { echo "release not found" >&2; exit 1; }
    cp "$GH_RELEASE"/* . ;;
  "attestation verify") ;;
  *) echo "unexpected: gh $*" >&2; exit 1 ;;
esac
"#;

    /// The value of `key` in the workflow, on a line `key: value`.
    fn workflow_env(key: &str) -> String {
        let prefix = format!("{key}: ");
        read(WORKFLOW)
            .lines()
            .find_map(|line| line.trim().strip_prefix(&prefix).map(str::to_owned))
            .unwrap_or_else(|| panic!("{WORKFLOW} sets no {key}"))
    }

    /// The targets whose SBOM a release publishes.
    fn targets() -> Vec<String> {
        read(".github/workflows/release.yml")
            .lines()
            .filter_map(|line| line.trim().strip_prefix("- target:"))
            .map(|target| target.trim().to_owned())
            .collect()
    }

    /// A runner: its temporary directory, a `gh` stub on `PATH` and the files of a release `tag` as `gh` serves them,
    /// the archive holding the binary of this commit.
    struct Runner {
        dir: TempDir,
        tag: String,
    }

    impl Runner {
        fn new(tag: &str) -> Self {
            let dir = TempDir::new().expect("a temp dir");
            let runner = Self {
                dir,
                tag: tag.to_owned(),
            };
            for sub in ["bin", "temp", "served"] {
                fs::create_dir(runner.path(sub)).expect("a directory");
            }
            let gh = runner.path("bin/gh");
            fs::write(&gh, GH).expect("the stub of gh");
            fs::set_permissions(&gh, fs::Permissions::from_mode(0o755))
                .expect("an executable stub");

            let served = runner.path("served");
            let archive = workflow_env("ARCHIVE");
            let packed = runner.path(&format!("pack/{archive}"));
            fs::create_dir_all(&packed).expect("the directory of the archive");
            fs::copy(env!("CARGO_BIN_EXE_forewarn"), packed.join("forewarn")).expect("the binary");
            let tar = Command::new("tar")
                .arg("-czf")
                .arg(served.join(format!("{archive}.tar.gz")))
                .arg("-C")
                .arg(runner.path("pack"))
                .arg(&archive)
                .status()
                .expect("tar runs");
            assert!(tar.success());
            let sbom = json!({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "metadata": { "component": { "type": "application", "name": "forewarn", "version": VERSION } },
                "components": [],
            });
            for target in targets() {
                fs::write(
                    served.join(format!("forewarn-{target}.cdx.json")),
                    sbom.to_string(),
                )
                .expect("an SBOM");
            }
            let sums = Command::new("sh")
                .arg("-c")
                .arg("sha256sum -- *.tar.gz *.cdx.json > SHA256SUMS")
                .current_dir(&served)
                .status()
                .expect("sha256sum runs");
            assert!(sums.success());
            runner
        }

        fn path(&self, relative: &str) -> std::path::PathBuf {
            self.dir.path().join(relative)
        }

        /// Runs the block of the step `name` with `bash -e -o pipefail`, as GitHub runs it, in `cwd`, with the
        /// variables of a runner, the directories of `$GITHUB_PATH` first on `PATH`, and `env`.
        fn step(&self, name: &str, cwd: &Path, env: &[(&str, &str)]) -> Run {
            let added = fs::read_to_string(self.path("github_path")).unwrap_or_default();
            let path = added
                .lines()
                .rev()
                .map(str::to_owned)
                .chain([
                    self.path("bin").display().to_string(),
                    "/usr/bin:/bin".to_owned(),
                ])
                .collect::<Vec<_>>()
                .join(":");
            let mut bash = Command::new("bash");
            bash.env_clear().current_dir(cwd).args([
                "-e",
                "-o",
                "pipefail",
                "-c",
                &step_run(&read(WORKFLOW), name),
            ]);
            let temp = self.path("temp");
            let github_path = self.path("github_path");
            let log = self.path("gh.log");
            let served = self.path("served");
            let archive = workflow_env("ARCHIVE");
            let oldest = workflow_env("OLDEST");
            let mut vars: Vec<(&str, Option<&str>)> = vec![
                ("PATH", Some(path.as_str())),
                ("HOME", self.dir.path().to_str()),
                ("RUNNER_TEMP", temp.to_str()),
                ("GITHUB_PATH", github_path.to_str()),
                ("GH_TOKEN", Some("gh_token")),
                ("REPO", Some("owner/forewarn")),
                ("ARCHIVE", Some(archive.as_str())),
                ("OLDEST", Some(oldest.as_str())),
                ("GH_LOG", log.to_str()),
                ("GH_RELEASE", served.to_str()),
                ("GH_RELEASE_TAG", Some(self.tag.as_str())),
                ("GH_LATEST", Some(self.tag.as_str())),
            ];
            vars.extend(env.iter().map(|(name, value)| (*name, Some(*value))));
            run_command(bash, &[], None, &vars)
        }

        fn download(&self, tag: &str) -> Run {
            self.step(DOWNLOAD, &self.path("temp"), &[("TAG", tag)])
        }

        fn upload(&self, service: &Service) -> Run {
            self.step(
                UPLOAD,
                &workspace_root(),
                &[
                    ("FOREWARN_ENDPOINT", &service.base),
                    ("FOREWARN_TOKEN", "fw_release"),
                ],
            )
        }

        fn gh_calls(&self) -> Vec<String> {
            fs::read_to_string(self.path("gh.log"))
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect()
        }
    }

    fn receipt() -> String {
        json!({
            "product": "forewarn", "version": VERSION, "spec_version": "1.6", "components": 0,
            "received_at": "2026-11-30T10:00:00Z", "first_uploaded_at": "2026-11-30T10:00:00Z", "warnings": [],
        })
        .to_string()
    }

    fn uploaded(service: &Service) -> Vec<String> {
        let mut paths: Vec<String> = service.requests().into_iter().map(|r| r.path).collect();
        paths.sort();
        paths
    }

    fn every_target() -> Vec<String> {
        let mut paths: Vec<String> = targets()
            .iter()
            .map(|target| format!("/api/v1/products/forewarn-{target}/versions/{VERSION}/sbom"))
            .collect();
        paths.sort();
        paths
    }

    #[test]
    fn the_sboms_of_the_tag_given_are_uploaded_once_checked_against_its_provenance() {
        let tag = format!("v{VERSION}");
        let runner = Runner::new(&tag);
        let service = Service::answering(201, &receipt());

        let download = runner.download(&tag);
        assert_eq!(download.code, 0, "{}{}", download.stdout, download.stderr);
        let upload = runner.upload(&service);

        assert_eq!(upload.code, 0, "{}{}", upload.stdout, upload.stderr);
        assert_eq!(uploaded(&service), every_target());
        let calls = runner.gh_calls();
        assert!(
            calls[0].starts_with(&format!("release download {tag} --repo owner/forewarn ")),
            "{calls:?}"
        );
        let verified: Vec<&String> = calls
            .iter()
            .filter(|call| call.starts_with("attestation verify "))
            .collect();
        assert_eq!(verified.len(), targets().len() + 1, "{calls:?}");
        assert!(
            verified.iter().all(|call| call
                .contains("--signer-workflow owner/forewarn/.github/workflows/release.yml")
                && call.contains(&format!("--source-ref refs/tags/{tag}"))),
            "{calls:?}"
        );
    }

    #[test]
    fn without_a_tag_the_latest_release_is_uploaded() {
        let runner = Runner::new(&format!("v{VERSION}"));
        let service = Service::answering(201, &receipt());

        let download = runner.download("");
        assert_eq!(download.code, 0, "{}{}", download.stdout, download.stderr);
        let upload = runner.upload(&service);

        assert_eq!(upload.code, 0, "{}{}", upload.stdout, upload.stderr);
        assert_eq!(uploaded(&service), every_target());
        assert!(
            runner.gh_calls()[0].starts_with("release view "),
            "{:?}",
            runner.gh_calls()
        );
    }

    #[test]
    fn a_release_whose_forewarn_prints_another_version_is_refused() {
        let runner = Runner::new("v99.0.0");

        let download = runner.download("v99.0.0");

        assert_ne!(download.code, 0, "{}", download.stdout);
        assert!(
            download
                .stdout
                .contains("::error::the forewarn of v99.0.0 prints"),
            "{}{}",
            download.stdout,
            download.stderr
        );
        assert!(
            !runner.path("github_path").exists(),
            "the forewarn of another version is not installed"
        );
    }

    #[test]
    fn an_sbom_that_does_not_match_its_checksum_is_refused() {
        let tag = format!("v{VERSION}");
        let runner = Runner::new(&tag);
        let target = &targets()[0];
        fs::write(
            runner.path(&format!("served/forewarn-{target}.cdx.json")),
            "{}",
        )
        .expect("the SBOM is altered");

        let download = runner.download(&tag);

        assert_ne!(download.code, 0, "{}", download.stdout);
        assert!(download.stdout.contains("FAILED"), "{}", download.stdout);
        assert!(!runner.path("github_path").exists());
    }

    #[test]
    fn a_tag_of_no_release_version_or_of_one_without_upload_is_refused_before_any_download() {
        for tag in [
            "main",
            "--help",
            "v1.2",
            "v1.2.3; true",
            "v0.3.0",
            "v0.3.99",
        ] {
            let runner = Runner::new(tag);

            let download = runner.download(tag);

            assert_ne!(download.code, 0, "{tag}: {}", download.stdout);
            assert!(
                download.stdout.contains("::error::"),
                "{tag}: {}",
                download.stdout
            );
            assert!(
                runner.gh_calls().is_empty(),
                "{tag}: {:?}",
                runner.gh_calls()
            );
        }
    }
}
