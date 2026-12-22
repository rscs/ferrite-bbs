//! Build identity for `ferrite-bbs --version` and `status` (F137): the git
//! revision (with `-modified` if tracked files differ from it), the
//! compiler, and the target. `FERRITE_BUILD_REV` overrides the revision, for
//! builds from a source tarball. Nothing here needs network or extra crates.

use std::process::Command;

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn main() {
    println!("cargo:rerun-if-env-changed=FERRITE_BUILD_REV");
    // Rebuilt when the checked-out commit or the index changes.
    if let Some(git_dir) = run("git", &["rev-parse", "--git-dir"]) {
        for f in ["HEAD", "index"] {
            println!("cargo:rerun-if-changed={git_dir}/{f}");
        }
        if let Some(head) = run("git", &["symbolic-ref", "-q", "HEAD"]) {
            println!("cargo:rerun-if-changed={git_dir}/{head}");
        }
    }
    let rev = std::env::var("FERRITE_BUILD_REV").ok().filter(|r| !r.is_empty()).or_else(|| {
        let rev = run("git", &["rev-parse", "--short=12", "HEAD"])?;
        // Tracked files only: untracked notes don't make a build different.
        let clean = Command::new("git")
            .args(["diff", "--quiet", "HEAD", "--"])
            .status()
            .is_ok_and(|s| s.success());
        Some(if clean { rev } else { format!("{rev}-modified") })
    });
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let compiler = run(&rustc, &["--version"]).unwrap_or_else(|| "rustc (unknown)".into());
    let target = std::env::var("TARGET").unwrap_or_default();
    println!("cargo:rustc-env=FERRITE_BUILD_REV={}", rev.as_deref().unwrap_or("unknown"));
    println!("cargo:rustc-env=FERRITE_BUILD_RUSTC={compiler}");
    println!("cargo:rustc-env=FERRITE_BUILD_TARGET={target}");
}
