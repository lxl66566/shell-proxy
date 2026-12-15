//! Embeds the prebuilt `sp-serve` binaries for supported remote targets.
//!
//! Source resolution per target, first hit wins:
//! 1. env var `SP_SERVE_X86_64` / `SP_SERVE_AARCH64` (path to the binary);
//! 2. `<target dir>/<triple>/release/sp-serve`, where the target dir is `CARGO_TARGET_DIR` if set,
//!    else `target/` under the package root (cargo cross-built);
//! 3. empty placeholder: `sp` builds fine, but deploy fails with a clear error naming the env var
//!    to set. A `cargo:warning` is emitted so the degraded embed is visible at build time already.

use std::{env, path::PathBuf};

/// Embedded targets. The env-var names live only here; `src/embed.rs` receives
/// them through `rustc-env` instead of keeping a second copy.
struct Target {
    /// Env var accepting a path to a prebuilt binary.
    env_var: &'static str,
    /// `rustc-env` key carrying `env_var` to `src/embed.rs`.
    var_key: &'static str,
    /// Cross-build target triple directory.
    triple: &'static str,
    /// Output file name inside `OUT_DIR`.
    out_name: &'static str,
}

const TARGETS: [Target; 2] = [
    Target {
        env_var: "SP_SERVE_X86_64",
        var_key: "SP_SERVE_X86_64_ENV_VAR",
        triple: "x86_64-unknown-linux-musl",
        out_name: "sp-serve-x86_64",
    },
    Target {
        env_var: "SP_SERVE_AARCH64",
        var_key: "SP_SERVE_AARCH64_ENV_VAR",
        triple: "aarch64-unknown-linux-musl",
        out_name: "sp-serve-aarch64",
    },
];

fn main() {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    println!("cargo:rerun-if-env-changed=CARGO_TARGET_DIR");
    // The daemon checks the deployed binary reports this version (see
    // remote.rs); a version bump must re-embed and re-check.
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let serve_manifest = manifest_dir
        .join("crates")
        .join("sp-serve")
        .join("Cargo.toml");
    println!("cargo:rerun-if-changed={}", serve_manifest.display());
    let serve_version = package_version(&serve_manifest);
    println!("cargo:rustc-env=SP_SERVE_VERSION={serve_version}");
    // Relative values resolve against the build script's cwd (package root),
    // the same place the default `target/` lives.
    let target_dir = env::var_os("CARGO_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from("target"), PathBuf::from);
    for target in &TARGETS {
        println!("cargo:rerun-if-env-changed={}", target.env_var);
        println!("cargo:rustc-env={}={}", target.var_key, target.env_var);
        // Watch the candidate path unconditionally: after a placeholder build,
        // a later cross-build dropping the binary there must re-run the embed.
        // (Emitting any rerun directive disables cargo's default
        // rebuild-on-any-change, so this must not depend on the source.)
        let candidate = target_dir
            .join(target.triple)
            .join("release")
            .join("sp-serve");
        println!("cargo:rerun-if-changed={}", candidate.display());

        let configured = env::var_os(target.env_var)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        // A variable pointing at a missing file is a typo, not an unset
        // variable: report the path instead of claiming it is not set.
        if let Some(p) = &configured
            && !p.is_file()
        {
            println!(
                "cargo:warning={} is set to {}, but that file does not exist",
                target.env_var,
                p.display()
            );
        }
        let src = configured
            .as_ref()
            .filter(|p| p.is_file())
            .cloned()
            .or_else(|| candidate.is_file().then(|| candidate.clone()));
        let dest = out_dir.join(target.out_name);
        if let Some(p) = src {
            println!("cargo:rerun-if-changed={}", p.display());
            std::fs::copy(&p, &dest).expect("copy sp-serve binary");
        } else {
            if configured.is_none() {
                println!(
                    "cargo:warning={} is not set and {} was not found; embedding an empty \
                     placeholder. Remote deploy will fail until you cross-build sp-serve there or \
                     point {} at the binary",
                    target.env_var,
                    candidate.display(),
                    target.env_var
                );
            } else {
                println!(
                    "cargo:warning=embedding an empty placeholder for {}; remote deploy to {} \
                     will fail until the prebuilt sp-serve exists",
                    target.out_name, target.triple
                );
            }
            std::fs::write(&dest, []).expect("write empty placeholder");
        }
    }
}

/// `package.version` of the sp-serve manifest.
fn package_version(path: &std::path::Path) -> String {
    let text =
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let doc: toml::Table =
        toml::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
    let version = doc
        .get("package")
        .and_then(|p| p.get("version"))
        .and_then(toml::Value::as_str)
        .filter(|v| !v.is_empty());
    version.map_or_else(
        || panic!("no [package] version in {}", path.display()),
        str::to_owned,
    )
}
