//! Normalizes the embedded bash scripts to LF line endings.
//!
//! `include_str!` embeds the checkout's raw bytes, so a Windows checkout with
//! `core.autocrlf=true` puts `\r` into the script handed to the remote bash,
//! where it becomes part of the words and breaks every command. The scripts
//! are copied to `OUT_DIR` with every `\r` dropped, so the embedded bodies are
//! LF on every platform regardless of checkout settings.

use std::{env, fs, path::PathBuf};

/// Script files embedded by `src/wrapper.rs`.
const SCRIPTS: [&str; 2] = ["rcfile.sh", "wrapper.sh"];

fn main() {
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let src_dir = manifest_dir.join("src");
    for name in SCRIPTS {
        let src = src_dir.join(name);
        println!("cargo:rerun-if-changed={}", src.display());
        let text =
            fs::read_to_string(&src).unwrap_or_else(|e| panic!("read {}: {e}", src.display()));
        let dest = out_dir.join(name);
        fs::write(&dest, text.replace('\r', ""))
            .unwrap_or_else(|e| panic!("write {}: {e}", dest.display()));
    }
}
