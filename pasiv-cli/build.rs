use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=init/src");
    println!("cargo:rerun-if-changed=init/Cargo.toml");
    println!("cargo:rerun-if-changed=init/Cargo.lock");
    for arch in ["x86_64", "aarch64"] {
        let key = format!("PASIV_CLI_INIT_{}", arch.to_uppercase());
        println!("cargo:rerun-if-env-changed={key}");
        let binary = env::var_os(&key).map(PathBuf::from).unwrap_or_else(|| {
            let target = format!("{arch}-unknown-linux-musl");
            let dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
            let status = Command::new(env::var_os("CARGO").unwrap())
                .current_dir("init")
                .args(["build", "--release", "--locked", "--target", &target, "--target-dir"])
                .arg(&dir)
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .env(format!("CARGO_TARGET_{}_UNKNOWN_LINUX_MUSL_LINKER", arch.to_uppercase()), "rust-lld")
                .status().unwrap();
            assert!(status.success(), "Cannot build guest init. Install the {target} Rust target or set {key} to a static Linux executable");
            dir.join(target).join("release/pasiv-cli-init")
        });
        println!("cargo:rerun-if-changed={}", binary.display());
        println!("cargo:rustc-env={key}={}", binary.display());
    }
}
