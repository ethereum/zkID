use std::path::Path;

#[cfg(feature = "cert_chain_rs2048")]
const CERT_CHAIN_RS2048_CIRCUIT_NAME: &str = "certChainRS2048";
#[cfg(feature = "cert_chain_rs4096")]
const CERT_CHAIN_RS4096_CIRCUIT_NAME: &str = "certChainRS4096";
#[cfg(feature = "user_sig_rs2048")]
const USER_SIG_RS2048_CIRCUIT_NAME: &str = "userSigRS2048";

fn is_ios_target(target: &str) -> bool {
    matches!(
        target,
        "aarch64-apple-ios-sim" | "aarch64-apple-ios" | "x86_64-apple-ios"
    )
}

#[allow(unused_variables)]
fn main() {
    chkstk_stub::build();

    let target = std::env::var("TARGET").unwrap_or_default();
    if is_ios_target(target.as_str()) {
        stub_rust_probestack();
    }

    // Without a circuit feature nothing generates witnesses, so there is no
    // calculator to build or link and no circom artifact to require.
    #[cfg(any(
        feature = "cert_chain_rs2048",
        feature = "cert_chain_rs4096",
        feature = "user_sig_rs2048"
    ))]
    build_witness_calculators(&target);
}

#[cfg(any(
    feature = "cert_chain_rs2048",
    feature = "cert_chain_rs4096",
    feature = "user_sig_rs2048"
))]
fn build_witness_calculators(target: &str) {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set");
    let circom_build_dir = std::path::PathBuf::from(&manifest_dir)
        .parent()
        .expect("Failed to get parent directory")
        .join("circom/build/cpp");
    let local_circuits_dir = std::path::PathBuf::from(&manifest_dir).join("circuits");
    let circuits_dir = if circom_build_dir.exists() {
        println!(
            "cargo:warning=Using compiled circuits from: {}",
            circom_build_dir.display()
        );
        circom_build_dir
    } else {
        println!(
            "cargo:warning=circom build not found; falling back to local circuits dir: {}",
            local_circuits_dir.display()
        );
        local_circuits_dir
    };

    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR not set");

    if let Ok(witnesscalc_cache) = std::env::var("WITNESSCALC_PREBUILD_CACHE") {
        if is_ios_target(target) {
            let cache_src = Path::new(&witnesscalc_cache);
            let target_witnesscalc = Path::new(&out_dir).join("witnesscalc");

            if cache_src.exists() && !target_witnesscalc.exists() {
                #[cfg(unix)]
                {
                    println!(
                        "cargo:warning=Using cached witnesscalc from: {}",
                        cache_src.display()
                    );
                    std::os::unix::fs::symlink(&cache_src, &target_witnesscalc).ok();
                }
            }
        }
    }

    let staging_dir = Path::new(&out_dir).join("circuit_staging");
    std::fs::create_dir_all(&staging_dir).expect("Failed to create staging directory");

    #[cfg(feature = "cert_chain_rs2048")]
    stage_circuit(&circuits_dir, &staging_dir, CERT_CHAIN_RS2048_CIRCUIT_NAME);
    #[cfg(feature = "cert_chain_rs4096")]
    stage_circuit(&circuits_dir, &staging_dir, CERT_CHAIN_RS4096_CIRCUIT_NAME);
    #[cfg(feature = "user_sig_rs2048")]
    stage_circuit(&circuits_dir, &staging_dir, USER_SIG_RS2048_CIRCUIT_NAME);

    let apple_silicon_mac = target == "aarch64-apple-darwin";
    if apple_silicon_mac {
        disable_gmp_assembly(Path::new(&out_dir));
    }

    witnesscalc_adapter::build_and_link(staging_dir.to_str().unwrap());

    // The witness calculators are C++. witnesscalc_adapter links `stdc++`, which
    // on Android is a stub without the standard library, so the app's native
    // library would fail to load without this.
    if target.contains("android") {
        println!("cargo:rustc-link-lib=c++_shared");
    }

    if apple_silicon_mac {
        std::fs::write(Path::new(&out_dir).join(GMP_WITHOUT_ASSEMBLY), "")
            .expect("Failed to record the GMP build setting");
    }

    if let Ok(entries) = std::fs::read_dir(&circuits_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .extension()
                .map_or(false, |ext| ext == "cpp" || ext == "dat")
            {
                println!("cargo:rerun-if-changed={}", path.display());
            }
        }
    }
}

#[cfg(any(
    feature = "cert_chain_rs2048",
    feature = "cert_chain_rs4096",
    feature = "user_sig_rs2048"
))]
const GMP_WITHOUT_ASSEMBLY: &str = "gmp_without_assembly";

#[cfg(any(
    feature = "cert_chain_rs2048",
    feature = "cert_chain_rs4096",
    feature = "user_sig_rs2048"
))]
// The witness generator builds GMP 6.2.1, whose AArch64 assembly keeps values in
// x18, a register Apple reserves and the kernel may clear. On macOS this makes
// witness generation, or loading its library, segfault. Build GMP without
// assembly: its configure script reads `enable_assembly` from the environment.
// iOS builds of GMP already pass --disable-assembly.
fn disable_gmp_assembly(out_dir: &Path) {
    std::env::set_var("enable_assembly", "no");
    // The adapter builds GMP only if its package directory is missing, so remove
    // one that was built before this setting.
    let package = out_dir.join("witnesscalc/depends/gmp/package");
    if package.exists() && !out_dir.join(GMP_WITHOUT_ASSEMBLY).exists() {
        std::fs::remove_dir_all(&package).expect("Failed to remove the old GMP build");
    }
}

// wasmer-vm assumes non-Windows x86_64 targets provide `__rust_probestack`
// (see wasmer_vm::probestack), but Darwin's LLVM stack-probe convention uses
// `__chkstk_darwin` instead (already stubbed via chkstk_stub), so the symbol
// is genuinely absent when linking for x86_64-apple-ios. Stub it as a no-op,
// same as wasmer_vm's own fallback for architectures without stack probes.
fn stub_rust_probestack() {
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR not set");
    let stub_path = Path::new(&out_dir).join("rust_probestack_stub.c");
    std::fs::write(&stub_path, "void __rust_probestack(void) {}\n")
        .expect("Failed to write rust_probestack stub");

    cc::Build::new()
        .file(&stub_path)
        .out_dir(&out_dir)
        .compile("rust_probestack_stub");

    println!("cargo:rustc-link-search=native={out_dir}");
    println!("cargo:rustc-link-lib=static=rust_probestack_stub");
}

#[allow(unused)]
fn stage_circuit(circuits_dir: &Path, staging_dir: &Path, circuit_name: &str) {
    for ext in &["cpp", "dat"] {
        let src = circuits_dir.join(format!("{}.{}", circuit_name, ext));
        let dst = staging_dir.join(format!("{}.{}", circuit_name, ext));
        if src.exists() {
            std::fs::copy(&src, &dst).unwrap_or_else(|e| {
                panic!(
                    "Failed to copy {} to {}: {}",
                    src.display(),
                    dst.display(),
                    e
                )
            });
        } else {
            panic!(
                "Required circuit file not found: {}. Either run `yarn compile:{}` in the circom directory, or add the file to the local circuits/ folder.",
                src.display(),
                circuit_name
            );
        }
    }
}
