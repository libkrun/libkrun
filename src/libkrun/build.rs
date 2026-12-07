use std::env;

fn main() {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    if target_os == "macos" {
        println!("cargo:rustc-link-lib=framework=Hypervisor");
    }

    let major = env::var("CARGO_PKG_VERSION_MAJOR").unwrap();

    let variant = if env::var("CARGO_FEATURE_AWS_NITRO").is_ok() {
        "-awsnitro"
    } else if env::var("CARGO_FEATURE_AMD_SEV").is_ok() {
        "-sev"
    } else if env::var("CARGO_FEATURE_TDX").is_ok() {
        "-tdx"
    } else {
        ""
    };

    if target_os == "linux" {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libkrun{variant}.so.{major}");
    } else if target_os == "macos" {
        let minor = env::var("CARGO_PKG_VERSION_MINOR").unwrap();
        println!(
            "cargo:rustc-cdylib-link-arg=-Wl,-install_name,libkrun{variant}.{major}.dylib,-compatibility_version,{major}.0.0,-current_version,{major}.{minor}.0",
        );
    }
}
