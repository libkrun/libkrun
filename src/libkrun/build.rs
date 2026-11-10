use std::env;

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rustc-link-lib=framework=Hypervisor");
    }

    println!("cargo:rustc-check-cfg=cfg(vfio)");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
        && env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64")
        && env::var("CARGO_FEATURE_TEE").is_err()
        && env::var("CARGO_FEATURE_AWS_NITRO").is_err()
    {
        println!("cargo:rustc-cfg=vfio");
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

    #[cfg(target_os = "linux")]
    println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libkrun{variant}.so.{major}");

    #[cfg(target_os = "macos")]
    {
        let minor = std::env::var("CARGO_PKG_VERSION_MINOR").unwrap();
        println!(
            "cargo:rustc-cdylib-link-arg=-Wl,-install_name,libkrun{variant}.{major}.dylib,-compatibility_version,{major}.0.0,-current_version,{major}.{minor}.0",
        );
    }
}
