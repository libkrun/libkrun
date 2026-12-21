use std::env;

fn main() {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    let major = env::var("CARGO_PKG_VERSION_MAJOR").unwrap();

    if target_os == "linux" {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libkrun.so.{major}");
    } else if target_os == "macos" {
        let minor = env::var("CARGO_PKG_VERSION_MINOR").unwrap();
        println!(
            "cargo:rustc-cdylib-link-arg=-Wl,-install_name,libkrun.{major}.dylib,-compatibility_version,{major}.0.0,-current_version,{major}.{minor}.0",
        );
    }
}
