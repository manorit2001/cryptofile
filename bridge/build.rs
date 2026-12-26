fn main() {
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap();
    if matches!(os.as_str(), "android" | "ios") && std::env::var_os("CARGO_FEATURE_CTAP2").is_some()
    {
        println!("cargo:rerun-if-env-changed=CRYPTOFILE_FIDO_LIB");
        let dir =
            std::env::var("CRYPTOFILE_FIDO_LIB").expect("Run the mobile platform build script");
        println!("cargo:rustc-link-search=native={dir}");
        for lib in ["fido2", "cbor", "crypto"] {
            println!("cargo:rerun-if-changed={dir}/lib{lib}.a");
            println!("cargo:rustc-link-lib=static={lib}");
        }
        println!("cargo:rustc-link-lib=z");
        if os == "android" {
            println!("cargo:rerun-if-changed=src/nfc_android.cpp");
            cc::Build::new()
                .cpp(true)
                .cpp_link_stdlib(None)
                .flag("-fno-exceptions")
                .file("src/nfc_android.cpp")
                .compile("vault_nfc");
            println!("cargo:rustc-cdylib-link-arg=-Wl,--no-undefined");
        }
    }
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        println!("cargo:rerun-if-changed=src/windows.cpp");
        let mut build = cc::Build::new();
        if std::env::var_os("CARGO_FEATURE_CTAP2").is_some() {
            println!("cargo:rerun-if-env-changed=CRYPTOFILE_FIDO_LIB");
            if let Some(dir) = std::env::var_os("CRYPTOFILE_FIDO_LIB") {
                println!(
                    "cargo:rustc-link-search=native={}",
                    std::path::Path::new(&dir).display()
                );
            }
            build.define("CRYPTOFILE_CTAP2", None);
            println!("cargo:rustc-link-lib=credui");
        }
        build
            .cpp(true)
            .file("src/windows.cpp")
            .compile("vault_windows");
        println!("cargo:rustc-link-lib=user32");
    }
}
