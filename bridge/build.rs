fn main() {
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
