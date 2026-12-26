fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        println!("cargo:rerun-if-changed=src/windows.cpp");
        cc::Build::new()
            .cpp(true)
            .file("src/windows.cpp")
            .compile("vault_windows");
        println!("cargo:rustc-link-lib=user32");
    }
}
