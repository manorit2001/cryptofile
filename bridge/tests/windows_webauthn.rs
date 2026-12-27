#![cfg(windows)]

#[test]
fn native_webauthn_contract_without_hardware() {
    // cc discovers the installed SDK/toolchain, including outside a VS shell.
    let arch = match std::env::consts::ARCH {
        "x86" => "i686",
        arch => arch,
    };
    let target = format!(
        "{arch}-pc-windows-{}",
        if cfg!(target_env = "msvc") {
            "msvc"
        } else {
            "gnu"
        }
    );
    let dir = std::env::temp_dir().join(format!("cryptofile-webauthn-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let compiler = cc::Build::new()
        .cpp(true)
        .target(&target)
        .host(&target)
        .opt_level(0)
        .out_dir(&dir)
        .cargo_metadata(false)
        .get_compiler();
    let exe = dir.join("windows_webauthn.exe");
    let source =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/windows_webauthn.cpp");
    let mut command = compiler.to_command();
    command.current_dir(&dir).arg(source);
    if compiler.is_like_msvc() {
        command
            .arg("/std:c++14")
            .arg(format!("/Fe{}", exe.display()))
            .arg("user32.lib");
    } else {
        command
            .arg("-std=c++14")
            .arg("-o")
            .arg(&exe)
            .arg("-luser32");
    }
    let compiled = command.output().unwrap();
    assert!(
        compiled.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&compiled.stdout),
        String::from_utf8_lossy(&compiled.stderr)
    );
    let ran = std::process::Command::new(&exe).output().unwrap();
    assert!(
        ran.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    std::fs::remove_dir_all(dir).unwrap();
}
