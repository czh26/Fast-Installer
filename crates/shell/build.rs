use std::path::Path;

fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let def_path = Path::new(&manifest_dir).join("uninstaller_shell.def");
    println!("cargo:rerun-if-changed={}", def_path.display());

    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") && def_path.is_file() {
        println!("cargo:rustc-cdylib-link-arg=/DEF:{}", def_path.display());
    }
}
