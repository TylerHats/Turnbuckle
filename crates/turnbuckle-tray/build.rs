fn main() {
    println!("cargo:rerun-if-changed=winres.rc");
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=../../branding/favicon.ico");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let out_dir = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
        let res_obj = out_dir.join("winres.o");
        let windres = std::env::var("WINDRES").unwrap_or_else(|_| "x86_64-w64-mingw32-windres".to_string());
        let status = std::process::Command::new(&windres)
            .args([
                "-F",
                "pe-x86-64",
                "-i",
                "winres.rc",
                "-O",
                "coff",
                "-o",
                res_obj.to_str().expect("utf8 path"),
            ])
            .status()
            .expect("failed to execute windres");
        assert!(status.success(), "windres exited with {status}");
        println!("cargo:rustc-link-arg-bins={}", res_obj.display());
    }
}
