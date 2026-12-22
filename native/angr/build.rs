fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    // Pyodide does not search site-packages/z3/lib for libz3.so, so we add the directory to the runtime path
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("emscripten") {
        println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN/../z3/lib");
    }
}
