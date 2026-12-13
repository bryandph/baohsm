fn main() {
    // regsvr32 calls DllRegisterServer and DllUnregisterServer by name, so
    // they are exported like the provider's own entry point. Microsoft's
    // linker asks for them to be marked PRIVATE, which only keeps them out
    // of an import library nothing links against; its warning is noise.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-cdylib-link-arg=/IGNORE:4104");
    }
}
