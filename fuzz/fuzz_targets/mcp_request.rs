#![no_main]

libfuzzer_sys::fuzz_target!(|bytes: &[u8]| {
    let engine = vlk::script::Engine::new().expect("create bounded script runtime");
    vlk::mcp::fuzz_request(&engine, bytes);
});
