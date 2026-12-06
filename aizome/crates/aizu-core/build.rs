use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let protos_dir = manifest_dir.join("../../../protos");
    let local_protos_dir = manifest_dir.join("protos");

    let signal_protos = [
        protos_dir.join("SignalService.proto"),
        protos_dir.join("Groups.proto"),
        protos_dir.join("DeviceMessages.proto"),
        protos_dir.join("DeviceName.proto"),
        protos_dir.join("SignalStorage.proto"),
    ];
    for p in &signal_protos {
        println!("cargo:rerun-if-changed={}", p.display());
    }
    prost_build::Config::new()
        .compile_protos(&signal_protos, &[&protos_dir])
        .expect("compile Signal protobuf definitions");

    let ringrtc_proto = local_protos_dir.join("ringrtc_v4.proto");
    let group_call_proto = local_protos_dir.join("group_call.proto");
    println!("cargo:rerun-if-changed={}", ringrtc_proto.display());
    println!("cargo:rerun-if-changed={}", group_call_proto.display());
    prost_build::Config::new()
        .compile_protos(&[&ringrtc_proto, &group_call_proto], &[&local_protos_dir])
        .expect("compile RingRTC V4 & Group Call protobuf definitions");

    // Link system libopus for native VOIP Opus encoding/decoding.
    pkg_config::Config::new()
        .atleast_version("1.3")
        .probe("opus")
        .expect("libopus (opus.pc) is required for Signal voice calls");

    // Probe system libvpx headers first, compile our static VP8 shim, and THEN emit
    // `-lvpx` link metadata so GNU ld (`--as-needed`) resolves shim symbols against libvpx.
    let vpx = pkg_config::Config::new()
        .atleast_version("1.10")
        .cargo_metadata(false)
        .probe("vpx")
        .expect("libvpx (vpx.pc) is required for Signal video calls");

    let vpx_shim = manifest_dir.join("csrc/vpx_shim.c");
    println!("cargo:rerun-if-changed={}", vpx_shim.display());
    let mut build = cc::Build::new();
    build.file(&vpx_shim).opt_level(2);
    for inc in &vpx.include_paths {
        build.include(inc);
    }
    build.compile("aizu_vpx_shim");

    pkg_config::Config::new()
        .atleast_version("1.10")
        .probe("vpx")
        .expect("libvpx (vpx.pc) is required for Signal video calls");
}
