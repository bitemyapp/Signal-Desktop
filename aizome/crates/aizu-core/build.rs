use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let protos_dir = manifest_dir.join("../../../protos");
    let protos = [
        protos_dir.join("SignalService.proto"),
        protos_dir.join("Groups.proto"),
        protos_dir.join("DeviceMessages.proto"),
        protos_dir.join("DeviceName.proto"),
        protos_dir.join("SignalStorage.proto"),
    ];
    for p in &protos {
        println!("cargo:rerun-if-changed={}", p.display());
    }
    prost_build::Config::new()
        .compile_protos(&protos, &[&protos_dir])
        .expect("compile Signal protobuf definitions");
}
