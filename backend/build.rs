const PROTO_ROOT: &str = "proto";

const PACKAGES: [(&str, bool); 2] =
    [("proto/scaffold/v1/scaffold.proto", true), ("proto/scaffold/admin/v1/admin.proto", false)];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-changed={PROTO_ROOT}");
    for &(file, debug) in &PACKAGES {
        let configured = tonic_prost_build::configure().build_server(false);
        let configured = if debug { configured } else { configured.skip_debug(["."]) };
        configured.compile_protos(&[file], &[PROTO_ROOT])?;
    }
    Ok(())
}
