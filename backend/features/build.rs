#![expect(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "build script reads proto files and writes generated code to OUT_DIR"
)]

use prost::Message as _;
use std::fmt::Write as _;

const ADMIN_PACKAGE: &str = "scaffold.admin.v1";

const ADMIN_SERVICE: &str = "AdminService";

const PROTO_ROOT: &str = "../proto";

const ADMIN_PROTO: &str = "../proto/scaffold/admin/v1/admin.proto";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-changed={ADMIN_PROTO}");

    let out_dir = std::env::var("OUT_DIR")?;
    let out_dir = std::path::Path::new(&out_dir);

    let descriptors_path = out_dir.join(format!("{ADMIN_PACKAGE}.bin"));
    tonic_prost_build::configure()
        .build_client(false)
        .build_server(false)
        .file_descriptor_set_path(&descriptors_path)
        .compile_protos(&[ADMIN_PROTO], &[PROTO_ROOT])?;

    let descriptors = std::fs::read(&descriptors_path)?;
    let set = prost_types::FileDescriptorSet::decode(&*descriptors)?;
    let services: Vec<prost_types::ServiceDescriptorProto> = set
        .file
        .into_iter()
        .filter(|file| file.package() == ADMIN_PACKAGE)
        .flat_map(|file| file.service)
        .filter(|service| service.name() == ADMIN_SERVICE)
        .collect();
    let [service] = services.as_slice() else {
        return Err(
            format!("{} services named {ADMIN_PACKAGE}.{ADMIN_SERVICE}", services.len()).into()
        );
    };
    let rpcs: Vec<String> = service.method.iter().map(|method| method.name().to_owned()).collect();
    if rpcs.is_empty() {
        return Err(format!("{ADMIN_PACKAGE}.{ADMIN_SERVICE} has no RPC").into());
    }

    let mut out = String::new();
    writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq)]")?;
    writeln!(out, "pub enum Rpc {{")?;
    for rpc in &rpcs {
        writeln!(out, "    {rpc},")?;
    }
    writeln!(out, "}}")?;
    writeln!(out)?;
    writeln!(out, "impl Rpc {{")?;
    writeln!(out, "    pub const ALL: [Self; {}] = [", rpcs.len())?;
    for rpc in &rpcs {
        writeln!(out, "        Self::{rpc},")?;
    }
    writeln!(out, "    ];")?;
    writeln!(out)?;
    writeln!(out, "    #[must_use]")?;
    writeln!(out, "    pub const fn name(self) -> &'static str {{")?;
    writeln!(out, "        match self {{")?;
    for rpc in &rpcs {
        writeln!(out, "            Self::{rpc} => \"{rpc}\",")?;
    }
    writeln!(out, "        }}")?;
    writeln!(out, "    }}")?;
    writeln!(out, "}}")?;

    std::fs::write(out_dir.join("admin_rpcs.rs"), out)?;
    Ok(())
}
