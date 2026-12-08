#![expect(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "build script reads proto files and writes generated code to OUT_DIR"
)]

use heck::ToSnakeCase as _;
use heck::ToUpperCamelCase as _;
use prost::Message as _;
use std::fmt::Write as _;

const ADMIN_PACKAGE: &str = "scaffold.admin.v1";

const ADMIN_SERVICE: &str = "AdminService";

const ADMIN_STEP_UP_PROOF: &str = ".scaffold.admin.v1.StepUpProof";

const PROTO_ROOT: &str = "../proto";

const PROTO_FILES_MAX: usize = 64;

struct Package {
    name: &'static str,
    file: &'static str,
    proto: &'static str,
    module: &'static str,
    debug: bool,
}

const PACKAGES: [Package; 2] = [
    Package {
        name: "scaffold.v1",
        file: "../proto/scaffold/v1/scaffold.proto",
        proto: "crate::proto",
        module: "public",
        debug: true,
    },
    Package {
        name: ADMIN_PACKAGE,
        file: "../proto/scaffold/admin/v1/admin.proto",
        proto: "crate::proto::admin",
        module: "admin",
        debug: false,
    },
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-changed={PROTO_ROOT}");

    let out_dir = std::env::var("OUT_DIR")?;
    let out_dir = std::path::Path::new(&out_dir);

    let mut found = Vec::new();
    let mut directories = vec![std::path::PathBuf::from(PROTO_ROOT)];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory)? {
            let path = entry?.path();
            if path.is_dir() {
                directories.push(path);
            } else if path.extension().is_some_and(|extension| extension == "proto") {
                found.push(path.to_string_lossy().into_owned());
            }
            if found.len() + directories.len() > PROTO_FILES_MAX {
                return Err(
                    format!("{PROTO_ROOT} holds more than {PROTO_FILES_MAX} entries").into()
                );
            }
        }
    }
    found.sort();
    let mut listed: Vec<String> = PACKAGES.iter().map(|package| package.file.to_owned()).collect();
    listed.sort();
    if found != listed {
        let unlisted: Vec<&str> =
            found.iter().filter(|file| !listed.contains(file)).map(String::as_str).collect();
        let missing: Vec<&str> =
            listed.iter().filter(|file| !found.contains(file)).map(String::as_str).collect();
        return Err(format!(
            "build.rs's PACKAGES lists each proto file, so each gets whole requests: \
             unlisted {unlisted:?}, listed but missing {missing:?}"
        )
        .into());
    }

    let mut whole = String::new();
    for package in &PACKAGES {
        let descriptors_path = out_dir.join(format!("{}.bin", package.name));
        let configured = tonic_prost_build::configure().build_client(false);
        let configured = if package.debug { configured } else { configured.skip_debug(["."]) };
        configured
            .file_descriptor_set_path(&descriptors_path)
            .compile_protos(&[package.file], &[PROTO_ROOT])?;

        let descriptors = std::fs::read(&descriptors_path)?;
        whole_package(&mut whole, package, &descriptors)?;
        if package.name == ADMIN_PACKAGE {
            let set = prost_types::FileDescriptorSet::decode(&*descriptors)?;
            let mut admin_messages = std::collections::BTreeMap::new();
            let mut services = Vec::new();
            for file in set.file.into_iter().filter(|file| file.package() == ADMIN_PACKAGE) {
                for message in file.message_type {
                    admin_messages.insert(message.name().to_owned(), message);
                }
                services.extend(
                    file.service.into_iter().filter(|service| service.name() == ADMIN_SERVICE),
                );
            }
            let [service] = services.as_slice() else {
                return Err(format!(
                    "{} services named {ADMIN_PACKAGE}.{ADMIN_SERVICE}",
                    services.len()
                )
                .into());
            };
            let prefix = format!(".{ADMIN_PACKAGE}.");
            let mut rpcs = Vec::with_capacity(service.method.len());
            for method in &service.method {
                let name = method.name().to_owned();
                if method.client_streaming() || method.server_streaming() {
                    return Err(format!("{name}: an Admin RPC is unary").into());
                }
                let Some(request) = method.input_type().strip_prefix(&prefix) else {
                    return Err(format!(
                        "{name}: an Admin RPC asks with a message of {ADMIN_PACKAGE}"
                    )
                    .into());
                };
                if request.contains('.') {
                    return Err(
                        format!("{name}: an Admin RPC asks with a message of its own").into()
                    );
                }
                let Some(response) = method.output_type().strip_prefix(&prefix) else {
                    return Err(format!(
                        "{name}: an Admin RPC answers with a message of {ADMIN_PACKAGE}"
                    )
                    .into());
                };
                if response.contains('.') {
                    return Err(
                        format!("{name}: an Admin RPC answers with a message of its own").into()
                    );
                }
                let Some(descriptor) = admin_messages.get(request) else {
                    return Err(format!("{name}: {request} isn't described").into());
                };
                let mut proof_field = None;
                for field in &descriptor.field {
                    if field.type_name() == ADMIN_STEP_UP_PROOF {
                        if field.label() == prost_types::field_descriptor_proto::Label::Repeated
                            || field.proto3_optional()
                            || field.oneof_index.is_some()
                        {
                            return Err(format!(
                                "{name}: {request}.{} is a singular StepUpProof field",
                                field.name()
                            )
                            .into());
                        }
                        if proof_field.replace(field.name().to_snake_case()).is_some() {
                            return Err(format!(
                                "{name}: {request} holds more than one StepUpProof"
                            )
                            .into());
                        }
                    }
                }
                rpcs.push(Rpc {
                    function: name.to_snake_case(),
                    name,
                    request: request.to_owned(),
                    response: response.to_owned(),
                    proof_field,
                });
            }
            if rpcs.is_empty() {
                return Err(format!("{ADMIN_PACKAGE}.{ADMIN_SERVICE} has no RPC").into());
            }
            std::fs::write(out_dir.join("admin_requests.rs"), admin_service(&rpcs)?)?;
        }
    }
    std::fs::write(out_dir.join("whole.rs"), whole)?;

    Ok(())
}

struct Rpc {
    name: String,
    function: String,
    request: String,
    response: String,
    proof_field: Option<String>,
}

fn admin_service(rpcs: &[Rpc]) -> Result<String, std::fmt::Error> {
    let mut out = String::new();
    for rpc in rpcs {
        writeln!(
            out,
            "impl crate::grpc::admin::Called for crate::proto::admin::{} {{",
            rpc.request
        )?;
        writeln!(
            out,
            "    const RPC: features::admin_permissions::Rpc = \
             features::admin_permissions::Rpc::{};",
            rpc.name
        )?;
        writeln!(out, "}}")?;
        writeln!(out)?;
        if let Some(field) = &rpc.proof_field {
            writeln!(
                out,
                "impl crate::grpc::admin::SteppedUp for crate::proto::admin::{} {{",
                rpc.request
            )?;
            writeln!(
                out,
                "    fn step_up_proof(&self) -> Option<&crate::proto::admin::StepUpProof> {{"
            )?;
            writeln!(out, "        self.{field}.as_ref()")?;
            writeln!(out, "    }}")?;
            writeln!(out, "}}")?;
        } else {
            writeln!(
                out,
                "impl crate::grpc::admin::FixedBudget for crate::proto::admin::{} {{}}",
                rpc.request
            )?;
        }
        writeln!(out)?;
    }
    writeln!(
        out,
        "trait AdminHandlers<S: features::cron::Schedule + 'static>: Send + Sync + 'static {{"
    )?;
    for rpc in rpcs {
        writeln!(
            out,
            "    type {}Mode: crate::grpc::admin::SessionMode<crate::proto::admin::{}>;",
            rpc.name, rpc.request
        )?;
        writeln!(out, "    fn {}(", rpc.function)?;
        writeln!(out, "        admin: std::sync::Arc<crate::grpc::admin::Admin<S>>,")?;
        writeln!(
            out,
            "        session: <Self::{}Mode as crate::grpc::admin::SessionMode<\
             crate::proto::admin::{}>>::Session,",
            rpc.name, rpc.request
        )?;
        writeln!(
            out,
            "        request: tonic::Request<crate::grpc::whole::admin::{}>,",
            rpc.request
        )?;
        writeln!(
            out,
            "    ) -> impl Future<Output = Result<tonic::Response<crate::proto::admin::{}>, \
             tonic::Status>> + Send + 'static;",
            rpc.response
        )?;
    }
    writeln!(out, "}}")?;
    writeln!(out)?;
    writeln!(out, "#[tonic::async_trait]")?;
    writeln!(
        out,
        "impl<S: features::cron::Schedule + 'static, H: AdminHandlers<S>> \
         crate::proto::admin::admin_service_server::AdminService \
         for crate::grpc::admin::Logged<S, H> {{"
    )?;
    for rpc in rpcs {
        writeln!(out, "    async fn {}(", rpc.function)?;
        writeln!(out, "        &self,")?;
        writeln!(out, "        request: tonic::Request<crate::proto::admin::{}>,", rpc.request)?;
        writeln!(
            out,
            "    ) -> Result<tonic::Response<crate::proto::admin::{}>, tonic::Status> {{",
            rpc.response
        )?;
        writeln!(
            out,
            "        <H::{}Mode as crate::grpc::admin::SessionMode<_>>::call(\
             self, request, H::{}).await",
            rpc.name, rpc.function
        )?;
        writeln!(out, "    }}")?;
    }
    writeln!(out, "}}")?;
    Ok(out)
}

const HELPERS: &str = "crate::grpc::whole";

const MESSAGE_DEPTH_MAX: usize = 32;

const MESSAGES_COUNT_MAX: usize = 32;

const EMPTY: &str = ".google.protobuf.Empty";

const WELL_KNOWN: [(&str, &str); 1] = [(".google.protobuf.Timestamp", "prost_types::Timestamp")];

type Messages = std::collections::BTreeMap<String, prost_types::DescriptorProto>;

type Reached<'set> = Vec<(&'set str, &'set prost_types::DescriptorProto)>;

struct Paths<'package> {
    package: &'package str,
    proto: &'package str,
    whole: String,
}

impl Paths<'_> {
    fn local<'name>(&self, type_name: &'name str) -> Option<&'name str> {
        let name = type_name.strip_prefix('.')?.strip_prefix(self.package)?.strip_prefix('.')?;
        (!name.contains('.')).then_some(name)
    }
}

#[derive(Clone, Copy)]
struct Entered<'set> {
    name: &'set str,
    message: &'set prost_types::DescriptorProto,
    field_index: usize,
}

fn well_known(type_name: &str) -> Option<&'static str> {
    WELL_KNOWN.iter().find(|(name, _)| *name == type_name).map(|(_, rust)| *rust)
}

fn whole_package(
    out: &mut String,
    package: &Package,
    descriptors: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let paths = Paths {
        package: package.name,
        proto: package.proto,
        whole: format!("{HELPERS}::{}", package.module),
    };
    let set = prost_types::FileDescriptorSet::decode(descriptors)?;
    let mut messages = Messages::new();
    let mut services = Vec::new();
    for file in set.file.into_iter().filter(|file| file.package() == package.name) {
        services.extend(file.service);
        for message in file.message_type {
            match messages.entry(format!(".{}.{}", package.name, message.name())) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(message);
                },
                std::collections::btree_map::Entry::Occupied(entry) => {
                    return Err(format!("{}: described twice", entry.key()).into());
                },
            }
        }
    }
    if services.is_empty() {
        return Err(format!("{}: a package serves a service", package.name).into());
    }
    let mut reached = Reached::new();
    for service in &services {
        served(&paths, service)?;
        for method in &service.method {
            let named = format!("{}.{}/{}", package.name, service.name(), method.name());
            if method.client_streaming() {
                return Err(format!("{named}: a request is one message, not a stream").into());
            }
            let mut path: Vec<Entered<'_>> = Vec::with_capacity(MESSAGE_DEPTH_MAX);
            enter(&messages, &paths, method.input_type(), &mut path, &reached)?;
            while let Some(on) = path.last_mut() {
                let Entered { name, message, field_index } = *on;
                on.field_index += 1;
                match message.field.get(field_index) {
                    Some(field) if field.type_name() == EMPTY => {},
                    Some(field) if well_known(field.type_name()).is_some() => {},
                    Some(field)
                        if field.r#type() == prost_types::field_descriptor_proto::Type::Message =>
                    {
                        enter(&messages, &paths, field.type_name(), &mut path, &reached)?;
                    },
                    Some(_) => {},
                    None => {
                        path.pop();
                        if reached.len() >= MESSAGES_COUNT_MAX {
                            let said =
                                format!("requests reach more than {MESSAGES_COUNT_MAX} messages");
                            return Err(format!("{name}: {said}").into());
                        }
                        reached.push((name, message));
                    },
                }
            }
        }
    }
    let mut described = Vec::with_capacity(reached.len());
    for (_, message) in &reached {
        let name = message.name();
        let mut fields = Vec::new();
        let mut declared: Vec<(&str, Vec<_>)> =
            message.oneof_decl.iter().map(|oneof| (oneof.name(), Vec::new())).collect();
        for field in &message.field {
            let value = match field.r#type() {
                prost_types::field_descriptor_proto::Type::Double => Value::Scalar("f64"),
                prost_types::field_descriptor_proto::Type::Float => Value::Scalar("f32"),
                prost_types::field_descriptor_proto::Type::Int64
                | prost_types::field_descriptor_proto::Type::Sint64
                | prost_types::field_descriptor_proto::Type::Sfixed64 => Value::Scalar("i64"),
                prost_types::field_descriptor_proto::Type::Uint64
                | prost_types::field_descriptor_proto::Type::Fixed64 => Value::Scalar("u64"),
                prost_types::field_descriptor_proto::Type::Int32
                | prost_types::field_descriptor_proto::Type::Sint32
                | prost_types::field_descriptor_proto::Type::Sfixed32 => Value::Scalar("i32"),
                prost_types::field_descriptor_proto::Type::Uint32
                | prost_types::field_descriptor_proto::Type::Fixed32 => Value::Scalar("u32"),
                prost_types::field_descriptor_proto::Type::Bool => Value::Scalar("bool"),
                prost_types::field_descriptor_proto::Type::String => Value::Scalar("String"),
                prost_types::field_descriptor_proto::Type::Bytes => Value::Scalar("Vec<u8>"),
                prost_types::field_descriptor_proto::Type::Message
                    if field.type_name() == EMPTY =>
                {
                    Value::Empty
                },
                prost_types::field_descriptor_proto::Type::Message => {
                    if let Some(rust) = well_known(field.type_name()) {
                        Value::WellKnown(rust)
                    } else {
                        let Some(name) = paths.local(field.type_name()) else {
                            let package = paths.package;
                            return Err(format!("{}: a message of {package}", field.name()).into());
                        };
                        Value::Message(name.to_owned())
                    }
                },
                prost_types::field_descriptor_proto::Type::Enum
                | prost_types::field_descriptor_proto::Type::Group => {
                    let said = format!("{}: a request holds no enum or group", field.name());
                    return Err(said.into());
                },
            };
            let oneof_index = field
                .oneof_index
                .map(usize::try_from)
                .transpose()
                .map_err(|error| format!("{name}.{}: oneof_index: {error}", field.name()))?;
            match oneof_index {
                Some(index) if !field.proto3_optional() => match declared.get_mut(index) {
                    Some((_, arms)) => arms.push((field, value)),
                    None => {
                        return Err(format!("{name}.{}: in no oneof declared", field.name()).into());
                    },
                },
                Some(_) | None => fields.push((field, value)),
            }
        }
        let arms_count: usize = declared.iter().map(|(_, arms)| arms.len()).sum();
        assert_eq!(fields.len() + arms_count, message.field.len(), "{name}: each field lands once");
        let oneofs = declared
            .into_iter()
            .filter_map(|(name, arms)| {
                let mut arms = arms.into_iter();
                let first = arms.next()?;
                Some(Oneof { name, first, rest: arms.collect() })
            })
            .collect();
        described.push(Described { name, module: name.to_snake_case(), fields, oneofs });
    }
    let adapted = package.name != ADMIN_PACKAGE;
    let mut types = std::collections::BTreeSet::new();
    let declared = described
        .iter()
        .flat_map(|message| {
            let module = (!message.oneofs.is_empty()).then_some(message.module.as_str());
            std::iter::once(message.name).chain(module)
        })
        .chain(services.iter().filter(|_| adapted).map(prost_types::ServiceDescriptorProto::name));
    for name in declared {
        if !types.insert(name) {
            return Err(format!("{}: {name} names two whole items", package.name).into());
        }
    }
    writeln!(out, "pub(crate) mod {} {{", package.module)?;
    for message in &described {
        whole_struct(out, &paths, message)?;
        whole_oneofs(out, &paths, message)?;
        whole_impl(out, &paths, message)?;
    }
    if adapted {
        for service in &services {
            service_trait(out, &paths, service)?;
            service_adapter(out, &paths, service)?;
        }
        routes(out, &paths, &services)?;
    }
    writeln!(out, "}}")?;
    writeln!(out)?;
    Ok(())
}

fn enter<'set>(
    messages: &'set Messages,
    paths: &Paths<'_>,
    name: &str,
    path: &mut Vec<Entered<'set>>,
    reached: &Reached<'set>,
) -> Result<(), Box<dyn std::error::Error>> {
    if path.iter().any(|on| on.name == name) {
        return Err(format!("{name}: a request's message holds itself").into());
    }
    if reached.iter().any(|(done, _)| *done == name) {
        return Ok(());
    }
    if path.len() >= MESSAGE_DEPTH_MAX {
        let said = format!("a request nests more than {MESSAGE_DEPTH_MAX} messages");
        return Err(format!("{name}: {said}").into());
    }
    let Some((name, message)) = messages.get_key_value(name) else {
        let package = paths.package;
        return Err(
            format!("{name}: a request holds messages of {package} or well-known ones").into()
        );
    };
    if !message.nested_type.is_empty() || !message.enum_type.is_empty() {
        return Err(format!("{name}: a request's message declares no message or enum in it").into());
    }
    path.push(Entered { name, message, field_index: 0 });
    Ok(())
}
enum Value {
    Scalar(&'static str),
    Empty,
    WellKnown(&'static str),
    Message(String),
}

impl Value {
    fn rust(&self, paths: &Paths<'_>) -> String {
        match self {
            Self::Scalar(rust) | Self::WellKnown(rust) => (*rust).to_owned(),
            Self::Empty => "()".to_owned(),
            Self::Message(name) => format!("{}::{name}", paths.whole),
        }
    }
}

fn within(value: &str, field: &str) -> String {
    format!("{HELPERS}::within({HELPERS}::Whole::whole({value}), \"{field}\")")
}

struct Oneof<'message> {
    name: &'message str,
    first: (&'message prost_types::FieldDescriptorProto, Value),
    rest: Vec<(&'message prost_types::FieldDescriptorProto, Value)>,
}

impl<'message> Oneof<'message> {
    fn arms(&self) -> impl Iterator<Item = &(&'message prost_types::FieldDescriptorProto, Value)> {
        std::iter::once(&self.first).chain(&self.rest)
    }
}

struct Described<'message> {
    name: &'message str,
    module: String,
    fields: Vec<(&'message prost_types::FieldDescriptorProto, Value)>,
    oneofs: Vec<Oneof<'message>>,
}

fn repeated(field: &prost_types::FieldDescriptorProto) -> bool {
    field.label() == prost_types::field_descriptor_proto::Label::Repeated
}

fn whole_struct(
    out: &mut String,
    paths: &Paths<'_>,
    described: &Described<'_>,
) -> std::fmt::Result {
    let Described { name, module, fields, oneofs } = described;
    writeln!(out, "pub(crate) struct {name} {{")?;
    for (field, value) in fields {
        let rust = value.rust(paths);
        let rust = if field.proto3_optional() {
            format!("Option<{rust}>")
        } else if repeated(field) {
            format!("Vec<{rust}>")
        } else {
            rust
        };
        writeln!(out, "    pub(crate) {}: {rust},", field.name().to_snake_case())?;
    }
    for oneof in oneofs {
        let enum_name = oneof.name.to_upper_camel_case();
        let rust_name = oneof.name.to_snake_case();
        let whole = &paths.whole;
        writeln!(out, "    pub(crate) {rust_name}: {whole}::{module}::{enum_name},")?;
    }
    writeln!(out, "}}")?;
    writeln!(out)
}

fn whole_oneofs(
    out: &mut String,
    paths: &Paths<'_>,
    described: &Described<'_>,
) -> std::fmt::Result {
    let Described { module, oneofs, .. } = described;
    if oneofs.is_empty() {
        return Ok(());
    }
    writeln!(out, "pub(crate) mod {module} {{")?;
    for oneof in oneofs {
        writeln!(out, "    pub(crate) enum {} {{", oneof.name.to_upper_camel_case())?;
        for (field, value) in oneof.arms() {
            let arm = field.name().to_upper_camel_case();
            writeln!(out, "        {arm}({}),", value.rust(paths))?;
        }
        writeln!(out, "    }}")?;
    }
    writeln!(out, "}}")?;
    writeln!(out)
}

fn whole_impl(out: &mut String, paths: &Paths<'_>, described: &Described<'_>) -> std::fmt::Result {
    let Described { name, module, fields, oneofs } = described;
    let Paths { proto, whole, .. } = paths;
    let mut names: Vec<String> =
        fields.iter().map(|(field, _)| field.name().to_snake_case()).collect();
    names.extend(oneofs.iter().map(|oneof| oneof.name.to_snake_case()));
    writeln!(out, "impl {HELPERS}::Whole for {proto}::{name} {{")?;
    writeln!(out, "    type Whole = {whole}::{name};")?;
    writeln!(out)?;
    writeln!(out, "    fn whole(self) -> Result<Self::Whole, {HELPERS}::Unset> {{")?;
    writeln!(out, "        let Self {{ {} }} = self;", names.join(", "))?;
    writeln!(out, "        Ok({whole}::{name} {{")?;
    for (field, value) in fields {
        let rust_name = field.name().to_snake_case();
        let proto_name = field.name();
        let made = match value {
            Value::Scalar(_) => rust_name,
            Value::Empty | Value::WellKnown(_) if field.proto3_optional() || repeated(field) => {
                rust_name
            },
            Value::Empty | Value::WellKnown(_) => {
                format!("{rust_name}: {HELPERS}::required({rust_name}, \"{proto_name}\")?")
            },
            Value::Message(_) if field.proto3_optional() => {
                let whole_value = within("value", proto_name);
                format!("{rust_name}: {rust_name}.map(|value| {whole_value}).transpose()?")
            },
            Value::Message(_) if repeated(field) => {
                let whole_value = within("value", proto_name);
                let all = "collect::<Result<Vec<_>, _>>()?";
                format!("{rust_name}: {rust_name}.into_iter().map(|value| {whole_value}).{all}")
            },
            Value::Message(_) => {
                let set = format!("{HELPERS}::required({rust_name}, \"{proto_name}\")?");
                format!("{rust_name}: {}?", within(&set, proto_name))
            },
        };
        writeln!(out, "            {made},")?;
    }
    for oneof in oneofs {
        let rust_name = oneof.name.to_snake_case();
        let enum_name = oneof.name.to_upper_camel_case();
        writeln!(out, "            {rust_name}: match {rust_name} {{")?;
        for (field, value) in oneof.arms() {
            let arm = field.name().to_upper_camel_case();
            let (bound, made) = match value {
                Value::Empty => ("()".to_owned(), "()".to_owned()),
                Value::Scalar(_) | Value::WellKnown(_) => ("value".to_owned(), "value".to_owned()),
                Value::Message(_) => {
                    ("value".to_owned(), format!("{}?", within("value", field.name())))
                },
            };
            let from = format!("{proto}::{module}::{enum_name}::{arm}({bound})");
            let to = format!("{whole}::{module}::{enum_name}::{arm}({made})");
            writeln!(out, "                Some({from}) => {to},")?;
        }
        let listed = match oneof.rest.split_last() {
            None => oneof.first.0.name().to_owned(),
            Some(((last, _), between)) => {
                let leading: Vec<&str> = std::iter::once(&oneof.first)
                    .chain(between)
                    .map(|(field, _)| field.name())
                    .collect();
                format!("{} or {}", leading.join(", "), last.name())
            },
        };
        let said = format!("a request sets one of {listed}");
        let unset = format!("{HELPERS}::Unset::new(\"{}\", \"{said}\")", oneof.name);
        writeln!(out, "                None => return Err({unset}),")?;
        writeln!(out, "            }},")?;
    }
    writeln!(out, "        }})")?;
    writeln!(out, "    }}")?;
    writeln!(out, "}}")?;
    writeln!(out)
}

struct Method<'service> {
    name: &'service str,
    function: String,
    request: &'service str,
    response: String,
    streamed: bool,
}

fn served<'service>(
    paths: &Paths<'_>,
    service: &'service prost_types::ServiceDescriptorProto,
) -> Result<Vec<Method<'service>>, String> {
    let mut methods = Vec::with_capacity(service.method.len());
    for method in &service.method {
        let named = format!("{}/{}", service.name(), method.name());
        let Some(request) = paths.local(method.input_type()) else {
            return Err(format!("{named}: a request is a message of {}", paths.package));
        };
        let Some(response) = paths.local(method.output_type()) else {
            return Err(format!("{named}: a response is a message of {}", paths.package));
        };
        methods.push(Method {
            name: method.name(),
            function: method.name().to_snake_case(),
            request,
            response: format!("{}::{response}", paths.proto),
            streamed: method.server_streaming(),
        });
    }
    Ok(methods)
}

fn answered(rpc: &Method<'_>) -> String {
    let answer =
        if rpc.streamed { format!("Self::{}Stream", rpc.name) } else { rpc.response.clone() };
    format!("Result<tonic::Response<{answer}>, tonic::Status>")
}

fn service_trait(
    out: &mut String,
    paths: &Paths<'_>,
    service: &prost_types::ServiceDescriptorProto,
) -> Result<(), Box<dyn std::error::Error>> {
    let whole = &paths.whole;
    writeln!(out, "#[tonic::async_trait]")?;
    writeln!(out, "pub(crate) trait {}: Send + Sync + 'static {{", service.name())?;
    for rpc in served(paths, service)? {
        let transactions = format!("{}_TRANSACTIONS", rpc.function.to_uppercase());
        writeln!(out, "    const {transactions}: database::Budget;")?;
        if rpc.streamed {
            let item = format!("Result<{}, tonic::Status>", rpc.response);
            let stream = format!("tonic::codegen::tokio_stream::Stream<Item = {item}>");
            writeln!(out, "    type {}Stream: {stream} + Send + 'static;", rpc.name)?;
        }
        let request = format!("tonic::Request<{whole}::{}>", rpc.request);
        writeln!(
            out,
            "    async fn {}(&self, request: {request}) -> {};",
            rpc.function,
            answered(&rpc)
        )?;
    }
    writeln!(out, "}}")?;
    writeln!(out)?;
    Ok(())
}

fn service_adapter(
    out: &mut String,
    paths: &Paths<'_>,
    service: &prost_types::ServiceDescriptorProto,
) -> Result<(), Box<dyn std::error::Error>> {
    let Paths { proto, whole, .. } = paths;
    let name = service.name();
    let server = format!("{proto}::{}_server::{name}", name.to_snake_case());
    writeln!(out, "#[tonic::async_trait]")?;
    writeln!(out, "impl<T: {whole}::{name}> {server} for {HELPERS}::Adapted<T> {{")?;
    for rpc in served(paths, service)? {
        if rpc.streamed {
            let stream = format!("{}Stream", rpc.name);
            writeln!(out, "    type {stream} = <T as {whole}::{name}>::{stream};")?;
        }
        let request = format!("tonic::Request<{proto}::{}>", rpc.request);
        writeln!(
            out,
            "    async fn {}(&self, request: {request}) -> {} {{",
            rpc.function,
            answered(&rpc)
        )?;
        writeln!(out, "        let Self(service) = self;")?;
        let made = format!("{HELPERS}::request(request)?");
        let transactions = format!("{}_TRANSACTIONS", rpc.function.to_uppercase());
        let budget = format!("<T as {whole}::{name}>::{transactions}");
        let call = format!("{whole}::{name}::{}(service, {made})", rpc.function);
        writeln!(out, "        database::within({budget}, {call}).await")?;
        writeln!(out, "    }}")?;
    }
    writeln!(out, "}}")?;
    writeln!(out)?;
    Ok(())
}

fn routes(
    out: &mut String,
    paths: &Paths<'_>,
    services: &[prost_types::ServiceDescriptorProto],
) -> std::fmt::Result {
    let Paths { proto, whole, .. } = paths;
    let parameters: Vec<String> = services
        .iter()
        .map(|service| {
            format!("{}: impl {whole}::{}", service.name().to_snake_case(), service.name())
        })
        .collect();
    let parameters = parameters.join(", ");
    writeln!(out, "pub(crate) fn routes({parameters}) -> tonic::service::Routes {{")?;
    for (index, service) in services.iter().enumerate() {
        let name = service.name();
        let snake = name.to_snake_case();
        let server = format!("{proto}::{snake}_server::{name}Server");
        let made = format!("{server}::new({HELPERS}::Adapted({snake}))");
        if index == 0 {
            writeln!(out, "    tonic::service::Routes::new({made})")?;
        } else {
            writeln!(out, "        .add_service({made})")?;
        }
    }
    writeln!(out, "}}")?;
    writeln!(out)
}
