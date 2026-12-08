use crate::Run as _;
use diesel::expression_methods::ExpressionMethods as _;

pub type BodyClass = seal::AdminLog;

pub const SERVICE: &str = "scaffold.admin.v1.AdminService";

pub const METHOD_NAME_BYTES_MAX: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::AdminMethod)]
pub struct Method(&'static str);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAMethod {
    OtherService,
    Name,
}

impl std::fmt::Display for NotAMethod {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OtherService => write!(formatter, "a method of a service other than {SERVICE}"),
            Self::Name => write!(
                formatter,
                "a method's name is an ASCII capital and up to {} more ASCII letters and digits",
                METHOD_NAME_BYTES_MAX - 1
            ),
        }
    }
}

impl std::error::Error for NotAMethod {}

const SERVICE_BYTES: &[u8] = SERVICE.as_bytes();

impl Method {
    pub const fn new(service: &str, name: &'static str) -> Result<Self, NotAMethod> {
        match Self::check(service, name) {
            Ok(()) => Ok(Self(name)),
            Err(error) => Err(error),
        }
    }

    pub const fn check(service: &str, name: &str) -> Result<(), NotAMethod> {
        if !matches!(service.as_bytes(), SERVICE_BYTES) {
            return Err(NotAMethod::OtherService);
        }
        if name.len() > METHOD_NAME_BYTES_MAX {
            return Err(NotAMethod::Name);
        }
        let [first, rest @ ..] = name.as_bytes() else {
            return Err(NotAMethod::Name);
        };
        if !first.is_ascii_uppercase() {
            return Err(NotAMethod::Name);
        }
        let mut index = 0;
        while index < rest.len() {
            if !rest[index].is_ascii_alphanumeric() {
                return Err(NotAMethod::Name);
            }
            index += 1;
        }
        Ok(())
    }

    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.0
    }
}

impl Method {
    #[must_use]
    pub fn name_of_path(path: &str) -> Option<&str> {
        let name = path.strip_prefix('/').and_then(|path| path.strip_prefix(SERVICE));
        name.and_then(|path| path.strip_prefix('/'))
    }
}

impl std::fmt::Display for Method {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self(name) = self;
        write!(formatter, "/{SERVICE}/{name}")
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::AdminMethod, diesel::pg::Pg> for Method {
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        std::io::Write::write_fmt(out, format_args!("{self}"))?;
        Ok(diesel::serialize::IsNull::No)
    }
}

pub const COMMIT_DIGITS: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::GitCommit)]
pub struct Commit([u8; COMMIT_DIGITS]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotACommit;

impl std::fmt::Display for NotACommit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "a commit is {COMMIT_DIGITS} lowercase hex digits")
    }
}

impl std::error::Error for NotACommit {}

impl Commit {
    pub const fn new(text: &str) -> Result<Self, NotACommit> {
        if text.len() != COMMIT_DIGITS {
            return Err(NotACommit);
        }
        let Some(digits) = text.as_bytes().first_chunk::<COMMIT_DIGITS>() else {
            return Err(NotACommit);
        };
        let mut index = 0;
        while index < COMMIT_DIGITS {
            if !matches!(digits[index], b'0'..=b'9' | b'a'..=b'f') {
                return Err(NotACommit);
            }
            index += 1;
        }
        Ok(Self(*digits))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        #[expect(clippy::expect_used, reason = "a commit's digits are ASCII")]
        std::str::from_utf8(&self.0).expect("a commit's digits are ASCII")
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::GitCommit, diesel::pg::Pg> for Commit {
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        diesel::serialize::ToSql::<diesel::sql_types::Text, diesel::pg::Pg>::to_sql(
            self.as_str(),
            &mut out.reborrow(),
        )
    }
}

pub const TRACE_ID_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::TraceId)]
pub struct TraceId([u8; TRACE_ID_BYTES]);

impl TraceId {
    #[must_use]
    pub fn new(bytes: [u8; TRACE_ID_BYTES]) -> Option<Self> {
        (bytes != [0; TRACE_ID_BYTES]).then_some(Self(bytes))
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::TraceId, diesel::pg::Pg> for TraceId {
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        diesel::serialize::ToSql::<diesel::sql_types::Binary, diesel::pg::Pg>::to_sql(
            self.0.as_slice(),
            &mut out.reborrow(),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::GrpcCode)]
pub enum Code {
    Ok,
    Cancelled,
    Unknown,
    InvalidArgument,
    DeadlineExceeded,
    NotFound,
    AlreadyExists,
    PermissionDenied,
    ResourceExhausted,
    FailedPrecondition,
    Aborted,
    OutOfRange,
    Unimplemented,
    Internal,
    Unavailable,
    DataLoss,
    Unauthenticated,
}

impl From<Code> for i16 {
    fn from(code: Code) -> Self {
        match code {
            Code::Ok => 0,
            Code::Cancelled => 1,
            Code::Unknown => 2,
            Code::InvalidArgument => 3,
            Code::DeadlineExceeded => 4,
            Code::NotFound => 5,
            Code::AlreadyExists => 6,
            Code::PermissionDenied => 7,
            Code::ResourceExhausted => 8,
            Code::FailedPrecondition => 9,
            Code::Aborted => 10,
            Code::OutOfRange => 11,
            Code::Unimplemented => 12,
            Code::Internal => 13,
            Code::Unavailable => 14,
            Code::DataLoss => 15,
            Code::Unauthenticated => 16,
        }
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::GrpcCode, diesel::pg::Pg> for Code {
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        diesel::serialize::ToSql::<diesel::sql_types::SmallInt, diesel::pg::Pg>::to_sql(
            &i16::from(*self),
            &mut out.reborrow(),
        )
    }
}

pub struct NewLog<'a> {
    pub admin_session_id: Option<crate::types::AdminSessionId>,
    pub method: Method,
    pub body: Option<&'a seal::Ciphertext<BodyClass>>,
    pub commit: Option<Commit>,
    pub trace_id: Option<TraceId>,
}

pub async fn create(
    connection: &mut crate::WriteConnection<'_>,
    log: NewLog<'_>,
) -> Result<crate::types::AdminLogId, crate::Error> {
    let NewLog { admin_session_id, method, body, commit, trace_id } = log;
    let now = connection.now();
    diesel::insert_into(crate::schema::admin_logs::table)
        .values((
            crate::schema::admin_logs::admin_session_id.eq(admin_session_id),
            crate::schema::admin_logs::method.eq(method),
            crate::schema::admin_logs::body.eq(body.map(crate::types::SealedBytea::from)),
            crate::schema::admin_logs::commit.eq(commit),
            crate::schema::admin_logs::trace_id.eq(trace_id),
            crate::schema::admin_logs::at.eq(now),
        ))
        .returning(crate::schema::admin_logs::id)
        .get_one(connection)
        .await
}

pub async fn answer(
    connection: &mut crate::WriteConnection<'_>,
    id: crate::types::AdminLogId,
    code: Code,
) -> Result<(), crate::Error> {
    diesel::insert_into(crate::schema::admin_log_answers::table)
        .values((
            crate::schema::admin_log_answers::admin_log_id.eq(id),
            crate::schema::admin_log_answers::code.eq(code),
        ))
        .execute_one(connection)
        .await
}
