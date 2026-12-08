use crate::Run as _;
use diesel::BoolExpressionMethods as _;
use diesel::expression::SelectableHelper as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;

diesel::joinable!(
    crate::schema::admin_user_permissions -> crate::schema::admin_users (admin_user_id)
);

impl diesel::query_source::TableNotEqual<crate::schema::admin_users::table>
    for crate::schema::admin_user_permissions::table
{
}

impl diesel::query_source::TableNotEqual<crate::schema::admin_user_permissions::table>
    for crate::schema::admin_users::table
{
}

pub const EXPIRY_MAX: time::Duration = time::Duration::hours(8760);

pub const PAGE_ROWS: std::num::NonZeroU16 = std::num::NonZeroU16::new(100).unwrap();

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    diesel::expression::AsExpression,
    diesel::deserialize::FromSqlRow,
)]
#[diesel(sql_type = crate::schema::sql_types::AdminPermissionMethod)]
pub enum PermissionMethod {
    GrantPermission,
    RevokePermission,
    ListPermissions,
    SetCronEnabled,
    ListCrons,
}

impl PermissionMethod {
    pub const ALL: [Self; 5] = [
        Self::GrantPermission,
        Self::RevokePermission,
        Self::ListPermissions,
        Self::SetCronEnabled,
        Self::ListCrons,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::GrantPermission => "GrantPermission",
            Self::RevokePermission => "RevokePermission",
            Self::ListPermissions => "ListPermissions",
            Self::SetCronEnabled => "SetCronEnabled",
            Self::ListCrons => "ListCrons",
        }
    }

    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|method| method.name() == name)
    }
}

impl std::fmt::Display for PermissionMethod {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "/{}/{}", crate::queries::admin_logs::SERVICE, self.name())
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::AdminPermissionMethod, diesel::pg::Pg>
    for PermissionMethod
{
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        std::io::Write::write_fmt(out, format_args!("{self}"))?;
        Ok(diesel::serialize::IsNull::No)
    }
}

impl diesel::deserialize::FromSql<crate::schema::sql_types::AdminPermissionMethod, diesel::pg::Pg>
    for PermissionMethod
{
    fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        let path: String =
            diesel::deserialize::FromSql::<diesel::sql_types::Text, diesel::pg::Pg>::from_sql(
                bytes,
            )?;
        let name = crate::queries::admin_logs::Method::name_of_path(&path);
        let found = name.and_then(Self::named);
        found.ok_or_else(|| format!("{path}: the path of a permissioned RPC").into())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    Never,
    At(time::OffsetDateTime),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAnExpiry {
    NotAfterNow,
    PastTheMax,
}

impl std::fmt::Display for NotAnExpiry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAfterNow => formatter.write_str("a grant expires after it is made"),
            Self::PastTheMax => write!(
                formatter,
                "a grant expires at most {} hours after it is made",
                EXPIRY_MAX.whole_hours()
            ),
        }
    }
}

impl std::error::Error for NotAnExpiry {}

impl Expiry {
    pub fn check(
        self,
        now: crate::TransactionAt,
    ) -> Result<Option<time::OffsetDateTime>, NotAnExpiry> {
        let Self::At(at) = self else {
            return Ok(None);
        };
        if at <= now.get() {
            return Err(NotAnExpiry::NotAfterNow);
        }
        if at > now.get() + EXPIRY_MAX {
            return Err(NotAnExpiry::PastTheMax);
        }
        Ok(Some(at))
    }
}

pub async fn grant(
    connection: &mut crate::WriteConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    method: PermissionMethod,
    granter: crate::types::AdminUserId,
    expires_at: Option<time::OffsetDateTime>,
) -> Result<crate::types::AdminPermissionId, crate::Error> {
    assert_ne!(granter, admin_user_id, "no admin grants to themselves");
    let now = connection.now();
    if let Some(at) = expires_at {
        assert!(at > now.get(), "{at}: an expiry after now");
        assert!(at <= now.get() + EXPIRY_MAX, "{at}: an expiry at most its max on");
    }
    diesel::insert_into(crate::schema::admin_user_permissions::table)
        .values((
            crate::schema::admin_user_permissions::admin_user_id.eq(admin_user_id),
            crate::schema::admin_user_permissions::method.eq(method),
            crate::schema::admin_user_permissions::granted_at.eq(now),
            crate::schema::admin_user_permissions::granted_by_admin_user_id.eq(Some(granter)),
            crate::schema::admin_user_permissions::expires_at.eq(expires_at),
        ))
        .returning(crate::schema::admin_user_permissions::id)
        .get_one(connection)
        .await
}

pub async fn grant_at_creation(
    connection: &mut crate::WriteConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
) -> Result<crate::types::AdminPermissionId, crate::Error> {
    let now = connection.now();
    diesel::insert_into(crate::schema::admin_user_permissions::table)
        .values((
            crate::schema::admin_user_permissions::admin_user_id.eq(admin_user_id),
            crate::schema::admin_user_permissions::method.eq(PermissionMethod::GrantPermission),
            crate::schema::admin_user_permissions::granted_at.eq(now),
            crate::schema::admin_user_permissions::granted_by_admin_user_id
                .eq(None::<crate::types::AdminUserId>),
            crate::schema::admin_user_permissions::expires_at.eq(None::<time::OffsetDateTime>),
        ))
        .returning(crate::schema::admin_user_permissions::id)
        .get_one(connection)
        .await
}

type Held = diesel::dsl::And<
    diesel::dsl::IsNull<crate::schema::admin_user_permissions::revoked_at>,
    diesel::dsl::Or<
        diesel::dsl::IsNull<crate::schema::admin_user_permissions::expires_at>,
        diesel::dsl::Gt<crate::schema::admin_user_permissions::expires_at, crate::TransactionAt>,
    >,
>;

fn held(now: crate::TransactionAt) -> Held {
    let unexpired = crate::schema::admin_user_permissions::expires_at
        .is_null()
        .or(crate::schema::admin_user_permissions::expires_at.gt(now));
    crate::schema::admin_user_permissions::revoked_at.is_null().and(unexpired)
}

fn held_of(
    admin_user_id: crate::types::AdminUserId,
    method: PermissionMethod,
    now: crate::TransactionAt,
) -> crate::schema::admin_user_permissions::BoxedQuery<
    'static,
    diesel::pg::Pg,
    diesel::sql_types::BigInt,
> {
    crate::schema::admin_user_permissions::table
        .filter(crate::schema::admin_user_permissions::admin_user_id.eq(admin_user_id))
        .filter(crate::schema::admin_user_permissions::method.eq(method))
        .filter(held(now))
        .select(crate::schema::admin_user_permissions::id)
        .into_boxed()
}

pub async fn live(
    connection: &mut crate::ReadConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    method: PermissionMethod,
) -> Result<Option<crate::types::AdminPermissionId>, crate::Error> {
    let now = connection.now();
    held_of(admin_user_id, method, now)
        .filter(crate::schema::admin_user_permissions::granted_at.le(now))
        .load_at_most_one(connection)
        .await
}

pub async fn granted(
    connection: &mut crate::ReadConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    method: PermissionMethod,
) -> Result<Option<crate::types::AdminPermissionId>, crate::Error> {
    let now = connection.now();
    held_of(admin_user_id, method, now).load_at_most_one(connection).await
}

pub async fn revoke(
    connection: &mut crate::WriteConnection<'_>,
    id: crate::types::AdminPermissionId,
    revoker: crate::types::AdminUserId,
) -> Result<(), crate::Error> {
    let now = connection.now();
    let permission = crate::schema::admin_user_permissions::table.find(id).filter(held(now));
    diesel::update(permission)
        .set((
            crate::schema::admin_user_permissions::revoked_at.eq(now),
            crate::schema::admin_user_permissions::revoked_by_admin_user_id.eq(revoker),
        ))
        .execute_one(connection)
        .await
}

pub async fn held_by_an_active_admin(
    connection: &mut crate::ReadConnection<'_>,
    method: PermissionMethod,
) -> Result<bool, crate::Error> {
    let now = connection.now();
    let held = crate::schema::admin_user_permissions::table
        .inner_join(crate::schema::admin_users::table)
        .filter(crate::schema::admin_user_permissions::method.eq(method))
        .filter(held(now))
        .filter(crate::queries::admin_users::active());
    diesel::select(diesel::dsl::exists(held)).load_one(connection).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Granter<Admin> {
    AtCreation,
    Admin { by: Admin, expiry: Expiry },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revocation<Admin> {
    pub at: time::OffsetDateTime,
    pub by: Admin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub id: crate::types::AdminPermissionId,
    pub method: PermissionMethod,
    pub granted_at: time::OffsetDateTime,
    pub granter: Granter<crate::types::AdminUserId>,
    pub revocation: Option<Revocation<crate::types::AdminUserId>>,
}

#[derive(Clone, Copy, diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::admin_user_permissions, check_for_backend(diesel::pg::Pg))]
struct Row {
    id: crate::types::AdminPermissionId,
    method: PermissionMethod,
    granted_at: time::OffsetDateTime,
    granted_by_admin_user_id: Option<crate::types::AdminUserId>,
    expires_at: Option<time::OffsetDateTime>,
    revoked_at: Option<time::OffsetDateTime>,
    revoked_by_admin_user_id: Option<crate::types::AdminUserId>,
}

pub async fn list_granted_to(
    connection: &mut crate::ReadConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    after: Option<i64>,
) -> Result<crate::Page<Grant>, crate::Error> {
    let mut list = crate::schema::admin_user_permissions::table
        .filter(crate::schema::admin_user_permissions::admin_user_id.eq(admin_user_id))
        .select(Row::as_select())
        .order(crate::schema::admin_user_permissions::id)
        .into_boxed();
    if let Some(after) = after {
        list = list.filter(crate::schema::admin_user_permissions::id.gt(after));
    }
    let page: crate::Page<Row> = list.load_page(connection, PAGE_ROWS).await?;
    let page = page.map(|row| {
        let Row {
            id,
            method,
            granted_at,
            granted_by_admin_user_id,
            expires_at,
            revoked_at,
            revoked_by_admin_user_id,
        } = row;
        let granter = match (granted_by_admin_user_id, expires_at) {
            (None, None) => Granter::AtCreation,
            (Some(by), None) => Granter::Admin { by, expiry: Expiry::Never },
            (Some(by), Some(at)) => Granter::Admin { by, expiry: Expiry::At(at) },
            (None, Some(at)) => {
                unreachable!("{}: made with its admin, and expiring at {at}", *id)
            },
        };
        let revocation = match (revoked_at, revoked_by_admin_user_id) {
            (None, None) => None,
            (Some(at), Some(by)) => Some(Revocation { at, by }),
            (at, by) => {
                unreachable!("{}: revoked at {at:?} by {by:?}, one without the other", *id)
            },
        };
        Grant { id, method, granted_at, granter, revocation }
    });
    for pair in page.rows().windows(2) {
        assert!(*pair[0].id < *pair[1].id, "{} {}", *pair[0].id, *pair[1].id);
    }
    if let Some(after) = after {
        for grant in page.rows() {
            assert!(*grant.id > after, "{} after {after}", *grant.id);
        }
    }
    Ok(page)
}
