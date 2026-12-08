use crate::Run as _;
use diesel::expression::SelectableHelper as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;
use std::io::Write as _;

#[derive(Debug, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::Argon2idHash)]
struct PasswordHash<'hash>(&'hash str);

impl<'hash> From<&'hash password::Hash> for PasswordHash<'hash> {
    fn from(hash: &'hash password::Hash) -> Self {
        Self(hash.as_str())
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::Argon2idHash, diesel::pg::Pg>
    for PasswordHash<'_>
{
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        diesel::serialize::ToSql::<diesel::sql_types::Text, diesel::pg::Pg>::to_sql(
            self.0,
            &mut out.reborrow(),
        )
    }
}

#[derive(Clone, PartialEq, Eq, diesel::deserialize::FromSqlRow)]
pub struct StoredHash(String);

impl std::fmt::Debug for StoredHash {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("StoredHash(..)")
    }
}

impl StoredHash {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl diesel::deserialize::FromSql<crate::schema::sql_types::Argon2idHash, diesel::pg::Pg>
    for StoredHash
{
    fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        diesel::deserialize::FromSql::<diesel::sql_types::Text, diesel::pg::Pg>::from_sql(bytes)
            .map(Self)
    }
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    diesel::expression::AsExpression,
    diesel::deserialize::FromSqlRow,
)]
#[diesel(sql_type = crate::schema::sql_types::AdminPasswordSource)]
pub enum Source {
    Issued,
    Chosen,
}

impl Source {
    const fn label(self) -> &'static str {
        match self {
            Self::Issued => "issued",
            Self::Chosen => "chosen",
        }
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::AdminPasswordSource, diesel::pg::Pg>
    for Source
{
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        out.write_all(self.label().as_bytes())?;
        Ok(diesel::serialize::IsNull::No)
    }
}

impl diesel::deserialize::FromSql<crate::schema::sql_types::AdminPasswordSource, diesel::pg::Pg>
    for Source
{
    fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        [Self::Issued, Self::Chosen]
            .into_iter()
            .find(|source| source.label().as_bytes() == bytes.as_bytes())
            .ok_or_else(|| {
                let text = String::from_utf8_lossy(bytes.as_bytes());
                format!("an admin_password_source of {text:?}").into()
            })
    }
}

#[derive(Debug, diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::admin_user_passwords, check_for_backend(diesel::pg::Pg))]
pub struct Password {
    pub source: Source,
    #[diesel(column_name = password_hash)]
    pub hash: StoredHash,
    pub set_at: time::OffsetDateTime,
}

pub(crate) async fn issue_first(
    connection: &mut crate::WriteConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    password_hash: &password::Hash,
) -> Result<(), crate::Error> {
    let now = connection.now();
    diesel::insert_into(crate::schema::admin_user_passwords::table)
        .values((
            crate::schema::admin_user_passwords::admin_user_id.eq(admin_user_id),
            crate::schema::admin_user_passwords::source.eq(Source::Issued),
            crate::schema::admin_user_passwords::password_hash
                .eq(PasswordHash::from(password_hash)),
            crate::schema::admin_user_passwords::set_at.eq(now),
        ))
        .execute_one(connection)
        .await
}

pub(crate) async fn find(
    connection: &mut crate::ReadConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
) -> Result<Password, crate::Error> {
    crate::schema::admin_user_passwords::table
        .find(admin_user_id)
        .select(Password::as_select())
        .load_one(connection)
        .await
}

pub(crate) async fn find_any(
    connection: &mut crate::ReadConnection<'_>,
    admin_user_id: Option<crate::types::AdminUserId>,
) -> Result<Option<Password>, crate::Error> {
    let ids: Vec<crate::types::AdminUserId> = admin_user_id.into_iter().collect();
    crate::schema::admin_user_passwords::table
        .filter(crate::schema::admin_user_passwords::admin_user_id.eq_any(ids))
        .select(Password::as_select())
        .load_at_most_one(connection)
        .await
}

fn holding(
    hash_read: &str,
) -> diesel::dsl::Eq<crate::schema::admin_user_passwords::password_hash, PasswordHash<'_>> {
    crate::schema::admin_user_passwords::password_hash.eq(PasswordHash(hash_read))
}

pub async fn rehash(
    connection: &mut crate::WriteConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    rehashed: &password::Rehashed,
) -> Result<(), crate::Error> {
    let password = crate::schema::admin_user_passwords::table
        .find(admin_user_id)
        .filter(holding(rehashed.replaces()));
    diesel::update(password)
        .set(
            crate::schema::admin_user_passwords::password_hash
                .eq(PasswordHash::from(rehashed.hash())),
        )
        .execute_one(connection)
        .await
}

pub async fn choose(
    connection: &mut crate::WriteConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    hash_read: &StoredHash,
    password_hash: &password::Hash,
) -> Result<(), crate::Error> {
    assert!(hash_read.as_str() != password_hash.as_str(), "a chosen hash is the hash it read");
    let now = connection.now();
    let set_earlier = crate::schema::admin_user_passwords::table
        .find(admin_user_id)
        .filter(holding(hash_read.as_str()))
        .filter(crate::schema::admin_user_passwords::set_at.lt(now));
    diesel::update(set_earlier)
        .set((
            crate::schema::admin_user_passwords::source.eq(Source::Chosen),
            crate::schema::admin_user_passwords::password_hash
                .eq(PasswordHash::from(password_hash)),
            crate::schema::admin_user_passwords::set_at.eq(now),
        ))
        .execute_one(connection)
        .await
}
