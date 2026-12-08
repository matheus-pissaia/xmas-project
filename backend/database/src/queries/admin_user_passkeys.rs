use crate::Run as _;
use diesel::expression::SelectableHelper as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::expression_methods::NullableExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;

pub const LIVE_MAX: u16 = 10;

pub const NAME_CHARACTERS_MAX: usize = 64;

#[derive(
    Debug, Clone, PartialEq, Eq, diesel::expression::AsExpression, diesel::deserialize::FromSqlRow,
)]
#[diesel(sql_type = crate::schema::sql_types::AdminPasskeyName)]
pub struct Name(String);

impl std::ops::Deref for Name {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAName {
    Empty,
    HasNul,
    TooLong(usize),
}

impl std::fmt::Display for NotAName {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => formatter.write_str("a passkey's name is not empty"),
            Self::HasNul => formatter.write_str("a passkey's name holds no NUL character"),
            Self::TooLong(characters) => write!(
                formatter,
                "a passkey's name is at most {NAME_CHARACTERS_MAX} characters, where {characters} \
                 were given"
            ),
        }
    }
}

impl std::error::Error for NotAName {}

impl TryFrom<String> for Name {
    type Error = NotAName;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        if text.is_empty() {
            return Err(NotAName::Empty);
        }
        if text.contains('\0') {
            return Err(NotAName::HasNul);
        }
        let characters = text.chars().count();
        if characters > NAME_CHARACTERS_MAX {
            return Err(NotAName::TooLong(characters));
        }
        Ok(Self(text))
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::AdminPasskeyName, diesel::pg::Pg> for Name {
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        diesel::serialize::ToSql::<diesel::sql_types::Text, diesel::pg::Pg>::to_sql(
            self.0.as_str(),
            &mut out.reborrow(),
        )
    }
}

impl diesel::deserialize::FromSql<crate::schema::sql_types::AdminPasskeyName, diesel::pg::Pg>
    for Name
{
    fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        let text: String =
            diesel::deserialize::FromSql::<diesel::sql_types::Text, diesel::pg::Pg>::from_sql(
                bytes,
            )?;
        Self::try_from(text).map_err(|error| format!("an admin_passkey_name: {error}").into())
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, diesel::expression::AsExpression, diesel::deserialize::FromSqlRow,
)]
#[diesel(sql_type = crate::schema::sql_types::WebauthnCredentialId)]
struct StoredCredentialId(webauthn::CredentialId);

impl diesel::serialize::ToSql<crate::schema::sql_types::WebauthnCredentialId, diesel::pg::Pg>
    for StoredCredentialId
{
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        diesel::serialize::ToSql::<diesel::sql_types::Binary, diesel::pg::Pg>::to_sql(
            self.0.expose(),
            &mut out.reborrow(),
        )
    }
}

impl diesel::deserialize::FromSql<crate::schema::sql_types::WebauthnCredentialId, diesel::pg::Pg>
    for StoredCredentialId
{
    fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        let bytes: Vec<u8> = diesel::deserialize::FromSql::<
            diesel::sql_types::Binary,
            diesel::pg::Pg,
        >::from_sql(bytes)?;
        let id = webauthn::CredentialId::from_bytes(&bytes)
            .map_err(|error| format!("a webauthn_credential_id: {error}"))?;
        Ok(Self(id))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::WebauthnPublicKey)]
struct StoredPublicKey(Box<[u8]>);

impl diesel::serialize::ToSql<crate::schema::sql_types::WebauthnPublicKey, diesel::pg::Pg>
    for StoredPublicKey
{
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        diesel::serialize::ToSql::<diesel::sql_types::Binary, diesel::pg::Pg>::to_sql(
            &*self.0,
            &mut out.reborrow(),
        )
    }
}

#[derive(diesel::deserialize::FromSqlRow)]
#[diesel(sql_type = crate::schema::sql_types::WebauthnPublicKey)]
struct ReadPublicKey(webauthn::PublicKey);

impl diesel::deserialize::FromSql<crate::schema::sql_types::WebauthnPublicKey, diesel::pg::Pg>
    for ReadPublicKey
{
    fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        let bytes: Vec<u8> = diesel::deserialize::FromSql::<
            diesel::sql_types::Binary,
            diesel::pg::Pg,
        >::from_sql(bytes)?;
        let key = webauthn::PublicKey::from_cose(&bytes)
            .map_err(|error| format!("a webauthn_public_key: {error}"))?;
        Ok(Self(key))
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
#[diesel(sql_type = crate::schema::sql_types::WebauthnCounter)]
struct StoredCounter(webauthn::Counter);

impl diesel::deserialize::FromSql<crate::schema::sql_types::WebauthnCounter, diesel::pg::Pg>
    for StoredCounter
{
    fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        let counter: i64 =
            diesel::deserialize::FromSql::<diesel::sql_types::BigInt, diesel::pg::Pg>::from_sql(
                bytes,
            )?;
        let counter =
            u32::try_from(counter).map_err(|_| format!("a webauthn_counter: {counter}"))?;
        Ok(Self(webauthn::Counter::from(counter)))
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::WebauthnCounter, diesel::pg::Pg>
    for StoredCounter
{
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        let counter = i64::from(u32::from(self.0));
        diesel::serialize::ToSql::<diesel::sql_types::BigInt, diesel::pg::Pg>::to_sql(
            &counter,
            &mut out.reborrow(),
        )
    }
}

#[derive(diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::admin_user_passkeys, check_for_backend(diesel::pg::Pg))]
struct LiveRow {
    id: crate::types::AdminPasskeyId,
    name: Name,
    #[diesel(
        select_expression = crate::schema::admin_user_passkeys::credential_id.assume_not_null(),
        select_expression_type =
            diesel::dsl::AssumeNotNull<crate::schema::admin_user_passkeys::credential_id>,
    )]
    credential_id: StoredCredentialId,
    added_at: time::OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passkey {
    pub id: crate::types::AdminPasskeyId,
    pub name: Name,
    pub credential_id: webauthn::CredentialId,
    pub added_at: time::OffsetDateTime,
}

fn live() -> diesel::dsl::IsNull<crate::schema::admin_user_passkeys::removed_at> {
    crate::schema::admin_user_passkeys::removed_at.is_null()
}

pub async fn list_live(
    connection: &mut crate::ReadConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
) -> Result<Vec<Passkey>, crate::Error> {
    let rows: Vec<LiveRow> = crate::schema::admin_user_passkeys::table
        .filter(crate::schema::admin_user_passkeys::admin_user_id.eq(admin_user_id))
        .filter(live())
        .select(LiveRow::as_select())
        .order(crate::schema::admin_user_passkeys::id)
        .load_at_most(connection, LIVE_MAX)
        .await?;
    let live: Vec<Passkey> = rows
        .into_iter()
        .map(|LiveRow { id, name, credential_id: StoredCredentialId(credential_id), added_at }| {
            Passkey { id, name, credential_id, added_at }
        })
        .collect();
    for pair in live.windows(2) {
        assert!(*pair[0].id < *pair[1].id, "{} {}", *pair[0].id, *pair[1].id);
        assert_ne!(pair[0].name, pair[1].name, "a live passkey's name is its admin's alone");
    }
    Ok(live)
}

pub async fn find_live(
    connection: &mut crate::ReadConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    name: &Name,
) -> Result<Option<crate::types::AdminPasskeyId>, crate::Error> {
    crate::schema::admin_user_passkeys::table
        .filter(crate::schema::admin_user_passkeys::admin_user_id.eq(admin_user_id))
        .filter(crate::schema::admin_user_passkeys::name.eq(name.clone()))
        .filter(live())
        .select(crate::schema::admin_user_passkeys::id)
        .load_at_most_one(connection)
        .await
}

pub async fn find_live_by_credential(
    connection: &mut crate::ReadConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    credential_id: &webauthn::CredentialId,
) -> Result<Option<crate::types::AdminPasskeyId>, crate::Error> {
    let stored = StoredCredentialId(credential_id.clone());
    crate::schema::admin_user_passkeys::table
        .filter(crate::schema::admin_user_passkeys::admin_user_id.eq(admin_user_id))
        .filter(crate::schema::admin_user_passkeys::credential_id.eq(stored))
        .filter(live())
        .select(crate::schema::admin_user_passkeys::id)
        .load_at_most_one(connection)
        .await
}

pub async fn any_live_of_found(
    connection: &mut crate::ReadConnection<'_>,
    found: Option<crate::types::AdminUserId>,
) -> Result<bool, crate::Error> {
    let ids: Vec<crate::types::AdminUserId> = found.into_iter().collect();
    let live = crate::schema::admin_user_passkeys::table
        .filter(crate::schema::admin_user_passkeys::admin_user_id.eq_any(ids))
        .filter(live());
    diesel::select(diesel::dsl::exists(live)).load_one(connection).await
}

#[derive(diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::admin_user_passkeys, check_for_backend(diesel::pg::Pg))]
struct AssertedRow {
    id: crate::types::AdminPasskeyId,
    admin_user_id: crate::types::AdminUserId,
    #[diesel(
        select_expression = crate::schema::admin_user_passkeys::public_key.assume_not_null(),
        select_expression_type =
            diesel::dsl::AssumeNotNull<crate::schema::admin_user_passkeys::public_key>,
    )]
    public_key: ReadPublicKey,
    counter: StoredCounter,
}

pub struct ForAssertion {
    pub id: crate::types::AdminPasskeyId,
    pub admin_user_id: crate::types::AdminUserId,
    pub public_key: webauthn::PublicKey,
    pub counter: webauthn::Counter,
}

pub async fn find_for_assertion(
    connection: &mut crate::ReadConnection<'_>,
    credential_id: &webauthn::CredentialId,
) -> Result<Option<ForAssertion>, crate::Error> {
    let stored = StoredCredentialId(credential_id.clone());
    let row: Option<AssertedRow> = crate::schema::admin_user_passkeys::table
        .filter(crate::schema::admin_user_passkeys::credential_id.eq(stored))
        .filter(live())
        .select(AssertedRow::as_select())
        .load_at_most_one(connection)
        .await?;
    Ok(row.map(
        |AssertedRow {
             id,
             admin_user_id,
             public_key: ReadPublicKey(public_key),
             counter: StoredCounter(counter),
         }| { ForAssertion { id, admin_user_id, public_key, counter } },
    ))
}

pub async fn advance(
    connection: &mut crate::WriteConnection<'_>,
    id: crate::types::AdminPasskeyId,
    counter: std::num::NonZeroU32,
) -> Result<(), crate::Error> {
    let counter_now = StoredCounter(webauthn::Counter::At(counter));
    diesel::update(
        crate::schema::admin_user_passkeys::table
            .find(id)
            .filter(live())
            .filter(crate::schema::admin_user_passkeys::counter.lt(counter_now)),
    )
    .set(crate::schema::admin_user_passkeys::counter.eq(counter_now))
    .execute_one(connection)
    .await
}

pub async fn credential_taken(
    connection: &mut crate::ReadConnection<'_>,
    credential_id: &webauthn::CredentialId,
) -> Result<bool, crate::Error> {
    let stored = StoredCredentialId(credential_id.clone());
    let taken = crate::schema::admin_user_passkeys::table
        .filter(crate::schema::admin_user_passkeys::credential_id.eq(stored));
    diesel::select(diesel::dsl::exists(taken)).load_one(connection).await
}

pub async fn add(
    connection: &mut crate::WriteConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    name: &Name,
    credential: &webauthn::Credential,
    added_by: crate::types::AdminAuthAttemptId,
) -> Result<crate::types::AdminPasskeyId, crate::Error> {
    let webauthn::Credential { id, public_key, counter } = credential;
    let now = connection.now();
    diesel::insert_into(crate::schema::admin_user_passkeys::table)
        .values((
            crate::schema::admin_user_passkeys::admin_user_id.eq(admin_user_id),
            crate::schema::admin_user_passkeys::name.eq(name.clone()),
            crate::schema::admin_user_passkeys::credential_id.eq(StoredCredentialId(id.clone())),
            crate::schema::admin_user_passkeys::public_key
                .eq(StoredPublicKey(public_key.cose().into())),
            crate::schema::admin_user_passkeys::counter.eq(StoredCounter(*counter)),
            crate::schema::admin_user_passkeys::added_at.eq(now),
            crate::schema::admin_user_passkeys::added_by_attempt_id.eq(added_by),
        ))
        .returning(crate::schema::admin_user_passkeys::id)
        .get_one(connection)
        .await
}

pub async fn remove(
    connection: &mut crate::WriteConnection<'_>,
    id: crate::types::AdminPasskeyId,
    removed_by: crate::types::AdminAuthAttemptId,
) -> Result<(), crate::Error> {
    let now = connection.now();
    diesel::update(crate::schema::admin_user_passkeys::table.find(id).filter(live()))
        .set((
            crate::schema::admin_user_passkeys::credential_id.eq(None::<StoredCredentialId>),
            crate::schema::admin_user_passkeys::public_key.eq(None::<StoredPublicKey>),
            crate::schema::admin_user_passkeys::removed_at.eq(now),
            crate::schema::admin_user_passkeys::removed_by_attempt_id.eq(removed_by),
        ))
        .execute_one(connection)
        .await
}

pub async fn remove_on_host(
    connection: &mut crate::WriteConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    host: &crate::queries::admin_users::Host,
) -> Result<usize, crate::Error> {
    let now = connection.now();
    diesel::update(
        crate::schema::admin_user_passkeys::table
            .filter(crate::schema::admin_user_passkeys::admin_user_id.eq(admin_user_id))
            .filter(live()),
    )
    .set((
        crate::schema::admin_user_passkeys::credential_id.eq(None::<StoredCredentialId>),
        crate::schema::admin_user_passkeys::public_key.eq(None::<StoredPublicKey>),
        crate::schema::admin_user_passkeys::removed_at.eq(now),
        crate::schema::admin_user_passkeys::removed_on_host.eq(host),
    ))
    .execute_at_most(connection, usize::from(LIVE_MAX))
    .await
}
