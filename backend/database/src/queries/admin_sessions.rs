use crate::Run as _;
use diesel::expression::SelectableHelper as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;
use sha2::Digest as _;
use std::io::Write as _;

pub const IDLE_MAX: std::time::Duration = std::time::Duration::from_mins(30);

pub const LAST_SEEN_STEP: std::time::Duration = std::time::Duration::from_mins(1);

const _: () = assert!(LAST_SEEN_STEP.as_micros() * 10 <= IDLE_MAX.as_micros());

pub const LIFE_MAX: std::time::Duration = std::time::Duration::from_hours(8);

pub const TOKEN_BYTES: usize = 32;

pub const DIGEST_BYTES: usize = 32;

const _: () = assert!(size_of::<sha2::digest::Output<sha2::Sha256>>() == DIGEST_BYTES);

#[derive(diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::Sha256)]
pub struct TokenDigest([u8; DIGEST_BYTES]);

impl std::fmt::Debug for TokenDigest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TokenDigest(..)")
    }
}

impl TokenDigest {
    #[must_use]
    pub fn digest(token: &[u8; TOKEN_BYTES]) -> Self {
        Self(sha2::Sha256::digest(token).into())
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::Sha256, diesel::pg::Pg> for TokenDigest {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Timeout {
    Idle,
    Expired,
}

impl From<Timeout> for End {
    fn from(timeout: Timeout) -> Self {
        match timeout {
            Timeout::Idle => Self::Idle,
            Timeout::Expired => Self::Expired,
        }
    }
}

#[derive(Clone, Copy, diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::admin_sessions, check_for_backend(diesel::pg::Pg))]
struct Row {
    id: crate::types::AdminSessionId,
    admin_user_id: crate::types::AdminUserId,
    created_at: time::OffsetDateTime,
    last_seen_at: time::OffsetDateTime,
}

#[derive(Debug)]
pub struct Session {
    id: crate::types::AdminSessionId,
    admin_user_id: crate::types::AdminUserId,
    created_at: time::OffsetDateTime,
    last_seen_at: time::OffsetDateTime,
}

impl Session {
    fn from_row(row: Row) -> Result<Self, crate::Error> {
        let Row { id, admin_user_id, created_at, last_seen_at } = row;
        if last_seen_at < created_at || last_seen_at >= created_at + LIFE_MAX {
            let message = format!(
                "session {} was last seen at {last_seen_at}, outside [{created_at}, {})",
                *id,
                created_at + LIFE_MAX,
            );
            return Err(crate::Error::Query(diesel::result::Error::DeserializationError(
                message.into(),
            )));
        }
        Ok(Self { id, admin_user_id, created_at, last_seen_at })
    }

    #[must_use]
    pub const fn id(&self) -> crate::types::AdminSessionId {
        self.id
    }

    #[must_use]
    pub const fn admin_user_id(&self) -> crate::types::AdminUserId {
        self.admin_user_id
    }

    #[must_use]
    pub const fn created_at(&self) -> time::OffsetDateTime {
        self.created_at
    }

    #[must_use]
    pub const fn last_seen_at(&self) -> time::OffsetDateTime {
        self.last_seen_at
    }

    #[must_use]
    pub fn timed_out(&self, now: crate::TransactionAt) -> Option<Timeout> {
        let now = now.get();
        if now >= self.created_at + LIFE_MAX {
            Some(Timeout::Expired)
        } else if now >= self.last_seen_at + IDLE_MAX {
            Some(Timeout::Idle)
        } else {
            None
        }
    }

    #[must_use]
    pub fn last_seen_due(&self, now: crate::TransactionAt) -> bool {
        now.get() >= self.last_seen_at + LAST_SEEN_STEP
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::AdminSessionEnd)]
pub enum End {
    SignedOut,
    Replaced,
    Idle,
    Expired,
    Deactivated,
    PasskeysRemoved,
}

impl diesel::serialize::ToSql<crate::schema::sql_types::AdminSessionEnd, diesel::pg::Pg> for End {
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        let label = match self {
            Self::SignedOut => "signed_out",
            Self::Replaced => "replaced",
            Self::Idle => "idle",
            Self::Expired => "expired",
            Self::Deactivated => "deactivated",
            Self::PasskeysRemoved => "passkeys_removed",
        };
        out.write_all(label.as_bytes())?;
        Ok(diesel::serialize::IsNull::No)
    }
}

pub async fn create(
    connection: &mut crate::WriteConnection<'_>,
    sign_in: crate::queries::admin_user_auth_attempts::RecordedSignIn,
    token: &TokenDigest,
) -> Result<crate::types::AdminSessionId, crate::Error> {
    let now = connection.now();
    assert_eq!(sign_in.at(), now, "a session is made in the transaction of its sign-in attempt");
    diesel::insert_into(crate::schema::admin_sessions::table)
        .values((
            crate::schema::admin_sessions::admin_user_id.eq(sign_in.admin_user_id()),
            crate::schema::admin_sessions::sign_in_attempt_id.eq(sign_in.attempt_id()),
            crate::schema::admin_sessions::token_sha256.eq(token),
            crate::schema::admin_sessions::created_at.eq(now),
            crate::schema::admin_sessions::last_seen_at.eq(now),
        ))
        .returning(crate::schema::admin_sessions::id)
        .get_one(connection)
        .await
}

pub async fn find_by_token(
    connection: &mut crate::ReadConnection<'_>,
    token: &TokenDigest,
) -> Result<Option<Session>, crate::Error> {
    let row = crate::schema::admin_sessions::table
        .filter(crate::schema::admin_sessions::token_sha256.eq(token))
        .select(Row::as_select())
        .load_at_most_one(connection)
        .await?;
    row.map(Session::from_row).transpose()
}

fn open() -> diesel::dsl::IsNull<crate::schema::admin_sessions::ended_at> {
    crate::schema::admin_sessions::ended_at.is_null()
}

pub async fn touch(
    connection: &mut crate::WriteConnection<'_>,
    id: crate::types::AdminSessionId,
) -> Result<(), crate::Error> {
    let now = connection.now();
    let session = crate::schema::admin_sessions::table
        .find(id)
        .filter(open())
        .filter(crate::schema::admin_sessions::last_seen_at.le(now))
        .filter(crate::schema::admin_sessions::last_seen_at.gt(now.get() - IDLE_MAX))
        .filter(crate::schema::admin_sessions::created_at.gt(now.get() - LIFE_MAX));
    diesel::update(session)
        .set(crate::schema::admin_sessions::last_seen_at.eq(now))
        .execute_one(connection)
        .await
}

pub async fn end(
    connection: &mut crate::WriteConnection<'_>,
    id: crate::types::AdminSessionId,
    end: End,
) -> Result<(), crate::Error> {
    let now = connection.now();
    diesel::update(crate::schema::admin_sessions::table.find(id).filter(open()))
        .set((
            crate::schema::admin_sessions::token_sha256.eq(None::<TokenDigest>),
            crate::schema::admin_sessions::ended_at.eq(now),
            crate::schema::admin_sessions::ended_by.eq(end),
        ))
        .execute_one(connection)
        .await
}

pub async fn end_of(
    connection: &mut crate::WriteConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    end: End,
) -> Result<(), crate::Error> {
    let theirs = crate::schema::admin_sessions::admin_user_id.eq(admin_user_id);
    let session = crate::schema::admin_sessions::table.filter(theirs).filter(open());
    let Some(row) = session.select(Row::as_select()).load_at_most_one(connection).await? else {
        return Ok(());
    };
    let session = Session::from_row(row)?;
    let end = session.timed_out(connection.now()).map_or(end, End::from);
    self::end(connection, session.id(), end).await
}
