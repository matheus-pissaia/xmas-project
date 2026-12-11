use crate::Run as _;
use diesel::expression::SelectableHelper as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;

pub const CODE_LIFETIME: time::Duration = time::Duration::minutes(10);

pub const CODE_ATTEMPTS_MAX: i16 = 5;

pub const SESSION_LIFETIME: time::Duration = time::Duration::days(30);

pub const TOKEN_HASH_BYTES: usize = 32;

pub type CodeClass = seal::Sensitive;

pub async fn create_code(
    connection: &mut crate::WriteConnection<'_>,
    email: &crate::types::NonEmptyText,
    ip: &crate::types::NonEmptyText,
    code: &seal::Ciphertext<CodeClass>,
) -> Result<crate::types::Uuidv7, crate::Error> {
    let now = connection.now();
    let id = crate::types::Uuidv7::new(now);
    let insert = diesel::insert_into(crate::schema::login_codes::table).values((
        crate::schema::login_codes::id.eq(id),
        crate::schema::login_codes::email.eq(email),
        crate::schema::login_codes::ip.eq(ip),
        crate::schema::login_codes::code.eq(crate::types::SealedBytea::from(code)),
        crate::schema::login_codes::created_at.eq(now),
        crate::schema::login_codes::expires_at.eq(now.get() + CODE_LIFETIME),
        crate::schema::login_codes::attempts.eq(crate::types::NonNegativeSmallint::try_from(0_i16)
            .unwrap_or_else(|_| unreachable!("zero is not negative"))),
    ));
    insert.execute_one(connection).await?;
    Ok(id)
}

pub async fn count_codes_since_by_email(
    connection: &mut crate::ReadConnection<'_>,
    email: &crate::types::NonEmptyText,
    since: time::OffsetDateTime,
) -> Result<u64, crate::Error> {
    let counted = crate::schema::login_codes::table
        .filter(crate::schema::login_codes::email.eq(email))
        .filter(crate::schema::login_codes::created_at.ge(since))
        .count();
    let counted: i64 = counted.load_one(connection).await?;
    Ok(u64::try_from(counted).unwrap_or_else(|_| unreachable!("{counted}")))
}

pub async fn count_codes_since_by_ip(
    connection: &mut crate::ReadConnection<'_>,
    ip: &crate::types::NonEmptyText,
    since: time::OffsetDateTime,
) -> Result<u64, crate::Error> {
    let counted = crate::schema::login_codes::table
        .filter(crate::schema::login_codes::ip.eq(ip))
        .filter(crate::schema::login_codes::created_at.ge(since))
        .count();
    let counted: i64 = counted.load_one(connection).await?;
    Ok(u64::try_from(counted).unwrap_or_else(|_| unreachable!("{counted}")))
}

#[derive(
    Debug, Clone, PartialEq, diesel::deserialize::Queryable, diesel::expression::Selectable,
)]
#[diesel(table_name = crate::schema::login_codes, check_for_backend(diesel::pg::Pg))]
pub struct Code {
    pub id: crate::types::Uuidv7,
    pub email: crate::types::NonEmptyText,
    pub code: crate::types::SealedBytea<CodeClass>,
    pub attempts: crate::types::NonNegativeSmallint,
    pub created_at: time::OffsetDateTime,
    pub expires_at: time::OffsetDateTime,
    pub used_at: Option<time::OffsetDateTime>,
}

pub async fn find_code_by_id(
    connection: &mut crate::ReadConnection<'_>,
    id: crate::types::Uuidv7,
) -> Result<Option<Code>, crate::Error> {
    let find = crate::schema::login_codes::table
        .filter(crate::schema::login_codes::id.eq(id))
        .select(Code::as_select());
    let found: Option<Code> = find.load_at_most_one(connection).await?;
    if let Some(code) = &found {
        assert_eq!(code.id, id);
    }
    Ok(found)
}

pub async fn take_attempt(
    connection: &mut crate::WriteConnection<'_>,
    email: &crate::types::NonEmptyText,
) -> Result<Option<Code>, crate::Error> {
    let now = connection.now();
    let attempts_max = crate::types::NonNegativeSmallint::try_from(CODE_ATTEMPTS_MAX)
        .unwrap_or_else(|_| unreachable!("{CODE_ATTEMPTS_MAX}"));
    let newest_live = crate::schema::login_codes::table
        .filter(crate::schema::login_codes::email.eq(email))
        .filter(crate::schema::login_codes::used_at.is_null())
        .filter(crate::schema::login_codes::expires_at.gt(now))
        .filter(crate::schema::login_codes::attempts.lt(attempts_max))
        .order(crate::schema::login_codes::created_at.desc())
        .select(Code::as_select())
        .limit(1);
    let newest: Option<Code> = newest_live.load_at_most_one(connection).await?;
    let Some(Code { id, attempts, .. }) = newest else {
        return Ok(None);
    };
    let next = crate::types::NonNegativeSmallint::try_from(*attempts + 1)
        .unwrap_or_else(|_| unreachable!("{}", *attempts));
    let one_more = crate::schema::login_codes::table
        .filter(crate::schema::login_codes::id.eq(id))
        .filter(crate::schema::login_codes::attempts.eq(attempts))
        .filter(crate::schema::login_codes::used_at.is_null())
        .filter(crate::schema::login_codes::expires_at.gt(now));
    let update = diesel::update(one_more).set(crate::schema::login_codes::attempts.eq(next));
    let taken: Option<Code> =
        update.returning(Code::as_returning()).get_at_most_one(connection).await?;
    if let Some(code) = &taken {
        assert_eq!(code.id, id);
        assert_eq!(*code.attempts, *next);
        assert_eq!(code.email, *email);
        assert!(code.used_at.is_none());
    }
    Ok(taken)
}

pub async fn use_code(
    connection: &mut crate::WriteConnection<'_>,
    id: crate::types::Uuidv7,
) -> Result<bool, crate::Error> {
    let now = connection.now();
    let unused = crate::schema::login_codes::table
        .filter(crate::schema::login_codes::id.eq(id))
        .filter(crate::schema::login_codes::used_at.is_null())
        .filter(crate::schema::login_codes::expires_at.gt(now));
    let update = diesel::update(unused).set(crate::schema::login_codes::used_at.eq(now));
    update.execute_at_most_one(connection).await
}

pub async fn create_session(
    connection: &mut crate::WriteConnection<'_>,
    email: &crate::types::NonEmptyText,
    token_hash: &[u8; TOKEN_HASH_BYTES],
) -> Result<(), crate::Error> {
    let now = connection.now();
    let insert = diesel::insert_into(crate::schema::login_sessions::table).values((
        crate::schema::login_sessions::id.eq(crate::types::Uuidv7::new(now)),
        crate::schema::login_sessions::token_hash.eq(token_hash.to_vec()),
        crate::schema::login_sessions::email.eq(email),
        crate::schema::login_sessions::created_at.eq(now),
        crate::schema::login_sessions::expires_at.eq(now.get() + SESSION_LIFETIME),
    ));
    insert.execute_one(connection).await
}

pub async fn find_session_email(
    connection: &mut crate::ReadConnection<'_>,
    token_hash: &[u8; TOKEN_HASH_BYTES],
) -> Result<Option<crate::types::NonEmptyText>, crate::Error> {
    let now = connection.now();
    let find = crate::schema::login_sessions::table
        .filter(crate::schema::login_sessions::token_hash.eq(token_hash.to_vec()))
        .filter(crate::schema::login_sessions::expires_at.gt(now))
        .select(crate::schema::login_sessions::email);
    find.load_at_most_one(connection).await
}

pub async fn delete_session(
    connection: &mut crate::WriteConnection<'_>,
    token_hash: [u8; TOKEN_HASH_BYTES],
) -> Result<bool, crate::Error> {
    let session = crate::schema::login_sessions::table
        .filter(crate::schema::login_sessions::token_hash.eq(token_hash.to_vec()));
    diesel::delete(session).execute_at_most_one(connection).await
}

pub async fn delete_codes_created_before(
    connection: &mut crate::WriteConnection<'_>,
    before: time::OffsetDateTime,
    batch: std::num::NonZeroU16,
) -> Result<usize, crate::Error> {
    let old_codes = diesel::alias!(crate::schema::login_codes as old_codes);
    let created_at = old_codes.field(crate::schema::login_codes::created_at);
    let oldest = old_codes
        .select(old_codes.field(crate::schema::login_codes::id))
        .filter(created_at.lt(before))
        .order(created_at)
        .limit(i64::from(batch.get()));
    let old =
        crate::schema::login_codes::table.filter(crate::schema::login_codes::id.eq_any(oldest));
    diesel::delete(old).execute_at_most(connection, usize::from(batch.get())).await
}

pub async fn delete_sessions_expired_before(
    connection: &mut crate::WriteConnection<'_>,
    before: time::OffsetDateTime,
    batch: std::num::NonZeroU16,
) -> Result<usize, crate::Error> {
    let old_sessions = diesel::alias!(crate::schema::login_sessions as old_sessions);
    let expires_at = old_sessions.field(crate::schema::login_sessions::expires_at);
    let oldest = old_sessions
        .select(old_sessions.field(crate::schema::login_sessions::id))
        .filter(expires_at.lt(before))
        .order(expires_at)
        .limit(i64::from(batch.get()));
    let expired = crate::schema::login_sessions::table
        .filter(crate::schema::login_sessions::id.eq_any(oldest));
    diesel::delete(expired).execute_at_most(connection, usize::from(batch.get())).await
}
