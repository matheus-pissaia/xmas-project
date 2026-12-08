use crate::Run as _;
use diesel::expression::SelectableHelper as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;

pub type EmailClass = seal::Sensitive;

pub type EmailBlindIndex = blind_index::AdminEmailLowerBlindIndex;

pub const EMAIL_BYTES_MIN: usize = 3;

pub const EMAIL_BYTES_MAX: usize = 254;

const _: () = assert!(EMAIL_BYTES_MAX <= totp::ACCOUNT_BYTES_MAX);
const _: () = assert!(seal::OVERHEAD_BYTES + EMAIL_BYTES_MIN == 33);
const _: () = assert!(seal::OVERHEAD_BYTES + EMAIL_BYTES_MAX == 284);

#[derive(Clone, PartialEq, Eq)]
pub struct Email(zeroize::Zeroizing<String>);

impl zeroize::ZeroizeOnDrop for Email {}

const fn wipes<T: zeroize::ZeroizeOnDrop>(_: &T) {}
const _: fn(&Email) = |email| wipes(&email.0);

impl std::fmt::Debug for Email {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Email(..)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailError {
    TooLong,
    NotOneAt,
    EmptyPart,
    NotPrintableAscii,
}

impl std::fmt::Display for EmailError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLong => write!(formatter, "an email is at most {EMAIL_BYTES_MAX} bytes"),
            Self::NotOneAt => formatter.write_str("an email has one @"),
            Self::EmptyPart => formatter.write_str("an email has something on each side of its @"),
            Self::NotPrintableAscii => {
                formatter.write_str("an email is of printable ASCII, with no space")
            },
        }
    }
}

impl std::error::Error for EmailError {}

impl Email {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn as_totp_account(&self) -> totp::Account<'_> {
        totp::Account::new(&self.0)
            .unwrap_or_else(|_| unreachable!("an email is non-empty and fits ACCOUNT_BYTES_MAX"))
    }

    #[must_use]
    pub fn blind_index(&self, indexes: &blind_index::Indexes) -> EmailBlindIndex {
        EmailBlindIndex::generate(indexes, &self.0)
    }

    fn from_zeroizing(text: zeroize::Zeroizing<String>) -> Result<Self, EmailError> {
        if text.len() > EMAIL_BYTES_MAX {
            return Err(EmailError::TooLong);
        }
        if !text.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(EmailError::NotPrintableAscii);
        }
        let Some((local, domain)) = text.split_once('@') else {
            return Err(EmailError::NotOneAt);
        };
        if domain.contains('@') {
            return Err(EmailError::NotOneAt);
        }
        if local.is_empty() || domain.is_empty() {
            return Err(EmailError::EmptyPart);
        }
        assert!(text.len() >= EMAIL_BYTES_MIN);
        assert!(text.len() <= EMAIL_BYTES_MAX);
        Ok(Self(text))
    }
}

impl TryFrom<String> for Email {
    type Error = EmailError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::from_zeroizing(zeroize::Zeroizing::new(text))
    }
}

pub struct SealedEmail {
    email: crate::types::SealedBytea<EmailClass>,
    email_blind_index: crate::types::BlindIndex<EmailBlindIndex>,
    tag: EmailBlindIndex,
}

impl SealedEmail {
    pub fn seal(
        cipher: &impl seal::Seal,
        indexes: &blind_index::Indexes,
        email: &Email,
    ) -> Result<Self, seal::SealError> {
        let sealed: seal::Ciphertext<EmailClass> = cipher.seal(email.as_str())?;
        let sealed = crate::types::SealedBytea::from(&sealed);
        assert!(sealed.len() >= seal::OVERHEAD_BYTES + EMAIL_BYTES_MIN);
        assert!(sealed.len() <= seal::OVERHEAD_BYTES + EMAIL_BYTES_MAX);
        let tag = email.blind_index(indexes);
        let email_blind_index = crate::types::BlindIndex::from(&tag);
        Ok(Self { email: sealed, email_blind_index, tag })
    }

    #[must_use]
    pub const fn blind_index(&self) -> &EmailBlindIndex {
        &self.tag
    }
}

#[derive(Debug)]
pub enum OpenEmailError {
    Open(seal::OpenError),
    NotAnEmail(EmailError),
    TagNotEmail,
}

pub const HOST_SIZE_MAX: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::Hostname)]
pub struct Host(String);

impl std::ops::Deref for Host {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::fmt::Display for Host {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostError {
    Empty,
    TooLong,
    NotOfAHostname,
}

impl std::fmt::Display for HostError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => formatter.write_str("a hostname is empty"),
            Self::TooLong => write!(formatter, "a hostname is at most {HOST_SIZE_MAX} bytes"),
            Self::NotOfAHostname => formatter.write_str(
                "a hostname is of letters, digits, '.' and '-', and starts with a letter or digit",
            ),
        }
    }
}

impl std::error::Error for HostError {}

impl TryFrom<String> for Host {
    type Error = HostError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let Some(&first) = text.as_bytes().first() else {
            return Err(HostError::Empty);
        };
        if text.len() > HOST_SIZE_MAX {
            return Err(HostError::TooLong);
        }
        let rest = text.bytes().all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte));
        if !first.is_ascii_alphanumeric() || !rest {
            return Err(HostError::NotOfAHostname);
        }
        Ok(Self(text))
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::Hostname, diesel::pg::Pg> for Host {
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

#[derive(
    Debug, Clone, PartialEq, diesel::deserialize::Queryable, diesel::expression::Selectable,
)]
#[diesel(table_name = crate::schema::admin_users, check_for_backend(diesel::pg::Pg))]
pub struct Created {
    pub id: crate::types::AdminUserId,
    pub public_id: crate::types::Uuidv7,
    pub created_at: time::OffsetDateTime,
}

#[derive(diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::admin_users, check_for_backend(diesel::pg::Pg))]
struct Made {
    id: crate::types::AdminUserId,
    public_id: crate::types::Uuidv7,
    created_at: time::OffsetDateTime,
}

pub async fn create(
    connection: &mut crate::WriteConnection<'_>,
    email: &SealedEmail,
    password_hash: &password::Hash,
    created_on_host: &Host,
) -> Result<Created, crate::Error> {
    let now = connection.now();
    let public_id = crate::types::Uuidv7::new(now);
    let insert = diesel::insert_into(crate::schema::admin_users::table).values((
        crate::schema::admin_users::public_id.eq(public_id),
        crate::schema::admin_users::created_at.eq(now),
        crate::schema::admin_users::email.eq(&email.email),
        crate::schema::admin_users::email_blind_index.eq(&email.email_blind_index),
        crate::schema::admin_users::created_on_host.eq(created_on_host),
    ));
    let made: Made = insert.returning(Made::as_returning()).get_one(connection).await?;
    let stored = Created { id: made.id, public_id: made.public_id, created_at: made.created_at };
    assert_eq!(stored, Created { id: made.id, public_id, created_at: now.get() });
    crate::queries::admin_user_passwords::issue_first(connection, made.id, password_hash).await?;
    Ok(stored)
}

pub async fn exists_by_email_blind_index(
    connection: &mut crate::ReadConnection<'_>,
    email_blind_index: &EmailBlindIndex,
) -> Result<bool, crate::Error> {
    let email_blind_index = crate::types::BlindIndex::from(email_blind_index);
    let find = crate::schema::admin_users::table
        .filter(crate::schema::admin_users::email_blind_index.eq(email_blind_index));
    diesel::select(diesel::dsl::exists(find)).load_one(connection).await
}

#[derive(Debug, Clone, diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::admin_users, check_for_backend(diesel::pg::Pg))]
struct Row {
    id: crate::types::AdminUserId,
    public_id: crate::types::Uuidv7,
    created_at: time::OffsetDateTime,
    #[diesel(embed)]
    email: StoredEmail,
    deactivated_at: Option<time::OffsetDateTime>,
}

#[derive(Debug, Clone, Copy, diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::admin_users, check_for_backend(diesel::pg::Pg))]
struct ActiveRow {
    id: crate::types::AdminUserId,
    public_id: crate::types::Uuidv7,
}

#[derive(Debug)]
pub struct Admin {
    pub id: crate::types::AdminUserId,
    pub public_id: crate::types::Uuidv7,
    pub created_at: time::OffsetDateTime,
    pub email: StoredEmail,
    pub password: crate::queries::admin_user_passwords::Password,
    pub deactivated_at: Option<time::OffsetDateTime>,
}

#[derive(Debug)]
pub struct ActiveAdmin {
    id: crate::types::AdminUserId,
    public_id: crate::types::Uuidv7,
    password: crate::queries::admin_user_passwords::Password,
}

impl ActiveAdmin {
    #[must_use]
    pub const fn id(&self) -> crate::types::AdminUserId {
        self.id
    }

    #[must_use]
    pub const fn public_id(&self) -> crate::types::Uuidv7 {
        self.public_id
    }

    #[must_use]
    pub const fn password(&self) -> &crate::queries::admin_user_passwords::Password {
        &self.password
    }

    #[must_use]
    pub fn into_password(self) -> crate::queries::admin_user_passwords::Password {
        self.password
    }
}

impl Admin {
    #[must_use]
    pub fn active(self) -> Option<ActiveAdmin> {
        let Self { id, public_id, created_at: _, email: _, password, deactivated_at } = self;
        deactivated_at.is_none().then_some(ActiveAdmin { id, public_id, password })
    }
}

fn with_its(row: Row, password: crate::queries::admin_user_passwords::Password) -> Admin {
    let Row { id, public_id, created_at, email, deactivated_at } = row;
    Admin { id, public_id, created_at, email, password, deactivated_at }
}

pub async fn find_by_email_blind_index(
    connection: &mut crate::ReadConnection<'_>,
    email_blind_index: &EmailBlindIndex,
) -> Result<Option<Admin>, crate::Error> {
    let email_blind_index = crate::types::BlindIndex::from(email_blind_index);
    let row = crate::schema::admin_users::table
        .filter(crate::schema::admin_users::email_blind_index.eq(email_blind_index))
        .select(Row::as_select())
        .load_at_most_one(connection)
        .await?;
    let id = row.as_ref().map(|row| row.id);
    let password = crate::queries::admin_user_passwords::find_any(connection, id).await?;
    match (row, password) {
        (None, None) => Ok(None),
        (Some(row), Some(password)) => Ok(Some(with_its(row, password))),
        (row, password) => unreachable!(
            "an admin has its password, and a password its admin: {} and {}",
            row.is_some(),
            password.is_some()
        ),
    }
}

pub async fn find(
    connection: &mut crate::ReadConnection<'_>,
    id: crate::types::AdminUserId,
) -> Result<Admin, crate::Error> {
    let row = crate::schema::admin_users::table.find(id).select(Row::as_select());
    let row = row.load_one(connection).await?;
    let password = crate::queries::admin_user_passwords::find(connection, row.id).await?;
    Ok(with_its(row, password))
}

pub async fn find_active(
    connection: &mut crate::ReadConnection<'_>,
    id: crate::types::AdminUserId,
) -> Result<ActiveAdmin, crate::Error> {
    let row = crate::schema::admin_users::table
        .find(id)
        .filter(active())
        .select(ActiveRow::as_select())
        .load_one(connection)
        .await?;
    let password = crate::queries::admin_user_passwords::find(connection, row.id).await?;
    let ActiveRow { id, public_id } = row;
    Ok(ActiveAdmin { id, public_id, password })
}

#[derive(
    Debug, Clone, PartialEq, diesel::deserialize::Queryable, diesel::expression::Selectable,
)]
#[diesel(table_name = crate::schema::admin_users, check_for_backend(diesel::pg::Pg))]
pub struct StoredEmail {
    pub email: crate::types::SealedBytea<EmailClass>,
    pub email_blind_index: crate::types::BlindIndex<EmailBlindIndex>,
}

impl StoredEmail {
    pub fn open(
        &self,
        cipher: &impl seal::Open,
        indexes: &blind_index::Indexes,
    ) -> Result<Email, OpenEmailError> {
        let opened: zeroize::Zeroizing<String> =
            zeroize::Zeroizing::new(cipher.open(&self.email).map_err(OpenEmailError::Open)?);
        let email = Email::from_zeroizing(opened).map_err(OpenEmailError::NotAnEmail)?;
        let expected = crate::types::BlindIndex::from(&email.blind_index(indexes));
        if expected != self.email_blind_index {
            return Err(OpenEmailError::TagNotEmail);
        }
        Ok(email)
    }
}

pub async fn email(
    connection: &mut crate::ReadConnection<'_>,
    id: crate::types::AdminUserId,
) -> Result<StoredEmail, crate::Error> {
    crate::schema::admin_users::table
        .find(id)
        .select(StoredEmail::as_select())
        .load_one(connection)
        .await
}

pub(crate) fn active() -> diesel::dsl::IsNull<crate::schema::admin_users::deactivated_at> {
    crate::schema::admin_users::deactivated_at.is_null()
}

pub async fn deactivate(
    connection: &mut crate::WriteConnection<'_>,
    id: crate::types::AdminUserId,
) -> Result<(), crate::Error> {
    let end = crate::queries::admin_sessions::End::Deactivated;
    crate::queries::admin_sessions::end_of(connection, id, end).await?;
    crate::queries::admin_passkey_challenges::delete_of(connection, id).await?;
    let now = connection.now();
    let admin = crate::schema::admin_users::table.find(id).filter(active());
    diesel::update(admin)
        .set(crate::schema::admin_users::deactivated_at.eq(now))
        .execute_one(connection)
        .await
}

pub async fn find_by_public_id(
    connection: &mut crate::ReadConnection<'_>,
    public_id: crate::types::Uuidv7,
) -> Result<Option<Admin>, crate::Error> {
    let row = crate::schema::admin_users::table
        .filter(crate::schema::admin_users::public_id.eq(public_id))
        .select(Row::as_select())
        .load_at_most_one(connection)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let password = crate::queries::admin_user_passwords::find(connection, row.id).await?;
    Ok(Some(with_its(row, password)))
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    diesel::deserialize::Queryable,
    diesel::expression::Selectable,
)]
#[diesel(table_name = crate::schema::admin_users, check_for_backend(diesel::pg::Pg))]
pub struct Named {
    pub id: crate::types::AdminUserId,
    pub public_id: crate::types::Uuidv7,
}

pub async fn public_ids(
    connection: &mut crate::ReadConnection<'_>,
    ids: &[crate::types::AdminUserId],
) -> Result<Vec<Named>, crate::Error> {
    let Ok(count) = u16::try_from(ids.len()) else {
        unreachable!("{}: a page names a bounded number of admins", ids.len());
    };
    for pair in ids.windows(2) {
        assert!(*pair[0] < *pair[1], "ids asked for in order, once each: {}", *pair[0]);
    }
    let found: Vec<Named> = crate::schema::admin_users::table
        .filter(crate::schema::admin_users::id.eq_any(ids.iter().copied()))
        .select(Named::as_select())
        .load_at_most(connection, count)
        .await?;
    for named in &found {
        assert!(ids.contains(&named.id), "{}: an admin asked for", *named.id);
    }
    assert_eq!(found.len(), ids.len(), "every admin asked for exists");
    Ok(found)
}
