use crate::Run as _;
use diesel::expression::IntoSql as _;
use diesel::expression::SelectableHelper as _;
use diesel::expression_methods::BoolExpressionMethods as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::expression_methods::NullableExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;
use std::io::Write as _;

pub const ADDRESS_SIZE_MAX: usize = 64;

pub const ERROR_SIZE_MAX: usize = 1024;

pub const PAYLOAD_SIZE_MAX: usize = 64 * 1024;

pub const POLICY_TRIES_MAX: u16 = 100;

pub const PAUSE_MIN: std::time::Duration = std::time::Duration::from_millis(1);

pub const PAUSE_MAX: std::time::Duration = std::time::Duration::from_hours(24);

pub const HANDLING_MAX: std::time::Duration = std::time::Duration::from_secs(10);

pub const CLAIM_FOR: std::time::Duration =
    std::time::Duration::from_secs(HANDLING_MAX.as_secs() + 120);

const _: () = assert!(
    CLAIM_FOR.as_micros()
        > HANDLING_MAX.as_micros() + database_runtime::ATTEMPTS_END_WITHIN.as_micros()
);

pub const ADDRESSES_MAX: usize = 64;

pub const EXPIRED_MAX: std::num::NonZeroU16 = std::num::NonZeroU16::new(64).unwrap();

pub const BURIED_MAX: std::num::NonZeroU16 = std::num::NonZeroU16::new(64).unwrap();

pub const RELEASED_MAX: std::num::NonZeroU16 = std::num::NonZeroU16::new(64).unwrap();

pub const CLAIMED_MAX: std::num::NonZeroU16 = std::num::NonZeroU16::new(64).unwrap();

pub const EXPIRED_KEPT_FOR: std::time::Duration = std::time::Duration::from_hours(24 * 7);

pub const PURGED_MAX: std::num::NonZeroU16 = std::num::NonZeroU16::new(128).unwrap();

const _: () = assert!(PURGED_MAX.get() >= EXPIRED_MAX.get() + CLAIMED_MAX.get());

#[expect(clippy::as_conversions, reason = "a u16 to a usize, which widens, as `From` isn't const")]
const _: () = assert!(CLAIMED_MAX.get() as usize >= ADDRESSES_MAX);

#[cfg(feature = "testing")]
pub const REVIVED_MAX: std::num::NonZeroU16 = std::num::NonZeroU16::new(1000).unwrap();

const TIME_TO_LIVE_MIN: std::time::Duration = std::time::Duration::from_secs(1);

const TIME_TO_LIVE_MAX: std::time::Duration = std::time::Duration::from_hours(24 * 7);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimeToLive(std::time::Duration);

impl TimeToLive {
    #[must_use]
    pub const fn new(duration: std::time::Duration) -> Self {
        assert!(duration.subsec_nanos() == 0, "a time to live is whole seconds");
        assert!(
            duration.as_secs() >= TIME_TO_LIVE_MIN.as_secs(),
            "a time to live of a second at least"
        );
        assert!(
            duration.as_secs() <= TIME_TO_LIVE_MAX.as_secs(),
            "a time to live of a week at most"
        );
        Self(duration)
    }

    #[must_use]
    pub const fn get(self) -> std::time::Duration {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Expiring(TimeToLive),
    Lasting,
}

impl Kind {
    const fn stored(self) -> StoredKind {
        match self {
            Self::Expiring(_) => StoredKind::Expiring,
            Self::Lasting => StoredKind::Lasting,
        }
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
#[diesel(sql_type = crate::schema::sql_types::OutboxKind)]
enum StoredKind {
    Expiring,
    Lasting,
}

impl StoredKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Expiring => "expiring",
            Self::Lasting => "lasting",
        }
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::OutboxKind, diesel::pg::Pg> for StoredKind {
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        out.write_all(self.label().as_bytes())?;
        Ok(diesel::serialize::IsNull::No)
    }
}

impl diesel::deserialize::FromSql<crate::schema::sql_types::OutboxKind, diesel::pg::Pg>
    for StoredKind
{
    fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        [Self::Expiring, Self::Lasting]
            .into_iter()
            .find(|kind| kind.label().as_bytes() == bytes.as_bytes())
            .ok_or_else(|| {
                let text = String::from_utf8_lossy(bytes.as_bytes());
                format!("an outbox_kind of {text:?}").into()
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    Expiring(time::OffsetDateTime),
    Lasting,
}

impl Expiry {
    fn from_columns(
        id: MessageId,
        kind: StoredKind,
        expires_at: Option<time::OffsetDateTime>,
    ) -> Self {
        match (kind, expires_at) {
            (StoredKind::Expiring, Some(at)) => Self::Expiring(at),
            (StoredKind::Lasting, None) => Self::Lasting,
            (StoredKind::Lasting, Some(at)) => {
                unreachable!("{id:?}: an expiry at {at} on a lasting message")
            },
            (StoredKind::Expiring, None) => {
                unreachable!("{id:?}: an expiring message with no expiry")
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    tries_max: i16,
    pause_first: std::time::Duration,
    pause_max: std::time::Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    TriesMax(u16),
    PartOfAMillisecond(std::time::Duration),
    PauseFirstTooShort(std::time::Duration),
    PauseMaxTooLong(std::time::Duration),
    PauseFirstPastMax { first: std::time::Duration, max: std::time::Duration },
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TriesMax(tries_max) => {
                write!(formatter, "{tries_max} tries, where a policy takes 1 to {POLICY_TRIES_MAX}")
            },
            Self::PartOfAMillisecond(pause) => {
                write!(formatter, "a pause of {pause:?}, which isn't whole milliseconds")
            },
            Self::PauseFirstTooShort(pause) => {
                write!(formatter, "a first pause of {pause:?}, short of the {PAUSE_MIN:?} at least")
            },
            Self::PauseMaxTooLong(pause) => {
                write!(formatter, "a longest pause of {pause:?}, past the {PAUSE_MAX:?} at most")
            },
            Self::PauseFirstPastMax { first, max } => {
                write!(formatter, "a first pause of {first:?}, past the longest of {max:?}")
            },
        }
    }
}

impl std::error::Error for PolicyError {}

impl Policy {
    pub const DEFAULT: Self = Self::new_or_panic(
        12,
        std::time::Duration::from_secs(1),
        std::time::Duration::from_mins(10),
    );

    #[must_use]
    pub const fn new_or_panic(
        tries_max: u16,
        pause_first: std::time::Duration,
        pause_max: std::time::Duration,
    ) -> Self {
        let made = Self::new(tries_max, pause_first, pause_max);
        assert!(made.is_ok(), "a retry policy within the outbox's bounds");
        match made {
            Ok(policy) => policy,
            Err(_) => unreachable!(),
        }
    }

    pub const fn new(
        tries_max: u16,
        pause_first: std::time::Duration,
        pause_max: std::time::Duration,
    ) -> Result<Self, PolicyError> {
        if tries_max == 0 || tries_max > POLICY_TRIES_MAX {
            return Err(PolicyError::TriesMax(tries_max));
        }
        if !whole_milliseconds(pause_first) {
            return Err(PolicyError::PartOfAMillisecond(pause_first));
        }
        if !whole_milliseconds(pause_max) {
            return Err(PolicyError::PartOfAMillisecond(pause_max));
        }
        if pause_first.as_nanos() < PAUSE_MIN.as_nanos() {
            return Err(PolicyError::PauseFirstTooShort(pause_first));
        }
        if pause_max.as_nanos() > PAUSE_MAX.as_nanos() {
            return Err(PolicyError::PauseMaxTooLong(pause_max));
        }
        if pause_first.as_nanos() > pause_max.as_nanos() {
            return Err(PolicyError::PauseFirstPastMax { first: pause_first, max: pause_max });
        }
        Ok(Self { tries_max: tries_max.cast_signed(), pause_first, pause_max })
    }

    #[must_use]
    pub const fn tries_max(self) -> u16 {
        self.tries_max.unsigned_abs()
    }

    #[must_use]
    pub const fn pause_first(self) -> std::time::Duration {
        self.pause_first
    }

    #[must_use]
    pub const fn pause_max(self) -> std::time::Duration {
        self.pause_max
    }

    fn columns(
        self,
    ) -> (
        crate::types::PositiveSmallint,
        crate::types::PositiveInteger,
        crate::types::PositiveInteger,
    ) {
        let tries_max = crate::types::PositiveSmallint::try_from(self.tries_max)
            .unwrap_or_else(|_| unreachable!("{self:?}"));
        let milliseconds = |pause: std::time::Duration| {
            let milliseconds =
                i32::try_from(pause.as_millis()).unwrap_or_else(|_| unreachable!("{self:?}"));
            crate::types::PositiveInteger::try_from(milliseconds)
                .unwrap_or_else(|_| unreachable!("{self:?}"))
        };
        (tries_max, milliseconds(self.pause_first), milliseconds(self.pause_max))
    }

    fn from_columns(
        id: MessageId,
        tries_max: crate::types::PositiveSmallint,
        pause_first: crate::types::PositiveInteger,
        pause_max: crate::types::PositiveInteger,
    ) -> Self {
        let duration = |milliseconds: crate::types::PositiveInteger| {
            std::time::Duration::from_millis(u64::from((*milliseconds).unsigned_abs()))
        };
        let tries_max = (*tries_max).unsigned_abs();
        let policy = Self::new(tries_max, duration(pause_first), duration(pause_max));
        policy
            .unwrap_or_else(|error| unreachable!("{id:?}: a row's policy that is refused: {error}"))
    }
}

const fn whole_milliseconds(pause: std::time::Duration) -> bool {
    pause.subsec_nanos() % 1_000_000 == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Try {
    tries: i16,
    policy: Policy,
}

impl Try {
    #[must_use]
    pub fn new(tries: i16, policy: Policy) -> Option<Self> {
        (1..=policy.tries_max).contains(&tries).then_some(Self { tries, policy })
    }

    #[must_use]
    pub const fn get(self) -> i16 {
        self.tries
    }

    #[must_use]
    pub const fn policy(self) -> Policy {
        self.policy
    }

    #[must_use]
    pub fn pause(self) -> Option<std::time::Duration> {
        let Policy { tries_max, pause_first, pause_max } = self.policy;
        if self.tries == tries_max {
            return None;
        }
        let doublings = u32::from(self.tries.unsigned_abs() - 1);
        let pause = 2_u32.checked_pow(doublings).and_then(|times| pause_first.checked_mul(times));
        let pause = pause.map_or(pause_max, |pause| pause.min(pause_max));
        assert!(pause >= pause_first && pause <= pause_max, "{pause:?}");
        Some(pause)
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, diesel::expression::AsExpression,
)]
#[diesel(sql_type = crate::schema::sql_types::OutboxAddress)]
pub struct Address(&'static str);

impl Address {
    #[must_use]
    pub const fn new(address: &'static str) -> Self {
        assert!(Self::is_valid(address), "a message's address is lowercase words joined by '-'");
        Self(address)
    }

    #[must_use]
    pub const fn is_valid(address: &str) -> bool {
        crate::queries::is_words(address, ADDRESS_SIZE_MAX)
    }

    #[must_use]
    pub const fn get(self) -> &'static str {
        self.0
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::OutboxAddress, diesel::pg::Pg> for Address {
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

#[derive(Debug, diesel::deserialize::FromSqlRow)]
struct AddressText(String);

impl diesel::deserialize::FromSql<crate::schema::sql_types::OutboxAddress, diesel::pg::Pg>
    for AddressText
{
    fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        diesel::deserialize::FromSql::<diesel::sql_types::Text, diesel::pg::Pg>::from_sql(bytes)
            .map(Self)
    }
}

#[derive(
    Debug, Clone, PartialEq, diesel::expression::AsExpression, diesel::deserialize::FromSqlRow,
)]
#[diesel(sql_type = diesel::sql_types::Jsonb)]
pub struct Payload(serde_json::Value);

#[derive(Debug, PartialEq, Eq)]
pub struct PayloadTooLarge(pub usize);

impl std::fmt::Display for PayloadTooLarge {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "a payload of {} bytes, past the {PAYLOAD_SIZE_MAX} at most", self.0)
    }
}

impl std::error::Error for PayloadTooLarge {}

impl Payload {
    pub fn new(value: serde_json::Value) -> Result<Self, PayloadTooLarge> {
        let mut counted = Counted { size: 0 };
        let written = serde_json::to_writer(&mut counted, &value);
        written.unwrap_or_else(|error| {
            unreachable!("a `Value` is JSON, to a writer that can't fail: {error}")
        });
        let round_trip = jsonb_round_trip_size(&value, counted.size);
        let size = counted.size.max(round_trip);
        if size > PAYLOAD_SIZE_MAX {
            return Err(PayloadTooLarge(size));
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn into_value(self) -> serde_json::Value {
        self.0
    }
}

fn jsonb_round_trip_size(root: &serde_json::Value, written_size: usize) -> usize {
    let mut size = written_size;
    let mut pending = vec![root];
    while let Some(value) = pending.pop() {
        match value {
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::String(_) => {
            },
            serde_json::Value::Number(number) => {
                if number.is_f64() {
                    let (written, after) = jsonb_float_sizes(number);
                    size = size.checked_sub(written).unwrap_or_else(|| {
                        unreachable!("float written {written} past total {size}")
                    }) + after;
                }
            },
            serde_json::Value::Array(items) => pending.extend(items),
            serde_json::Value::Object(entries) => pending.extend(entries.values()),
        }
    }
    size
}

fn jsonb_float_sizes(number: &serde_json::Number) -> (usize, usize) {
    let written = number.to_string();
    let written_len = written.len();
    if written == "-0.0" {
        return (written_len, "0.0".len());
    }
    let Some((mantissa, exponent)) = written.split_once(['e', 'E']) else {
        return (written_len, written_len);
    };
    let Ok(exponent) = exponent.parse::<usize>() else {
        return (written_len, written_len);
    };
    if exponent > 19 {
        return (written_len, written_len);
    }
    let (negative, unsigned) = match mantissa.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, mantissa),
    };
    let (whole, fraction) = match unsigned.split_once('.') {
        Some(parts) => parts,
        None => (unsigned, ""),
    };
    assert_eq!(whole.len(), 1, "unexpected scientific float {written:?}");
    let Some(trailing_zeros) = exponent.checked_sub(fraction.len()) else {
        return (written_len, written_len);
    };
    let mut decimal = String::with_capacity(21);
    if negative {
        decimal.push('-');
    }
    decimal.push_str(whole);
    decimal.push_str(fraction);
    for _ in 0..trailing_zeros {
        decimal.push('0');
    }
    let stored_as_integer =
        if negative { decimal.parse::<i64>().is_ok() } else { decimal.parse::<u64>().is_ok() };
    if stored_as_integer { (written_len, decimal.len()) } else { (written_len, written_len) }
}

struct Counted {
    size: usize,
}

impl std::io::Write for Counted {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.size += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl std::ops::Deref for Payload {
    type Target = serde_json::Value;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl diesel::serialize::ToSql<diesel::sql_types::Jsonb, diesel::pg::Pg> for Payload {
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        diesel::serialize::ToSql::<diesel::sql_types::Jsonb, diesel::pg::Pg>::to_sql(
            &self.0,
            &mut out.reborrow(),
        )
    }
}

impl diesel::deserialize::FromSql<diesel::sql_types::Jsonb, diesel::pg::Pg> for Payload {
    fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        let value =
            diesel::deserialize::FromSql::<diesel::sql_types::Jsonb, diesel::pg::Pg>::from_sql(
                bytes,
            )?;
        Self::new(value).map_err(Into::into)
    }
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    diesel::expression::AsExpression,
    diesel::deserialize::FromSqlRow,
)]
#[diesel(sql_type = diesel::sql_types::BigInt)]
pub struct MessageId(crate::types::PositiveBigint);

#[cfg(feature = "testing")]
impl MessageId {
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
        let id: i64 = text.parse().ok().filter(|_| digits)?;
        crate::types::PositiveBigint::try_from(id).ok().map(Self)
    }
}

#[cfg(feature = "testing")]
impl TryFrom<i64> for MessageId {
    type Error = crate::types::NotPositive;

    fn try_from(id: i64) -> Result<Self, Self::Error> {
        crate::types::PositiveBigint::try_from(id).map(Self)
    }
}

impl std::ops::Deref for MessageId {
    type Target = i64;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl diesel::deserialize::FromSql<diesel::sql_types::BigInt, diesel::pg::Pg> for MessageId {
    fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        let id: i64 =
            diesel::deserialize::FromSql::<diesel::sql_types::BigInt, diesel::pg::Pg>::from_sql(
                bytes,
            )?;
        crate::types::PositiveBigint::try_from(id)
            .map(Self)
            .map_err(|error| format!("an outbox id that {error}").into())
    }
}

impl diesel::serialize::ToSql<diesel::sql_types::BigInt, diesel::pg::Pg> for MessageId {
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        diesel::serialize::ToSql::<diesel::sql_types::BigInt, diesel::pg::Pg>::to_sql(
            &*self.0,
            &mut out.reborrow(),
        )
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, diesel::expression::AsExpression, diesel::deserialize::FromSqlRow,
)]
#[diesel(sql_type = crate::schema::sql_types::OutboxError)]
pub struct OutboxError(String);

impl OutboxError {
    #[must_use]
    pub fn cut(text: &str) -> Self {
        Self(crate::queries::cut(text, ERROR_SIZE_MAX))
    }
}

impl std::ops::Deref for OutboxError {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::OutboxError, diesel::pg::Pg>
    for OutboxError
{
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

impl diesel::deserialize::FromSql<crate::schema::sql_types::OutboxError, diesel::pg::Pg>
    for OutboxError
{
    fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        let text: String =
            diesel::deserialize::FromSql::<diesel::sql_types::Text, diesel::pg::Pg>::from_sql(
                bytes,
            )?;
        let text = crate::types::NonEmptyText::try_from(text)
            .map_err(|error| format!("an outbox_error that {error}"))?;
        if text.len() > ERROR_SIZE_MAX {
            return Err(format!(
                "an outbox_error of {} bytes, past the {ERROR_SIZE_MAX} at most",
                text.len()
            )
            .into());
        }
        Ok(Self(text.into_string()))
    }
}

diesel::infix_operator!(
    PlusSmallint,
    " + ",
    crate::schema::sql_types::NonNegativeSmallint,
    backend: diesel::pg::Pg
);

diesel::infix_operator!(ShortOf, " < ", backend: diesel::pg::Pg);

diesel::infix_operator!(NotShortOf, " >= ", backend: diesel::pg::Pg);

#[cfg(feature = "testing")]
diesel::infix_operator!(
    PlusInteger,
    " + ",
    crate::schema::sql_types::NonNegativeInteger,
    backend: diesel::pg::Pg
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::OutboxConcurrency)]
pub enum Concurrency {
    Concurrent,
    Serial,
}

impl diesel::serialize::ToSql<crate::schema::sql_types::OutboxConcurrency, diesel::pg::Pg>
    for Concurrency
{
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        let label = match self {
            Self::Concurrent => "concurrent",
            Self::Serial => "serial",
        };
        out.write_all(label.as_bytes())?;
        Ok(diesel::serialize::IsNull::No)
    }
}

pub async fn send(
    connection: &mut crate::WriteConnection<'_>,
    address: Address,
    payload: &Payload,
    kind: Kind,
    policy: Policy,
    concurrency: Concurrency,
) -> Result<MessageId, crate::Error> {
    let now = connection.now();
    let none_yet =
        crate::types::NonNegativeSmallint::try_from(0).unwrap_or_else(|_| unreachable!());
    let never_revived =
        crate::types::NonNegativeInteger::try_from(0).unwrap_or_else(|_| unreachable!());
    let expires_at = match kind {
        Kind::Expiring(time_to_live) => {
            let at = now.get() + time_to_live.get();
            assert!(at >= now.get() + TIME_TO_LIVE_MIN, "expires at {at}, sent at {}", now.get());
            assert!(at <= now.get() + TIME_TO_LIVE_MAX, "expires at {at}, sent at {}", now.get());
            Some(at)
        },
        Kind::Lasting => None,
    };
    let (tries_max, pause_first, pause_max) = policy.columns();
    let insert = diesel::insert_into(crate::schema::outbox::table).values((
        crate::schema::outbox::address.eq(address),
        crate::schema::outbox::payload.eq(payload),
        crate::schema::outbox::created_at.eq(now),
        crate::schema::outbox::attempts.eq(none_yet),
        crate::schema::outbox::available_at.eq(now),
        crate::schema::outbox::claim.eq(None::<crate::types::Uuidv7>),
        crate::schema::outbox::last_error.eq(None::<OutboxError>),
        crate::schema::outbox::dead_at.eq(None::<crate::TransactionAt>),
        crate::schema::outbox::expires_at.eq(expires_at),
        crate::schema::outbox::expired_at.eq(None::<crate::TransactionAt>),
        crate::schema::outbox::tries_max.eq(tries_max),
        crate::schema::outbox::pause_first_ms.eq(pause_first),
        crate::schema::outbox::pause_max_ms.eq(pause_max),
        crate::schema::outbox::revivals.eq(never_revived),
        crate::schema::outbox::kind.eq(kind.stored()),
        crate::schema::outbox::concurrency.eq(concurrency),
    ));
    let id: MessageId = insert.returning(crate::schema::outbox::id).get_one(connection).await?;
    crate::listen::notify(connection, crate::listen::Channel::Outbox, "").await?;
    Ok(id)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Claimed {
    id: MessageId,
    address: Address,
    payload: Payload,
    hold: Hold,
}

impl Claimed {
    #[must_use]
    pub const fn id(&self) -> MessageId {
        self.id
    }

    #[must_use]
    pub const fn address(&self) -> Address {
        self.address
    }

    #[must_use]
    pub const fn payload(&self) -> &Payload {
        &self.payload
    }

    #[must_use]
    pub const fn tries(&self) -> Try {
        self.hold.tries
    }

    #[must_use]
    pub const fn hold(&self) -> Hold {
        self.hold
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hold {
    id: MessageId,
    token: crate::types::Uuidv7,
    tries: Try,
    expiry: Expiry,
}

impl Hold {
    #[must_use]
    pub const fn id(self) -> MessageId {
        self.id
    }
}

#[derive(diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::outbox, check_for_backend(diesel::pg::Pg))]
struct ClaimedRow {
    id: MessageId,
    address: AddressText,
    payload: Payload,
    attempts: crate::types::NonNegativeSmallint,
    expires_at: Option<time::OffsetDateTime>,
    tries_max: crate::types::PositiveSmallint,
    pause_first_ms: crate::types::PositiveInteger,
    pause_max_ms: crate::types::PositiveInteger,
    kind: StoredKind,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Claim {
    pub now: time::OffsetDateTime,
    pub messages: Vec<Claimed>,
    pub expired: Vec<Expired>,
    pub buried: usize,
    pub released: usize,
    pub purged: usize,
    pub next_due: Option<time::OffsetDateTime>,
}

impl Claim {
    #[must_use]
    pub fn swept_a_full_batch(&self) -> bool {
        self.buried == usize::from(BURIED_MAX.get())
            || self.released == usize::from(RELEASED_MAX.get())
            || self.expired.len() == usize::from(EXPIRED_MAX.get())
            || self.purged == usize::from(PURGED_MAX.get())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expired {
    pub id: MessageId,
    pub address: Address,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenRoom {
    Concurrent(std::num::NonZeroU16),
    Serial,
}

impl OpenRoom {
    const fn rows_max(self) -> std::num::NonZeroU16 {
        match self {
            Self::Concurrent(rows_max) => rows_max,
            Self::Serial => std::num::NonZeroU16::MIN,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Room {
    Full,
    Open(OpenRoom),
    Shared(Concurrency),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressRoom {
    pub address: Address,
    pub room: Room,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoomsError {
    Empty,
    TooManyAddresses(usize),
    SameAddress(Address),
    TooManyRows(usize),
    AllFull,
}

impl std::fmt::Display for RoomsError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => formatter.write_str("a claim of no address claims nothing"),
            Self::TooManyAddresses(count) => {
                write!(formatter, "{count} addresses, past {ADDRESSES_MAX}")
            },
            Self::SameAddress(address) => write!(formatter, "{} named twice", address.get()),
            Self::TooManyRows(requested) => {
                write!(formatter, "{requested} rows requested, past {}", CLAIMED_MAX.get())
            },
            Self::AllFull => formatter.write_str("a claim with no room claims nothing"),
        }
    }
}

impl std::error::Error for RoomsError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rooms {
    entries: Vec<AddressRoom>,
    addresses: Vec<Address>,
    requested: usize,
}

impl Rooms {
    pub fn new(mut entries: Vec<AddressRoom>) -> Result<Self, RoomsError> {
        if entries.is_empty() {
            return Err(RoomsError::Empty);
        }
        if entries.len() > ADDRESSES_MAX {
            return Err(RoomsError::TooManyAddresses(entries.len()));
        }
        let mut requested = 0_usize;
        let mut has_shared = false;
        let mut seen = Vec::with_capacity(entries.len());
        for entry in &entries {
            if seen.contains(&entry.address) {
                return Err(RoomsError::SameAddress(entry.address));
            }
            seen.push(entry.address);
            match entry.room {
                Room::Full => {},
                Room::Open(open) => requested += usize::from(open.rows_max().get()),
                Room::Shared(_) => has_shared = true,
            }
        }
        if has_shared {
            requested += 1;
        }
        if requested == 0 {
            return Err(RoomsError::AllFull);
        }
        if requested > usize::from(CLAIMED_MAX.get()) {
            return Err(RoomsError::TooManyRows(requested));
        }
        entries.sort_unstable_by_key(|entry| entry.address.get());
        let addresses = entries.iter().map(|entry| entry.address).collect();
        Ok(Self { entries, addresses, requested })
    }

    #[cfg(feature = "testing")]
    #[must_use]
    pub fn entries(&self) -> &[AddressRoom] {
        &self.entries
    }
}

fn live() -> diesel::dsl::And<
    diesel::dsl::IsNull<crate::schema::outbox::dead_at>,
    diesel::dsl::IsNull<crate::schema::outbox::expired_at>,
> {
    crate::schema::outbox::dead_at.is_null().and(crate::schema::outbox::expired_at.is_null())
}

fn dead() -> diesel::dsl::IsNotNull<crate::schema::outbox::dead_at> {
    crate::schema::outbox::dead_at.is_not_null()
}

type Unexpired = diesel::dsl::Or<
    diesel::dsl::Eq<crate::schema::outbox::kind, StoredKind>,
    diesel::dsl::Gt<crate::schema::outbox::expires_at, crate::TransactionAt>,
>;

fn unexpired(now: crate::TransactionAt) -> Unexpired {
    crate::schema::outbox::kind
        .eq(StoredKind::Lasting)
        .or(crate::schema::outbox::expires_at.gt(now))
}

pub async fn claim(
    connection: &mut crate::WriteConnection<'_>,
    rooms: &Rooms,
) -> Result<Claim, crate::Error> {
    let addresses = &rooms.addresses[..];
    let requested = rooms.requested;
    let now = connection.now();
    let expired: Vec<Expired> = {
        let ids: Vec<MessageId> = crate::schema::outbox::table
            .select(crate::schema::outbox::id)
            .filter(crate::schema::outbox::kind.eq(StoredKind::Expiring))
            .filter(live())
            .filter(crate::schema::outbox::available_at.le(now))
            .filter(crate::schema::outbox::expires_at.le(now))
            .filter(crate::schema::outbox::address.eq_any(addresses))
            .for_update()
            .skip_locked()
            .load_up_to(connection, EXPIRED_MAX)
            .await?;
        if ids.is_empty() {
            Vec::new()
        } else {
            let lapsed = OutboxError::cut(
                "the claim of its try lapsed past its expiry, as its worker died or ran past it",
            );
            let last_error =
                diesel::dsl::case_when(crate::schema::outbox::claim.is_not_null(), Some(lapsed))
                    .otherwise(crate::schema::outbox::last_error);
            let end = diesel::update(
                crate::schema::outbox::table.filter(crate::schema::outbox::id.eq_any(&ids)),
            )
            .set((
                crate::schema::outbox::expired_at.eq(Some(now)),
                crate::schema::outbox::claim.eq(None::<crate::types::Uuidv7>),
                crate::schema::outbox::last_error.eq(last_error),
            ));
            let expired_rows: Vec<ExpiredRow> = end
                .returning(ExpiredRow::as_returning())
                .get_at_most(connection, EXPIRED_MAX.get())
                .await?;
            assert_eq!(
                expired_rows.len(),
                ids.len(),
                "expired {} of {} locked",
                expired_rows.len(),
                ids.len()
            );
            let expired = expired_rows.into_iter().map(|ExpiredRow { id, address }| Expired {
                id,
                address: named(id, &address, addresses),
            });
            expired.collect()
        }
    };
    let buried = {
        let ids: Vec<MessageId> = crate::schema::outbox::table
            .select(crate::schema::outbox::id)
            .filter(live())
            .filter(crate::schema::outbox::claim.is_not_null())
            .filter(crate::schema::outbox::available_at.le(now))
            .filter(unexpired(now))
            .filter(NotShortOf::new(
                crate::schema::outbox::attempts,
                crate::schema::outbox::tries_max,
            ))
            .filter(crate::schema::outbox::address.eq_any(addresses))
            .for_update()
            .skip_locked()
            .load_up_to(connection, BURIED_MAX)
            .await?;
        if ids.is_empty() {
            0
        } else {
            let error = OutboxError::cut(
                "the claim of its last try lapsed, as its worker died or ran past it",
            );
            let bury = diesel::update(
                crate::schema::outbox::table.filter(crate::schema::outbox::id.eq_any(&ids)),
            )
            .set((
                crate::schema::outbox::dead_at.eq(Some(now)),
                crate::schema::outbox::claim.eq(None::<crate::types::Uuidv7>),
                crate::schema::outbox::last_error.eq(Some(error)),
            ));
            let updated = bury.execute_at_most(connection, usize::from(BURIED_MAX.get())).await?;
            assert_eq!(updated, ids.len(), "buried {updated} of {} locked", ids.len());
            updated
        }
    };
    let released = {
        let ids: Vec<MessageId> = crate::schema::outbox::table
            .select(crate::schema::outbox::id)
            .filter(live())
            .filter(crate::schema::outbox::claim.is_not_null())
            .filter(crate::schema::outbox::available_at.le(now))
            .filter(unexpired(now))
            .filter(ShortOf::new(crate::schema::outbox::attempts, crate::schema::outbox::tries_max))
            .filter(crate::schema::outbox::address.eq_any(addresses))
            .for_update()
            .skip_locked()
            .load_up_to(connection, RELEASED_MAX)
            .await?;
        if ids.is_empty() {
            0
        } else {
            let error =
                OutboxError::cut("the claim of its try lapsed, as its worker died or ran past it");
            let release = diesel::update(
                crate::schema::outbox::table.filter(crate::schema::outbox::id.eq_any(&ids)),
            )
            .set((
                crate::schema::outbox::claim.eq(None::<crate::types::Uuidv7>),
                crate::schema::outbox::last_error.eq(Some(error)),
            ));
            let updated =
                release.execute_at_most(connection, usize::from(RELEASED_MAX.get())).await?;
            assert_eq!(updated, ids.len(), "released {updated} of {} locked", ids.len());
            updated
        }
    };
    let purged = {
        let ids: Vec<MessageId> = crate::schema::outbox::table
            .select(crate::schema::outbox::id)
            .filter(crate::schema::outbox::expired_at.le(now.get() - EXPIRED_KEPT_FOR))
            .for_update()
            .skip_locked()
            .load_up_to(connection, PURGED_MAX)
            .await?;
        if ids.is_empty() {
            0
        } else {
            let purge = diesel::delete(
                crate::schema::outbox::table.filter(crate::schema::outbox::id.eq_any(&ids)),
            );
            let deleted = purge.execute_at_most(connection, usize::from(PURGED_MAX.get())).await?;
            assert_eq!(deleted, ids.len(), "purged {deleted} of {} locked", ids.len());
            deleted
        }
    };

    let token = crate::types::Uuidv7::new(now);
    let mut messages = Vec::with_capacity(requested);
    let one = crate::types::NonNegativeSmallint::try_from(1).unwrap_or_else(|_| unreachable!());
    let mut shared_concurrent = Vec::new();
    let mut shared_serial = Vec::new();
    for &AddressRoom { address, room } in &rooms.entries {
        let open = match room {
            Room::Full => continue,
            Room::Open(open) => open,
            Room::Shared(Concurrency::Concurrent) => {
                shared_concurrent.push(address);
                continue;
            },
            Room::Shared(Concurrency::Serial) => {
                shared_serial.push(address);
                continue;
            },
        };
        let rows_max = open.rows_max();
        let due_ids = crate::schema::outbox::table
            .select(crate::schema::outbox::id)
            .filter(live())
            .filter(crate::schema::outbox::claim.is_null())
            .filter(crate::schema::outbox::available_at.le(now))
            .filter(unexpired(now))
            .filter(ShortOf::new(crate::schema::outbox::attempts, crate::schema::outbox::tries_max))
            .filter(crate::schema::outbox::address.eq(address))
            .order((crate::schema::outbox::available_at, crate::schema::outbox::id));
        let concurrency = match open {
            OpenRoom::Concurrent(_) => Concurrency::Concurrent,
            OpenRoom::Serial => Concurrency::Serial,
        };
        let update_values = || {
            (
                crate::schema::outbox::attempts.eq(PlusSmallint::new(
                    crate::schema::outbox::attempts,
                    one.into_sql::<crate::schema::sql_types::NonNegativeSmallint>(),
                )),
                crate::schema::outbox::available_at.eq(now.get() + CLAIM_FOR),
                crate::schema::outbox::claim.eq(Some(token)),
                crate::schema::outbox::concurrency.eq(concurrency),
            )
        };
        let ids: Vec<MessageId> = match open {
            OpenRoom::Concurrent(_) => {
                let serial_held = diesel::alias!(crate::schema::outbox as serial_held);
                let serial_held = serial_held
                    .select(serial_held.field(crate::schema::outbox::id))
                    .filter(serial_held.field(crate::schema::outbox::address).eq(address))
                    .filter(
                        serial_held
                            .field(crate::schema::outbox::concurrency)
                            .eq(Concurrency::Serial),
                    )
                    .filter(serial_held.field(crate::schema::outbox::claim).is_not_null())
                    .filter(serial_held.field(crate::schema::outbox::dead_at).is_null())
                    .filter(serial_held.field(crate::schema::outbox::expired_at).is_null());
                due_ids
                    .filter(diesel::dsl::not(diesel::dsl::exists(serial_held)))
                    .for_update()
                    .skip_locked()
                    .load_up_to(connection, rows_max)
                    .await?
            },
            OpenRoom::Serial => {
                let held = diesel::alias!(crate::schema::outbox as held);
                let held = held
                    .select(held.field(crate::schema::outbox::id))
                    .filter(held.field(crate::schema::outbox::address).eq(address))
                    .filter(held.field(crate::schema::outbox::claim).is_not_null())
                    .filter(held.field(crate::schema::outbox::dead_at).is_null())
                    .filter(held.field(crate::schema::outbox::expired_at).is_null());
                due_ids
                    .filter(diesel::dsl::not(diesel::dsl::exists(held)))
                    .for_update()
                    .load_up_to(connection, rows_max)
                    .await?
            },
        };
        if ids.is_empty() {
            continue;
        }
        let target = crate::schema::outbox::table.filter(crate::schema::outbox::id.eq_any(&ids));
        let take = diesel::update(target).set(update_values());
        let claimed: Vec<ClaimedRow> = match open {
            OpenRoom::Concurrent(_) => {
                take.returning(ClaimedRow::as_returning())
                    .get_at_most(connection, rows_max.get())
                    .await?
            },
            OpenRoom::Serial => take
                .returning(ClaimedRow::as_returning())
                .get_at_most(connection, rows_max.get())
                .await
                .map_err(map_serial_claim_conflict)?,
        };
        assert_eq!(claimed.len(), ids.len(), "claimed {} of {} locked", claimed.len(), ids.len());
        messages.extend(
            claimed
                .into_iter()
                .map(|row| claimed_message(row, token, std::slice::from_ref(&address))),
        );
    }

    let open_concurrent = if shared_concurrent.is_empty() {
        Vec::new()
    } else {
        let max = u16::try_from(shared_concurrent.len()).unwrap_or_else(|_| unreachable!());
        let held: Vec<HeldAddress> = crate::schema::outbox::table
            .select(HeldAddress::as_select())
            .distinct()
            .filter(crate::schema::outbox::address.eq_any(&shared_concurrent))
            .filter(crate::schema::outbox::concurrency.eq(Concurrency::Serial))
            .filter(crate::schema::outbox::claim.is_not_null())
            .filter(live())
            .load_at_most(connection, max)
            .await?;
        shared_concurrent
            .iter()
            .copied()
            .filter(|address| !held.iter().any(|row| row.address.0 == address.get()))
            .collect()
    };
    let open_serial = if shared_serial.is_empty() {
        Vec::new()
    } else {
        let max = u16::try_from(shared_serial.len()).unwrap_or_else(|_| unreachable!());
        let held: Vec<HeldAddress> = crate::schema::outbox::table
            .select(HeldAddress::as_select())
            .distinct()
            .filter(crate::schema::outbox::address.eq_any(&shared_serial))
            .filter(crate::schema::outbox::claim.is_not_null())
            .filter(live())
            .load_at_most(connection, max)
            .await?;
        shared_serial
            .iter()
            .copied()
            .filter(|address| !held.iter().any(|row| row.address.0 == address.get()))
            .collect()
    };
    let mut claimable = Vec::with_capacity(open_concurrent.len() + open_serial.len());
    claimable.extend_from_slice(&open_concurrent);
    claimable.extend_from_slice(&open_serial);
    if !claimable.is_empty() {
        let ids: Vec<MessageId> = crate::schema::outbox::table
            .select(crate::schema::outbox::id)
            .filter(live())
            .filter(crate::schema::outbox::claim.is_null())
            .filter(crate::schema::outbox::available_at.le(now))
            .filter(unexpired(now))
            .filter(ShortOf::new(crate::schema::outbox::attempts, crate::schema::outbox::tries_max))
            .filter(crate::schema::outbox::address.eq_any(&claimable))
            .order((crate::schema::outbox::available_at, crate::schema::outbox::id))
            .for_update()
            .skip_locked()
            .load_up_to(connection, std::num::NonZeroU16::MIN)
            .await?;
        if !ids.is_empty() {
            let target =
                crate::schema::outbox::table.filter(crate::schema::outbox::id.eq_any(&ids));
            let claimed: Vec<ClaimedRow> =
                match (open_concurrent.is_empty(), open_serial.is_empty()) {
                    (false, true) => {
                        let take = diesel::update(target).set((
                            crate::schema::outbox::attempts.eq(PlusSmallint::new(
                                crate::schema::outbox::attempts,
                                one.into_sql::<crate::schema::sql_types::NonNegativeSmallint>(),
                            )),
                            crate::schema::outbox::available_at.eq(now.get() + CLAIM_FOR),
                            crate::schema::outbox::claim.eq(Some(token)),
                            crate::schema::outbox::concurrency.eq(Concurrency::Concurrent),
                        ));
                        take.returning(ClaimedRow::as_returning())
                            .get_at_most(connection, 1)
                            .await?
                    },
                    (true, false) => {
                        let take = diesel::update(target).set((
                            crate::schema::outbox::attempts.eq(PlusSmallint::new(
                                crate::schema::outbox::attempts,
                                one.into_sql::<crate::schema::sql_types::NonNegativeSmallint>(),
                            )),
                            crate::schema::outbox::available_at.eq(now.get() + CLAIM_FOR),
                            crate::schema::outbox::claim.eq(Some(token)),
                            crate::schema::outbox::concurrency.eq(Concurrency::Serial),
                        ));
                        take.returning(ClaimedRow::as_returning())
                            .get_at_most(connection, 1)
                            .await
                            .map_err(map_serial_claim_conflict)?
                    },
                    (false, false) => {
                        let concurrency = diesel::dsl::case_when(
                            crate::schema::outbox::address.eq_any(&open_serial),
                            Concurrency::Serial
                                .into_sql::<crate::schema::sql_types::OutboxConcurrency>(),
                        )
                        .otherwise(Concurrency::Concurrent);
                        let take = diesel::update(target).set((
                            crate::schema::outbox::attempts.eq(PlusSmallint::new(
                                crate::schema::outbox::attempts,
                                one.into_sql::<crate::schema::sql_types::NonNegativeSmallint>(),
                            )),
                            crate::schema::outbox::available_at.eq(now.get() + CLAIM_FOR),
                            crate::schema::outbox::claim.eq(Some(token)),
                            crate::schema::outbox::concurrency.eq(concurrency),
                        ));
                        take.returning(ClaimedRow::as_returning())
                            .get_at_most(connection, 1)
                            .await
                            .map_err(map_serial_claim_conflict)?
                    },
                    (true, true) => unreachable!(),
                };
            assert_eq!(
                claimed.len(),
                ids.len(),
                "claimed {} of {} locked",
                claimed.len(),
                ids.len()
            );
            messages.extend(claimed.into_iter().map(|row| claimed_message(row, token, &claimable)));
        }
    }

    let next_due = {
        let lasting = || crate::schema::outbox::kind.eq(StoredKind::Lasting);
        let first = crate::schema::outbox::table
            .select(crate::schema::outbox::available_at)
            .filter(live())
            .filter(crate::schema::outbox::available_at.gt(now))
            .filter(
                lasting().or(crate::schema::outbox::expires_at
                    .gt(crate::schema::outbox::available_at.nullable())),
            )
            .filter(crate::schema::outbox::address.eq_any(addresses))
            .order(crate::schema::outbox::available_at)
            .load_page(connection, std::num::NonZeroU16::MIN)
            .await?;
        first.into_rows().into_iter().next()
    };
    assert!(messages.len() <= requested, "{} claimed of {requested} requested", messages.len());
    assert!(expired.len() <= usize::from(EXPIRED_MAX.get()), "{} expired", expired.len());
    assert!(buried <= usize::from(BURIED_MAX.get()), "{buried} buried");
    assert!(released <= usize::from(RELEASED_MAX.get()), "{released} released");
    assert!(purged <= usize::from(PURGED_MAX.get()), "{purged} purged");
    if let Some(at) = next_due {
        assert!(at > now.get(), "next_due {at} is not after {}", now.get());
    }
    Ok(Claim { now: now.get(), messages, expired, buried, released, purged, next_due })
}

fn claimed_message(row: ClaimedRow, token: crate::types::Uuidv7, addresses: &[Address]) -> Claimed {
    let ClaimedRow {
        id,
        address: text,
        payload,
        attempts,
        expires_at,
        tries_max,
        pause_first_ms,
        pause_max_ms,
        kind,
    } = row;
    let expiry = Expiry::from_columns(id, kind, expires_at);
    let named = named(id, &text, addresses);
    let policy = Policy::from_columns(id, tries_max, pause_first_ms, pause_max_ms);
    let Some(tries) = Try::new(*attempts, policy) else {
        unreachable!("{id:?}: try {}", *attempts);
    };
    Claimed { id, address: named, payload, hold: Hold { id, token, tries, expiry } }
}

fn map_serial_claim_conflict(error: crate::Error) -> crate::Error {
    match error {
        crate::Error::Query(diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::UniqueViolation,
            info,
        )) if info.constraint_name() == Some("outbox_serial_claimed") => {
            crate::Error::Query(diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::SerializationFailure,
                info,
            ))
        },
        other => other,
    }
}

fn named(id: MessageId, address: &AddressText, addresses: &[Address]) -> Address {
    let Some(named) = addresses.iter().copied().find(|named| named.get() == address.0) else {
        unreachable!("{id:?}: a statement of {addresses:?} took a message to {:?}", address.0);
    };
    named
}

#[derive(diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::outbox, check_for_backend(diesel::pg::Pg))]
struct HeldAddress {
    address: AddressText,
}

#[derive(diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::outbox, check_for_backend(diesel::pg::Pg))]
struct ExpiredRow {
    id: MessageId,
    address: AddressText,
}

pub async fn finish(
    connection: &mut crate::WriteConnection<'_>,
    hold: Hold,
) -> Result<bool, crate::Error> {
    let now = connection.now();
    let ours = crate::schema::outbox::table
        .find(hold.id)
        .filter(crate::schema::outbox::claim.eq(hold.token))
        .filter(crate::schema::outbox::available_at.gt(now));
    diesel::delete(ours).execute_at_most_one(connection).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutBack {
    Retry { at: time::OffsetDateTime },
    Dead,
    Expired,
    Lost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfterFailure {
    Retry { at: time::OffsetDateTime },
    Dead,
    Expired { by: time::OffsetDateTime },
}

fn after_failure(tries: Try, expiry: Expiry, now: time::OffsetDateTime) -> AfterFailure {
    let next = tries.pause().map(|pause| now + pause);
    let after = match expiry {
        Expiry::Lasting => next.map_or(AfterFailure::Dead, |at| AfterFailure::Retry { at }),
        Expiry::Expiring(expires_at) => {
            let ends_at = next.unwrap_or(now);
            if ends_at < expires_at {
                next.map_or(AfterFailure::Dead, |at| AfterFailure::Retry { at })
            } else {
                AfterFailure::Expired { by: ends_at }
            }
        },
    };
    if let AfterFailure::Retry { at } = after {
        assert!(at > now, "a retry at {at}, at {now}");
        if let Expiry::Expiring(expires_at) = expiry {
            assert!(at < expires_at, "a retry at {at}, past its expiry at {expires_at}");
        }
    }
    if let AfterFailure::Expired { by } = after {
        assert!(by >= now, "expired by {by}, at {now}");
        if let Expiry::Expiring(expires_at) = expiry {
            assert!(by >= expires_at, "expired by {by}, before its expiry at {expires_at}");
        }
    }
    after
}

pub async fn fail(
    connection: &mut crate::WriteConnection<'_>,
    hold: Hold,
    error: &OutboxError,
) -> Result<PutBack, crate::Error> {
    let now = connection.now();
    let ours = crate::schema::outbox::table
        .find(hold.id)
        .filter(crate::schema::outbox::claim.eq(hold.token))
        .filter(crate::schema::outbox::available_at.gt(now));
    let (put, ended) = match after_failure(hold.tries, hold.expiry, now.get()) {
        AfterFailure::Retry { at } => {
            let living = crate::schema::outbox::kind
                .eq(StoredKind::Lasting)
                .or(crate::schema::outbox::expires_at.gt(at));
            let back = diesel::update(ours.filter(living)).set((
                crate::schema::outbox::available_at.eq(at),
                crate::schema::outbox::claim.eq(None::<crate::types::Uuidv7>),
                crate::schema::outbox::last_error.eq(Some(error)),
            ));
            (back.execute_at_most_one(connection).await?, PutBack::Retry { at })
        },
        AfterFailure::Dead => {
            let bury = diesel::update(ours.filter(unexpired(now))).set((
                crate::schema::outbox::dead_at.eq(Some(now)),
                crate::schema::outbox::claim.eq(None::<crate::types::Uuidv7>),
                crate::schema::outbox::last_error.eq(Some(error)),
            ));
            (bury.execute_at_most_one(connection).await?, PutBack::Dead)
        },
        AfterFailure::Expired { by } => {
            let expired = crate::schema::outbox::kind
                .eq(StoredKind::Expiring)
                .and(crate::schema::outbox::expires_at.le(by));
            let end = diesel::update(ours.filter(expired)).set((
                crate::schema::outbox::expired_at.eq(Some(now)),
                crate::schema::outbox::claim.eq(None::<crate::types::Uuidv7>),
                crate::schema::outbox::last_error.eq(Some(error)),
            ));
            (end.execute_at_most_one(connection).await?, PutBack::Expired)
        },
    };
    Ok(if put { ended } else { PutBack::Lost })
}

#[cfg(feature = "testing")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revival {
    Revived,
    PastItsExpiry { expires_at: time::OffsetDateTime },
    NoneDead,
}

#[cfg(feature = "testing")]
pub async fn revive(
    connection: &mut crate::WriteConnection<'_>,
    id: MessageId,
    addresses: &[Address],
) -> Result<Revival, crate::Error> {
    assert!(addresses.len() <= ADDRESSES_MAX, "{} addresses", addresses.len());
    let now = connection.now();
    let dead_message = || {
        crate::schema::outbox::table
            .find(id)
            .filter(dead())
            .filter(crate::schema::outbox::address.eq_any(addresses))
    };
    let revivable = dead_message().filter(unexpired(now));
    if diesel::update(revivable).set(revived(now)).execute_at_most_one(connection).await? {
        crate::listen::notify(connection, crate::listen::Channel::Outbox, "").await?;
        return Ok(Revival::Revived);
    }
    let past = dead_message()
        .select(crate::schema::outbox::expires_at.assume_not_null())
        .filter(crate::schema::outbox::kind.eq(StoredKind::Expiring))
        .filter(crate::schema::outbox::expires_at.le(now));
    let past = past.load_at_most_one(connection).await?;
    Ok(past.map_or(Revival::NoneDead, |expires_at| Revival::PastItsExpiry { expires_at }))
}

#[cfg(feature = "testing")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandledAddressesError {
    TooMany(usize),
    SameAddress(Address),
}

#[cfg(feature = "testing")]
impl std::fmt::Display for HandledAddressesError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooMany(count) => write!(formatter, "{count} addresses, past {ADDRESSES_MAX}"),
            Self::SameAddress(address) => write!(formatter, "{} named twice", address.get()),
        }
    }
}

#[cfg(feature = "testing")]
impl std::error::Error for HandledAddressesError {}

#[cfg(feature = "testing")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandledAddresses(Vec<Address>);

#[cfg(feature = "testing")]
impl HandledAddresses {
    pub fn new(addresses: &[Address]) -> Result<Self, HandledAddressesError> {
        if addresses.len() > ADDRESSES_MAX {
            return Err(HandledAddressesError::TooMany(addresses.len()));
        }
        let mut seen = Vec::with_capacity(addresses.len());
        for &address in addresses {
            if seen.contains(&address) {
                return Err(HandledAddressesError::SameAddress(address));
            }
            seen.push(address);
        }
        Ok(Self(seen))
    }

    #[must_use]
    pub fn resolve(&self, address: Address) -> Option<HandledAddress> {
        self.0.contains(&address).then_some(HandledAddress(address))
    }
}

#[cfg(feature = "testing")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandledAddress(Address);

#[cfg(feature = "testing")]
impl HandledAddress {
    #[must_use]
    pub const fn get(self) -> Address {
        self.0
    }
}

#[cfg(feature = "testing")]
pub async fn revive_all(
    connection: &mut crate::WriteConnection<'_>,
    address: HandledAddress,
) -> Result<Vec<MessageId>, crate::Error> {
    let now = connection.now();
    let dead = diesel::alias!(crate::schema::outbox as dead);
    let ids = dead
        .select(dead.field(crate::schema::outbox::id))
        .filter(dead.field(crate::schema::outbox::dead_at).is_not_null())
        .filter(dead.field(crate::schema::outbox::address).eq(address.0))
        .filter(
            dead.field(crate::schema::outbox::kind)
                .eq(StoredKind::Lasting)
                .or(dead.field(crate::schema::outbox::expires_at).gt(now)),
        )
        .order(dead.field(crate::schema::outbox::id))
        .limit(i64::from(REVIVED_MAX.get()));
    let revive =
        diesel::update(crate::schema::outbox::table.filter(crate::schema::outbox::id.eq_any(ids)))
            .set(revived(now));
    let mut ids = revive
        .returning(crate::schema::outbox::id)
        .get_at_most(connection, REVIVED_MAX.get())
        .await?;
    ids.sort_unstable();
    if !ids.is_empty() {
        crate::listen::notify(connection, crate::listen::Channel::Outbox, "").await?;
    }
    Ok(ids)
}

#[cfg(feature = "testing")]
type Revived = (
    diesel::dsl::Eq<crate::schema::outbox::dead_at, Option<crate::TransactionAt>>,
    diesel::dsl::Eq<crate::schema::outbox::attempts, crate::types::NonNegativeSmallint>,
    diesel::dsl::Eq<crate::schema::outbox::available_at, crate::TransactionAt>,
    diesel::dsl::Eq<
        crate::schema::outbox::revivals,
        PlusInteger<
            crate::schema::outbox::revivals,
            diesel::dsl::AsExprOf<
                crate::types::NonNegativeInteger,
                crate::schema::sql_types::NonNegativeInteger,
            >,
        >,
    >,
);

#[cfg(feature = "testing")]
fn revived(now: crate::TransactionAt) -> Revived {
    let none_yet =
        crate::types::NonNegativeSmallint::try_from(0).unwrap_or_else(|_| unreachable!());
    let one = crate::types::NonNegativeInteger::try_from(1).unwrap_or_else(|_| unreachable!());
    (
        crate::schema::outbox::dead_at.eq(None::<crate::TransactionAt>),
        crate::schema::outbox::attempts.eq(none_yet),
        crate::schema::outbox::available_at.eq(now),
        crate::schema::outbox::revivals.eq(PlusInteger::new(
            crate::schema::outbox::revivals,
            one.into_sql::<crate::schema::sql_types::NonNegativeInteger>(),
        )),
    )
}

#[cfg(feature = "testing")]
pub const DEAD_LISTED_MAX: std::num::NonZeroU16 = std::num::NonZeroU16::new(100).unwrap();

#[cfg(feature = "testing")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dead {
    pub id: MessageId,
    pub address: String,
    pub created_at: time::OffsetDateTime,
    pub dead_at: time::OffsetDateTime,
    pub attempts: u16,
    pub revivals: u32,
    pub last_error: OutboxError,
    pub expiry: Expiry,
}

#[cfg(feature = "testing")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadPage {
    pub now: time::OffsetDateTime,
    pub messages: Vec<Dead>,
    pub more: bool,
}

#[cfg(feature = "testing")]
#[derive(diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::outbox, check_for_backend(diesel::pg::Pg))]
struct DeadRow {
    id: MessageId,
    address: AddressText,
    created_at: time::OffsetDateTime,
    #[diesel(
        select_expression = crate::schema::outbox::dead_at.assume_not_null(),
        select_expression_type = diesel::dsl::AssumeNotNull<crate::schema::outbox::dead_at>,
    )]
    dead_at: time::OffsetDateTime,
    attempts: crate::types::NonNegativeSmallint,
    tries_max: crate::types::PositiveSmallint,
    revivals: crate::types::NonNegativeInteger,
    #[diesel(
        select_expression = crate::schema::outbox::last_error.assume_not_null(),
        select_expression_type = diesel::dsl::AssumeNotNull<crate::schema::outbox::last_error>,
    )]
    last_error: OutboxError,
    expires_at: Option<time::OffsetDateTime>,
    kind: StoredKind,
}

#[cfg(feature = "testing")]
pub async fn list_dead(
    connection: &mut crate::ReadConnection<'_>,
    address: Option<Address>,
    after: Option<MessageId>,
) -> Result<DeadPage, crate::Error> {
    let after = after.map_or(0, |after| *after);
    let dead_rows = || {
        crate::schema::outbox::table
            .select(DeadRow::as_select())
            .filter(dead())
            .filter(crate::schema::outbox::id.gt(after))
            .order(crate::schema::outbox::id)
    };
    let page = match address {
        Some(address) => {
            let of_address = dead_rows().filter(crate::schema::outbox::address.eq(address));
            of_address.load_page(connection, DEAD_LISTED_MAX).await?
        },
        None => dead_rows().load_page(connection, DEAD_LISTED_MAX).await?,
    };
    let more = page.more_after().is_some();
    let messages = page
        .into_rows()
        .into_iter()
        .map(|row| {
            let DeadRow {
                id,
                address,
                created_at,
                dead_at,
                attempts,
                tries_max,
                revivals,
                last_error,
                expires_at,
                kind,
            } = row;
            assert_eq!(*attempts, *tries_max, "{id:?}: a dead message short of its last try");
            let expiry = Expiry::from_columns(id, kind, expires_at);
            Dead {
                id,
                address: address.0,
                created_at,
                dead_at,
                attempts: (*attempts).unsigned_abs(),
                revivals: (*revivals).unsigned_abs(),
                last_error,
                expiry,
            }
        })
        .collect();
    Ok(DeadPage { now: connection.now().get(), messages, more })
}

pub const COUNTED_ADDRESSES_MAX: std::num::NonZeroU16 = std::num::NonZeroU16::new(64).unwrap();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressCount {
    pub address: String,
    pub messages: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counts {
    pub waiting: Vec<AddressCount>,
    pub unhandled: Vec<AddressCount>,
    pub dead: Vec<AddressCount>,
    pub expired: Vec<AddressCount>,
    pub more: bool,
}

#[derive(diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::outbox, check_for_backend(diesel::pg::Pg))]
struct AddressCountRow {
    address: AddressText,
    #[diesel(select_expression = diesel::dsl::count_star())]
    #[diesel(select_expression_type = diesel::dsl::count_star)]
    messages: i64,
}

pub async fn count_by_state(
    connection: &mut crate::ReadConnection<'_>,
    addresses: &[Address],
) -> Result<Counts, crate::Error> {
    assert!(addresses.len() <= ADDRESSES_MAX, "{} addresses", addresses.len());
    let live_rows = || crate::schema::outbox::table.filter(live());
    let most_first = || (diesel::dsl::count_star().desc(), crate::schema::outbox::address);
    let waiting = live_rows()
        .filter(crate::schema::outbox::address.eq_any(addresses))
        .group_by(crate::schema::outbox::address);
    let waiting = waiting.select(AddressCountRow::as_select()).order(most_first());
    let waiting = waiting.load_page(connection, COUNTED_ADDRESSES_MAX).await?;
    assert!(waiting.more_after().is_none(), "{} addresses waiting", waiting.rows().len());
    let unhandled = live_rows()
        .filter(crate::schema::outbox::address.ne_all(addresses))
        .group_by(crate::schema::outbox::address);
    let unhandled = unhandled.select(AddressCountRow::as_select()).order(most_first());
    let unhandled = unhandled.load_page(connection, COUNTED_ADDRESSES_MAX).await?;
    let dead_rows =
        crate::schema::outbox::table.filter(dead()).group_by(crate::schema::outbox::address);
    let dead_rows = dead_rows.select(AddressCountRow::as_select()).order(most_first());
    let dead_rows = dead_rows.load_page(connection, COUNTED_ADDRESSES_MAX).await?;
    let expired = crate::schema::outbox::table
        .filter(crate::schema::outbox::expired_at.is_not_null())
        .group_by(crate::schema::outbox::address);
    let expired = expired.select(AddressCountRow::as_select()).order(most_first());
    let expired = expired.load_page(connection, COUNTED_ADDRESSES_MAX).await?;

    let more = [&unhandled, &dead_rows, &expired].iter().any(|page| page.more_after().is_some());
    let counted = |page: crate::Page<AddressCountRow>| {
        page.into_rows()
            .into_iter()
            .map(|row| {
                let AddressCountRow { address, messages } = row;
                let messages =
                    u64::try_from(messages).unwrap_or_else(|_| unreachable!("{messages}"));
                AddressCount { address: address.0, messages }
            })
            .collect()
    };
    Ok(Counts {
        waiting: counted(waiting),
        unhandled: counted(unhandled),
        dead: counted(dead_rows),
        expired: counted(expired),
        more,
    })
}

#[cfg(test)]
mod tests {
    fn policy(tries_max: u16, first_ms: u64, max_ms: u64) -> crate::queries::outbox::Policy {
        crate::queries::outbox::Policy::new(
            tries_max,
            std::time::Duration::from_millis(first_ms),
            std::time::Duration::from_millis(max_ms),
        )
        .unwrap()
    }

    fn pauses(policy: crate::queries::outbox::Policy) -> Vec<Option<u128>> {
        let last = i16::try_from(policy.tries_max()).unwrap();
        (1..=last)
            .map(|tries| {
                crate::queries::outbox::Try::new(tries, policy)
                    .unwrap()
                    .pause()
                    .map(|pause| pause.as_millis())
            })
            .collect()
    }

    #[test]
    fn the_default_pause_doubles_from_a_second_to_ten_minutes_and_none_follows_the_twelfth() {
        let default = crate::queries::outbox::Policy::DEFAULT;
        assert_eq!(default, policy(12, 1_000, 600_000));
        let doubling = [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 600].map(|secs| Some(secs * 1_000));
        assert_eq!(pauses(default), [&doubling[..], &[None]].concat());
    }

    #[test]
    fn a_policy_s_pause_doubles_from_its_first_to_its_longest_and_none_follows_its_last() {
        assert_eq!(pauses(policy(1, 1, 1)), [None]);
        assert_eq!(pauses(policy(4, 3, 10)), [Some(3), Some(6), Some(10), None]);
        assert_eq!(pauses(policy(3, 7, 7)), [Some(7), Some(7), None]);
        let most = pauses(policy(100, 1, 86_400_000));
        assert_eq!(most.len(), 100);
        assert_eq!(most[..3], [Some(1), Some(2), Some(4)]);
        assert_eq!(most[98..], [Some(86_400_000), None]);
    }

    #[test]
    fn a_policy_is_of_one_to_a_hundred_tries_and_pauses_of_whole_milliseconds_up_to_a_day() {
        let millisecond = std::time::Duration::from_millis(1);
        let day = std::time::Duration::from_hours(24);
        let made =
            |tries_max, first, max| crate::queries::outbox::Policy::new(tries_max, first, max);
        assert_eq!(made(1, millisecond, day).map(crate::queries::outbox::Policy::tries_max), Ok(1));
        assert_eq!(made(100, day, day).map(crate::queries::outbox::Policy::tries_max), Ok(100));
        let refused = [
            (made(0, millisecond, day), "0 tries, where a policy takes 1 to 100"),
            (made(101, millisecond, day), "101 tries, where a policy takes 1 to 100"),
            (
                made(2, std::time::Duration::ZERO, day),
                "a first pause of 0ns, short of the 1ms at least",
            ),
            (
                made(2, millisecond, day + millisecond),
                "a longest pause of 86400.001s, past the 86400s at most",
            ),
            (
                made(2, millisecond * 3, millisecond * 2),
                "a first pause of 3ms, past the longest of 2ms",
            ),
            (
                made(2, std::time::Duration::from_micros(1_500), day),
                "a pause of 1.5ms, which isn't whole milliseconds",
            ),
            (
                made(2, millisecond, day.checked_sub(std::time::Duration::from_nanos(1)).unwrap()),
                "a pause of 86399.999999999s, which isn't whole milliseconds",
            ),
        ];
        for (made, said) in refused {
            assert_eq!(made.map_err(|error| error.to_string()), Err(said.to_owned()));
        }
    }

    #[test]
    fn a_policy_is_the_columns_it_is_written_as() {
        let id =
            crate::queries::outbox::MessageId(crate::types::PositiveBigint::try_from(1).unwrap());
        for policy in
            [crate::queries::outbox::Policy::DEFAULT, policy(1, 1, 1), policy(100, 1, 86_400_000)]
        {
            let (tries, first, max) = policy.columns();
            assert_eq!(
                (*tries, *first, *max),
                (
                    i16::try_from(policy.tries_max()).unwrap(),
                    i32::try_from(policy.pause_first().as_millis()).unwrap(),
                    i32::try_from(policy.pause_max().as_millis()).unwrap()
                )
            );
            assert_eq!(crate::queries::outbox::Policy::from_columns(id, tries, first, max), policy);
        }
    }

    #[test]
    fn a_try_is_one_to_its_policy_s_last() {
        let three = policy(3, 1, 1);
        let tries = [i16::MIN, -1, 0, 1, 3, 4, i16::MAX];
        let made = tries.map(|tries| {
            crate::queries::outbox::Try::new(tries, three).map(crate::queries::outbox::Try::get)
        });
        assert_eq!(made, [None, None, None, Some(1), Some(3), None, None]);
        assert_eq!(crate::queries::outbox::Try::new(1, three).unwrap().policy(), three);
    }

    #[test]
    fn a_message_id_is_a_positive_integer_in_digits() {
        let parsed =
            ["1", "42", "9223372036854775807"].map(crate::queries::outbox::MessageId::parse);
        assert_eq!(parsed.map(|id| id.map(|id| *id)), [Some(1), Some(42), Some(i64::MAX)]);
        let refused = ["", "0", "-1", "+1", " 1", "1 ", "1.0", "9223372036854775808", "a"];
        for text in refused {
            assert_eq!(crate::queries::outbox::MessageId::parse(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_claim_expires_buries_releases_and_claims_sixty_four_at_most() {
        assert_eq!(crate::queries::outbox::EXPIRED_MAX.get(), 64);
        assert_eq!(crate::queries::outbox::BURIED_MAX.get(), 64);
        assert_eq!(crate::queries::outbox::RELEASED_MAX.get(), 64);
        assert_eq!(crate::queries::outbox::CLAIMED_MAX.get(), 64);
    }

    #[test]
    fn rooms_are_unique_non_empty_addresses_with_room_within_the_claim_bounds() {
        let first = crate::queries::outbox::Address::new("first");
        let second = crate::queries::outbox::Address::new("second");
        let third = crate::queries::outbox::Address::new("third");
        let concurrent = |rows: u16| {
            crate::queries::outbox::Room::Open(crate::queries::outbox::OpenRoom::Concurrent(
                std::num::NonZeroU16::new(rows).unwrap(),
            ))
        };
        let serial = crate::queries::outbox::Room::Open(crate::queries::outbox::OpenRoom::Serial);
        let shared_concurrent =
            crate::queries::outbox::Room::Shared(crate::queries::outbox::Concurrency::Concurrent);
        let shared_serial =
            crate::queries::outbox::Room::Shared(crate::queries::outbox::Concurrency::Serial);
        let full = crate::queries::outbox::Room::Full;
        let entry = |address, room| crate::queries::outbox::AddressRoom { address, room };

        assert!(crate::queries::outbox::Rooms::new(vec![entry(first, concurrent(64))]).is_ok());
        assert!(
            crate::queries::outbox::Rooms::new(vec![entry(first, serial), entry(second, full)])
                .is_ok()
        );
        assert!(
            crate::queries::outbox::Rooms::new(vec![
                entry(first, concurrent(63)),
                entry(second, shared_concurrent),
                entry(third, shared_serial),
            ])
            .is_ok()
        );
        let refused = [
            (
                vec![],
                crate::queries::outbox::RoomsError::Empty,
                "a claim of no address claims nothing",
            ),
            (
                vec![entry(first, full)],
                crate::queries::outbox::RoomsError::AllFull,
                "a claim with no room claims nothing",
            ),
            (
                vec![entry(first, serial), entry(first, full)],
                crate::queries::outbox::RoomsError::SameAddress(first),
                "first named twice",
            ),
            (
                vec![entry(first, concurrent(65))],
                crate::queries::outbox::RoomsError::TooManyRows(65),
                "65 rows requested, past 64",
            ),
            (
                vec![entry(first, concurrent(64)), entry(second, serial)],
                crate::queries::outbox::RoomsError::TooManyRows(65),
                "65 rows requested, past 64",
            ),
            (
                vec![entry(first, concurrent(64)), entry(second, shared_concurrent)],
                crate::queries::outbox::RoomsError::TooManyRows(65),
                "65 rows requested, past 64",
            ),
        ];
        for (entries, expected, said) in refused {
            let error = crate::queries::outbox::Rooms::new(entries).unwrap_err();
            assert_eq!(error, expected);
            assert_eq!(error.to_string(), said);
        }
        let too_many: Vec<_> =
            (0..=crate::queries::outbox::ADDRESSES_MAX).map(|_| entry(first, serial)).collect();
        let error = crate::queries::outbox::Rooms::new(too_many).unwrap_err();
        assert_eq!(
            error,
            crate::queries::outbox::RoomsError::TooManyAddresses(
                crate::queries::outbox::ADDRESSES_MAX + 1
            )
        );
        assert_eq!(error.to_string(), "65 addresses, past 64");
    }

    #[test]
    fn only_a_unique_violation_on_outbox_serial_claimed_maps_to_a_serialization_failure() {
        #[derive(Debug)]
        struct Constraint {
            message: String,
            name: Option<&'static str>,
        }

        impl diesel::result::DatabaseErrorInformation for Constraint {
            fn message(&self) -> &str {
                &self.message
            }

            fn details(&self) -> Option<&str> {
                None
            }

            fn hint(&self) -> Option<&str> {
                None
            }

            fn table_name(&self) -> Option<&str> {
                Some("outbox")
            }

            fn column_name(&self) -> Option<&str> {
                None
            }

            fn constraint_name(&self) -> Option<&str> {
                self.name
            }

            fn statement_position(&self) -> Option<i32> {
                None
            }
        }

        let error = |kind, name| {
            crate::Error::Query(diesel::result::Error::DatabaseError(
                kind,
                Box::new(Constraint { message: String::from("conflict"), name }),
            ))
        };

        let serial = error(
            diesel::result::DatabaseErrorKind::UniqueViolation,
            Some("outbox_serial_claimed"),
        );
        assert!(
            crate::queries::outbox::map_serial_claim_conflict(serial).is_serialization_failure()
        );

        let other_unique =
            error(diesel::result::DatabaseErrorKind::UniqueViolation, Some("outbox_pkey"));
        assert!(
            !crate::queries::outbox::map_serial_claim_conflict(other_unique)
                .is_serialization_failure()
        );

        let check =
            error(diesel::result::DatabaseErrorKind::CheckViolation, Some("outbox_serial_claimed"));
        assert!(
            !crate::queries::outbox::map_serial_claim_conflict(check).is_serialization_failure()
        );
    }

    #[test]
    fn a_revive_of_an_address_takes_a_thousand_at_most_and_a_list_a_hundred() {
        assert_eq!(crate::queries::outbox::REVIVED_MAX.get(), 1000);
        assert_eq!(crate::queries::outbox::DEAD_LISTED_MAX.get(), 100);
    }

    #[test]
    fn a_count_gives_as_many_addresses_as_a_release_takes() {
        assert_eq!(crate::queries::outbox::COUNTED_ADDRESSES_MAX.get(), 64);
        assert_eq!(
            usize::from(crate::queries::outbox::COUNTED_ADDRESSES_MAX.get()),
            crate::queries::outbox::ADDRESSES_MAX
        );
    }

    #[test]
    fn a_time_to_live_is_whole_seconds_from_a_second_to_a_week() {
        let least = std::time::Duration::from_secs(1);
        assert_eq!(crate::queries::outbox::TimeToLive::new(least).get(), least);
        let most = std::time::Duration::from_hours(168);
        assert_eq!(crate::queries::outbox::TimeToLive::new(most).get(), most);
    }

    #[test]
    #[should_panic = "a time to live of a second at least"]
    fn no_time_to_live_is_refused() {
        let _ = crate::queries::outbox::TimeToLive::new(std::time::Duration::ZERO);
    }

    #[test]
    #[should_panic = "a time to live of a week at most"]
    fn a_time_to_live_past_a_week_is_refused() {
        let _ = crate::queries::outbox::TimeToLive::new(
            std::time::Duration::from_hours(168) + std::time::Duration::from_secs(1),
        );
    }

    #[test]
    #[should_panic = "a time to live is whole seconds"]
    fn a_time_to_live_of_part_of_a_second_is_refused() {
        let _ = crate::queries::outbox::TimeToLive::new(
            std::time::Duration::from_secs(2) + std::time::Duration::from_nanos(1),
        );
    }

    #[test]
    fn a_failure_puts_back_until_the_expiry_or_the_last_try_whichever_comes_first() {
        let now = time::OffsetDateTime::UNIX_EPOCH + time::Duration::hours(1);
        let (first, last) = (
            crate::queries::outbox::Try::new(1, crate::queries::outbox::Policy::DEFAULT).unwrap(),
            crate::queries::outbox::Try::new(12, crate::queries::outbox::Policy::DEFAULT).unwrap(),
        );
        let next = now + time::Duration::SECOND;
        let micro = time::Duration::MICROSECOND;
        let lasting = crate::queries::outbox::Expiry::Lasting;
        let expiring = crate::queries::outbox::Expiry::Expiring;

        assert_eq!(
            crate::queries::outbox::after_failure(first, lasting, now),
            crate::queries::outbox::AfterFailure::Retry { at: next }
        );
        assert_eq!(
            crate::queries::outbox::after_failure(last, lasting, now),
            crate::queries::outbox::AfterFailure::Dead
        );
        let retried = crate::queries::outbox::after_failure(first, expiring(next + micro), now);
        assert_eq!(retried, crate::queries::outbox::AfterFailure::Retry { at: next });
        assert_eq!(
            crate::queries::outbox::after_failure(first, expiring(next), now),
            crate::queries::outbox::AfterFailure::Expired { by: next }
        );
        assert_eq!(
            crate::queries::outbox::after_failure(first, expiring(now - micro), now),
            crate::queries::outbox::AfterFailure::Expired { by: next }
        );
        assert_eq!(
            crate::queries::outbox::after_failure(last, expiring(now + micro), now),
            crate::queries::outbox::AfterFailure::Dead
        );
        assert_eq!(
            crate::queries::outbox::after_failure(last, expiring(now), now),
            crate::queries::outbox::AfterFailure::Expired { by: now }
        );
    }

    #[test]
    fn an_expiry_comes_from_a_matching_kind_and_timestamp() {
        let id =
            crate::queries::outbox::MessageId(crate::types::PositiveBigint::try_from(1).unwrap());
        let at = time::OffsetDateTime::UNIX_EPOCH + time::Duration::hours(1);
        assert_eq!(
            crate::queries::outbox::Expiry::from_columns(
                id,
                crate::queries::outbox::StoredKind::Lasting,
                None
            ),
            crate::queries::outbox::Expiry::Lasting
        );
        assert_eq!(
            crate::queries::outbox::Expiry::from_columns(
                id,
                crate::queries::outbox::StoredKind::Expiring,
                Some(at)
            ),
            crate::queries::outbox::Expiry::Expiring(at)
        );
    }

    #[test]
    #[should_panic = "an expiry at"]
    fn a_lasting_message_with_an_expiry_is_refused() {
        let id =
            crate::queries::outbox::MessageId(crate::types::PositiveBigint::try_from(1).unwrap());
        let _ = crate::queries::outbox::Expiry::from_columns(
            id,
            crate::queries::outbox::StoredKind::Lasting,
            Some(time::OffsetDateTime::UNIX_EPOCH),
        );
    }

    #[test]
    #[should_panic = "an expiring message with no expiry"]
    fn an_expiring_message_with_no_expiry_is_refused() {
        let id =
            crate::queries::outbox::MessageId(crate::types::PositiveBigint::try_from(1).unwrap());
        let _ = crate::queries::outbox::Expiry::from_columns(
            id,
            crate::queries::outbox::StoredKind::Expiring,
            None,
        );
    }

    #[test]
    fn a_stored_kind_reads_its_labels_and_refuses_others() {
        let lookup = || std::num::NonZeroU32::MIN;
        let read = |bytes: &'static [u8]| {
            let value = diesel::pg::PgValue::new(bytes, &lookup);
            <crate::queries::outbox::StoredKind as diesel::deserialize::FromSql<
                crate::schema::sql_types::OutboxKind,
                diesel::pg::Pg,
            >>::from_sql(value)
        };
        assert_eq!(read(b"expiring").unwrap(), crate::queries::outbox::StoredKind::Expiring);
        assert_eq!(read(b"lasting").unwrap(), crate::queries::outbox::StoredKind::Lasting);
        let error = read(b"forever").unwrap_err().to_string();
        assert_eq!(error, "an outbox_kind of \"forever\"");
    }

    #[test]
    fn a_message_id_from_sql_refuses_non_positive_values() {
        let lookup = || std::num::NonZeroU32::MIN;
        let read = |id: i64| {
            let bytes = id.to_be_bytes();
            let value = diesel::pg::PgValue::new(&bytes, &lookup);
            <crate::queries::outbox::MessageId as diesel::deserialize::FromSql<
                diesel::sql_types::BigInt,
                diesel::pg::Pg,
            >>::from_sql(value)
        };
        assert_eq!(*read(1).unwrap(), 1);
        for invalid in [0, -1, i64::MIN] {
            let error = read(invalid).unwrap_err().to_string();
            assert_eq!(error, "an outbox id that is not positive", "{invalid}");
        }
    }

    #[test]
    fn a_claim_holds_for_a_hundred_and_thirty_seconds() {
        assert_eq!(crate::queries::outbox::CLAIM_FOR, std::time::Duration::from_secs(130));
    }

    #[test]
    fn a_payload_is_64_kib_of_json_at_most() {
        assert_eq!(crate::queries::outbox::PAYLOAD_SIZE_MAX, 65_536);
        let most = serde_json::Value::String("x".repeat(65_534));
        assert_eq!(crate::queries::outbox::Payload::new(most.clone()).unwrap().into_value(), most);
        let past = serde_json::Value::String("x".repeat(65_535));
        let past = crate::queries::outbox::Payload::new(past).unwrap_err();
        assert_eq!(past, crate::queries::outbox::PayloadTooLarge(65_537));
        assert_eq!(past.to_string(), "a payload of 65537 bytes, past the 65536 at most");
    }

    #[test]
    fn a_payload_counts_jsonb_integer_expansion_for_scientific_floats() {
        let with =
            |number: f64, pad: usize| serde_json::json!({ "n": number, "pad": "x".repeat(pad) });
        assert!(crate::queries::outbox::Payload::new(with(1e19, 65_501)).is_ok());
        assert_eq!(
            crate::queries::outbox::Payload::new(with(1e19, 65_502)),
            Err(crate::queries::outbox::PayloadTooLarge(65_537))
        );
        assert!(crate::queries::outbox::Payload::new(with(-1e18, 65_501)).is_ok());
        assert_eq!(
            crate::queries::outbox::Payload::new(with(-1e18, 65_502)),
            Err(crate::queries::outbox::PayloadTooLarge(65_537))
        );
        assert!(crate::queries::outbox::Payload::new(with(1e16, 65_504)).is_ok());
        assert_eq!(
            crate::queries::outbox::Payload::new(with(1e16, 65_505)),
            Err(crate::queries::outbox::PayloadTooLarge(65_537))
        );
        assert!(crate::queries::outbox::Payload::new(with(1.5e18, 65_502)).is_ok());
        assert_eq!(
            crate::queries::outbox::Payload::new(with(1.5e18, 65_503)),
            Err(crate::queries::outbox::PayloadTooLarge(65_537))
        );
        assert!(crate::queries::outbox::Payload::new(with(1e20, 65_516)).is_ok());
        assert_eq!(
            crate::queries::outbox::Payload::new(with(1e20, 65_517)),
            Err(crate::queries::outbox::PayloadTooLarge(65_537))
        );
        assert!(crate::queries::outbox::Payload::new(with(1e-6, 65_517)).is_ok());
        assert!(crate::queries::outbox::Payload::new(with(-0.0, 65_517)).is_ok());
        assert_eq!(
            crate::queries::outbox::Payload::new(with(-0.0, 65_518)),
            Err(crate::queries::outbox::PayloadTooLarge(65_537))
        );
        let pair = |a: f64, b: f64, pad: usize| {
            let pad = "x".repeat(pad);
            serde_json::json!({ "a": a, "b": b, "pad": pad })
        };
        assert!(crate::queries::outbox::Payload::new(pair(1e19, -0.0, 65_493)).is_ok());
        assert_eq!(
            crate::queries::outbox::Payload::new(pair(1e19, -0.0, 65_494)),
            Err(crate::queries::outbox::PayloadTooLarge(65_537))
        );
        assert!(
            crate::queries::outbox::Payload::new(pair(1e19, 1.234_567_890_123_456_8e16, 65_479))
                .is_ok()
        );
        assert_eq!(
            crate::queries::outbox::Payload::new(pair(1e19, 1.234_567_890_123_456_8e16, 65_480)),
            Err(crate::queries::outbox::PayloadTooLarge(65_537))
        );
    }

    #[test]
    fn a_payload_from_sql_refuses_values_past_64_kib() {
        let lookup = || std::num::NonZeroU32::MIN;
        let read = |json: &str| {
            let mut bytes = Vec::with_capacity(1 + json.len());
            bytes.push(1);
            bytes.extend_from_slice(json.as_bytes());
            let value = diesel::pg::PgValue::new(&bytes, &lookup);
            <crate::queries::outbox::Payload as diesel::deserialize::FromSql<
                diesel::sql_types::Jsonb,
                diesel::pg::Pg,
            >>::from_sql(value)
        };
        let most = format!("\"{}\"", "x".repeat(65_534));
        assert_eq!(
            read(&most).unwrap().into_value(),
            serde_json::Value::String("x".repeat(65_534))
        );
        let past = format!("\"{}\"", "x".repeat(65_535));
        let error = read(&past).unwrap_err().to_string();
        assert_eq!(error, "a payload of 65537 bytes, past the 65536 at most");
    }

    #[test]
    fn an_outbox_error_from_sql_refuses_empty_nul_and_oversized_text() {
        let lookup = || std::num::NonZeroU32::MIN;
        let read = |text: &[u8]| {
            let value = diesel::pg::PgValue::new(text, &lookup);
            <crate::queries::outbox::OutboxError as diesel::deserialize::FromSql<
                crate::schema::sql_types::OutboxError,
                diesel::pg::Pg,
            >>::from_sql(value)
        };
        assert_eq!(&*read(b"refused").unwrap(), "refused");
        assert_eq!(read(b"").unwrap_err().to_string(), "an outbox_error that is empty");
        assert_eq!(
            read(b"a\0b").unwrap_err().to_string(),
            "an outbox_error that holds a NUL character"
        );
        let most = "x".repeat(crate::queries::outbox::ERROR_SIZE_MAX);
        assert_eq!(&*read(most.as_bytes()).unwrap(), most.as_str());
        let too_long = "x".repeat(crate::queries::outbox::ERROR_SIZE_MAX + 1);
        assert_eq!(
            read(too_long.as_bytes()).unwrap_err().to_string(),
            "an outbox_error of 1025 bytes, past the 1024 at most"
        );
    }

    #[cfg(feature = "testing")]
    #[test]
    fn handled_addresses_are_unique_within_the_bound_and_resolve_only_their_own() {
        let first = crate::queries::outbox::Address::new("first");
        let second = crate::queries::outbox::Address::new("second");
        let handled = crate::queries::outbox::HandledAddresses::new(&[first]).unwrap();
        assert_eq!(
            handled.resolve(first).map(crate::queries::outbox::HandledAddress::get),
            Some(first)
        );
        assert_eq!(handled.resolve(second), None);

        let duplicate = crate::queries::outbox::HandledAddresses::new(&[first, first]).unwrap_err();
        assert_eq!(duplicate, crate::queries::outbox::HandledAddressesError::SameAddress(first));
        assert_eq!(duplicate.to_string(), "first named twice");

        let too_many = vec![first; crate::queries::outbox::ADDRESSES_MAX + 1];
        let error = crate::queries::outbox::HandledAddresses::new(&too_many).unwrap_err();
        assert_eq!(
            error,
            crate::queries::outbox::HandledAddressesError::TooMany(
                crate::queries::outbox::ADDRESSES_MAX + 1
            )
        );
        assert_eq!(error.to_string(), "65 addresses, past 64");
    }

    #[test]
    fn a_cut_is_text_that_the_column_takes() {
        assert_eq!(&*crate::queries::outbox::OutboxError::cut("refused"), "refused");
        assert_eq!(&*crate::queries::outbox::OutboxError::cut("a\0b"), "a\u{FFFD}b");
        assert_eq!(&*crate::queries::outbox::OutboxError::cut(""), "an error with no message");
        let long = "x".repeat(crate::queries::outbox::ERROR_SIZE_MAX + 1);
        assert_eq!(
            &*crate::queries::outbox::OutboxError::cut(&long),
            &long[..crate::queries::outbox::ERROR_SIZE_MAX]
        );
        let across = format!("{}é", "x".repeat(crate::queries::outbox::ERROR_SIZE_MAX - 1));
        assert_eq!(
            &*crate::queries::outbox::OutboxError::cut(&across),
            &across[..crate::queries::outbox::ERROR_SIZE_MAX - 1]
        );
    }
}
