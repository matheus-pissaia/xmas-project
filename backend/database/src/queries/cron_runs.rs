use crate::Run as _;
use diesel::expression_methods::ExpressionMethods as _;
use std::io::Write as _;

use diesel::query_dsl::QueryDsl as _;

pub const KEY_SIZE_MAX: usize = 64;

pub const ERROR_SIZE_MAX: usize = 1024;

pub const INTERVAL_MIN: std::time::Duration = std::time::Duration::from_millis(1);

pub const INTERVAL_MAX: std::time::Duration = std::time::Duration::from_hours(7 * 24);

pub const TIMEOUT_MIN: std::time::Duration = std::time::Duration::from_millis(1);

pub const TIMEOUT_MAX: std::time::Duration = std::time::Duration::from_hours(24);

pub const OVERDUE_AFTER: std::time::Duration = std::time::Duration::from_secs(120);

const _: () =
    assert!(OVERDUE_AFTER.as_micros() > database_runtime::ATTEMPTS_END_WITHIN.as_micros());

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, diesel::expression::AsExpression,
)]
#[diesel(sql_type = crate::schema::sql_types::CronKey)]
pub struct Key(&'static str);

impl Key {
    #[must_use]
    pub const fn new(key: &'static str) -> Self {
        assert!(Self::is_valid(key), "a cron's key is lowercase words joined by '-'");
        Self(key)
    }

    #[must_use]
    pub const fn is_valid(key: &str) -> bool {
        crate::queries::is_words(key, KEY_SIZE_MAX)
    }

    #[must_use]
    pub const fn get(self) -> &'static str {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyName<'a>(&'a str);

impl<'a> KeyName<'a> {
    #[must_use]
    pub const fn parse(text: &'a str) -> Option<Self> {
        if Key::is_valid(text) { Some(Self(text)) } else { None }
    }

    #[must_use]
    pub const fn as_str(self) -> &'a str {
        self.0
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::CronKey, diesel::pg::Pg> for Key {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interval(std::time::Duration);

impl Interval {
    #[must_use]
    pub const fn new(interval: std::time::Duration) -> Self {
        assert!(interval.as_millis() >= INTERVAL_MIN.as_millis(), "an interval of 1ms at least");
        assert!(interval.as_millis() <= INTERVAL_MAX.as_millis(), "an interval of a week at most");
        assert!(interval.subsec_nanos() % 1_000_000 == 0, "an interval of whole milliseconds");
        Self(interval)
    }

    #[must_use]
    pub const fn get(self) -> std::time::Duration {
        self.0
    }

    #[must_use]
    pub fn slot_of(self, now: time::OffsetDateTime) -> time::OffsetDateTime {
        let since = (now - time::OffsetDateTime::UNIX_EPOCH).whole_nanoseconds();
        assert!(since >= 0, "{now} is before the epoch");
        let interval_nanos = i128::try_from(self.0.as_nanos()).unwrap_or_else(|_| unreachable!());
        assert!(interval_nanos > 0);
        let slot = time::OffsetDateTime::UNIX_EPOCH
            + time::Duration::nanoseconds_i128(since - since.rem_euclid(interval_nanos));
        assert!(slot <= now, "{slot} for {now} every {:?}", self.0);
        assert!(now < slot + self.0, "{slot} for {now} every {:?}", self.0);
        slot
    }

    fn milliseconds(self) -> crate::types::PositiveInteger {
        let milliseconds = i32::try_from(self.0.as_millis()).unwrap_or_else(|_| unreachable!());
        crate::types::PositiveInteger::try_from(milliseconds)
            .unwrap_or_else(|_| unreachable!("{milliseconds}"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeout(std::time::Duration);

impl Timeout {
    #[must_use]
    pub const fn new(timeout: std::time::Duration) -> Self {
        assert!(timeout.as_millis() >= TIMEOUT_MIN.as_millis(), "a timeout of 1ms at least");
        assert!(timeout.as_millis() <= TIMEOUT_MAX.as_millis(), "a timeout of a day at most");
        assert!(timeout.subsec_nanos() % 1_000_000 == 0, "a timeout of whole milliseconds");
        Self(timeout)
    }

    #[must_use]
    pub const fn get(self) -> std::time::Duration {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::CronError)]
pub struct CronError(String);

impl CronError {
    #[must_use]
    pub fn cut(text: &str) -> Self {
        Self(crate::queries::cut(text, ERROR_SIZE_MAX))
    }
}

impl std::ops::Deref for CronError {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::CronError, diesel::pg::Pg> for CronError {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::CronOutcome)]
pub enum Outcome {
    Success,
    Failure,
    Interrupted,
    Abandoned,
}

impl Outcome {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Interrupted => "interrupted",
            Self::Abandoned => "abandoned",
        }
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::CronOutcome, diesel::pg::Pg> for Outcome {
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        out.write_all(self.label().as_bytes())?;
        Ok(diesel::serialize::IsNull::No)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    Success,
    Failure(CronError),
    Interrupted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Finish {
    Closed(Outcome),
    ClosedAlready,
}

impl Ended {
    #[must_use]
    pub const fn outcome(&self) -> Outcome {
        match self {
            Self::Success => Outcome::Success,
            Self::Failure(_) => Outcome::Failure,
            Self::Interrupted => Outcome::Interrupted,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claimed {
    key: Key,
    slot: time::OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotRun {
    Claimed(Claimed),
    Taken,
}

impl SlotRun {
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Claimed(_) => "claimed",
            Self::Taken => "taken",
        }
    }
}

pub const KEYS_MAX: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keys {
    keys: Vec<Key>,
    count: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeysError {
    SameKey(Key),
    TooMany(usize),
}

impl Keys {
    pub fn new(keys: Vec<Key>) -> Result<Self, KeysError> {
        let fits = u16::try_from(keys.len()).ok().filter(|count| usize::from(*count) <= KEYS_MAX);
        let count = fits.ok_or(KeysError::TooMany(keys.len()))?;
        for (index, key) in keys.iter().enumerate() {
            if keys[..index].contains(key) {
                return Err(KeysError::SameKey(*key));
            }
        }
        Ok(Self { keys, count })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub now: time::OffsetDateTime,
    pub slot: time::OffsetDateTime,
    pub run: SlotRun,
    pub abandoned: bool,
}

fn open() -> diesel::dsl::IsNull<crate::schema::cron_runs::finished_at> {
    crate::schema::cron_runs::finished_at.is_null()
}

fn overdue(
    now: crate::TransactionAt,
) -> diesel::dsl::Lt<crate::schema::cron_runs::deadline, time::OffsetDateTime> {
    crate::schema::cron_runs::deadline.lt(now.get() - OVERDUE_AFTER)
}

pub async fn claim(
    connection: &mut crate::WriteConnection<'_>,
    key: Key,
    interval: Interval,
    timeout: Timeout,
) -> Result<Claim, crate::Error> {
    let now = connection.now();
    let slot = interval.slot_of(now.get());
    let overdue = crate::schema::cron_runs::table
        .filter(crate::schema::cron_runs::key.eq(key))
        .filter(open())
        .filter(overdue(now));
    let abandon = diesel::update(overdue).set((
        crate::schema::cron_runs::finished_at.eq(now),
        crate::schema::cron_runs::outcome.eq(Outcome::Abandoned),
        crate::schema::cron_runs::error.eq(None::<CronError>),
    ));
    let abandoned = abandon.execute_at_most_one(connection).await?;
    let insert = diesel::insert_into(crate::schema::cron_runs::table)
        .values((
            crate::schema::cron_runs::key.eq(key),
            crate::schema::cron_runs::interval_ms.eq(interval.milliseconds()),
            crate::schema::cron_runs::slot.eq(slot),
            crate::schema::cron_runs::started_at.eq(now),
            crate::schema::cron_runs::deadline.eq(now.get() + timeout.get()),
            crate::schema::cron_runs::finished_at.eq(None::<crate::TransactionAt>),
            crate::schema::cron_runs::outcome.eq(None::<Outcome>),
            crate::schema::cron_runs::error.eq(None::<CronError>),
        ))
        .on_conflict_do_nothing();
    let claimed = insert.execute_at_most_one(connection).await?;
    let run = if claimed { SlotRun::Claimed(Claimed { key, slot }) } else { SlotRun::Taken };
    Ok(Claim { now: now.get(), slot, run, abandoned })
}

pub async fn abandon_all_overdue(
    connection: &mut crate::WriteConnection<'_>,
    batch: std::num::NonZeroU16,
) -> Result<usize, crate::Error> {
    let now = connection.now();
    let overdue_runs = crate::schema::cron_runs::table
        .select(crate::schema::cron_runs::id)
        .filter(open())
        .filter(overdue(now))
        .order(crate::schema::cron_runs::deadline)
        .for_update()
        .skip_locked();
    let ids: Vec<i64> = overdue_runs.load_page(connection, batch).await?.into_rows();
    if ids.is_empty() {
        return Ok(0);
    }
    let abandon = diesel::update(
        crate::schema::cron_runs::table
            .filter(crate::schema::cron_runs::id.eq_any(&ids))
            .filter(open())
            .filter(overdue(now)),
    )
    .set((
        crate::schema::cron_runs::finished_at.eq(now),
        crate::schema::cron_runs::outcome.eq(Outcome::Abandoned),
        crate::schema::cron_runs::error.eq(None::<CronError>),
    ));
    abandon.execute_exact(connection, ids.len()).await?;
    Ok(ids.len())
}

pub async fn finish(
    connection: &mut crate::WriteConnection<'_>,
    run: &Claimed,
    ended: &Ended,
) -> Result<Finish, crate::Error> {
    let error = match ended {
        Ended::Success => None,
        Ended::Failure(error) => Some(error),
        Ended::Interrupted => return finish_interrupted(connection, run).await,
    };
    let now = connection.now();
    let claimed = crate::schema::cron_runs::table.find((run.key, run.slot)).filter(open());
    let close = diesel::update(claimed).set((
        crate::schema::cron_runs::finished_at.eq(now),
        crate::schema::cron_runs::outcome.eq(ended.outcome()),
        crate::schema::cron_runs::error.eq(error),
    ));
    if close.execute_at_most_one(connection).await? {
        Ok(Finish::Closed(ended.outcome()))
    } else {
        Ok(Finish::ClosedAlready)
    }
}

async fn finish_interrupted(
    connection: &mut crate::WriteConnection<'_>,
    run: &Claimed,
) -> Result<Finish, crate::Error> {
    let now = connection.now();
    let claimed = crate::schema::cron_runs::table.find((run.key, run.slot)).filter(open());
    let outcome = diesel::dsl::case_when::<
        _,
        _,
        diesel::sql_types::Nullable<crate::schema::sql_types::CronOutcome>,
    >(overdue(now), Outcome::Abandoned)
    .otherwise(Outcome::Interrupted);
    let close = diesel::update(claimed)
        .set((
            crate::schema::cron_runs::finished_at.eq(now),
            crate::schema::cron_runs::outcome.eq(outcome),
            crate::schema::cron_runs::error.eq(None::<CronError>),
        ))
        .returning(overdue(now));
    let overdue_closed: Option<bool> = close.get_at_most_one(connection).await?;
    Ok(match overdue_closed {
        Some(true) => Finish::Closed(Outcome::Abandoned),
        Some(false) => Finish::Closed(Outcome::Interrupted),
        None => Finish::ClosedAlready,
    })
}

pub async fn prune_finished_before(
    connection: &mut crate::WriteConnection<'_>,
    before: time::OffsetDateTime,
    batch: std::num::NonZeroU16,
) -> Result<usize, crate::Error> {
    let finished_runs = diesel::alias!(crate::schema::cron_runs as finished_runs);
    let finished_at = finished_runs.field(crate::schema::cron_runs::finished_at);
    let oldest = finished_runs
        .select(finished_runs.field(crate::schema::cron_runs::id))
        .filter(finished_at.lt(before))
        .order(finished_at)
        .limit(i64::from(batch.get()));
    let finished =
        crate::schema::cron_runs::table.filter(crate::schema::cron_runs::id.eq_any(oldest));
    diesel::delete(finished).execute_at_most(connection, usize::from(batch.get())).await
}

#[cfg(test)]
mod tests {
    fn at(seconds: i64, milliseconds: i64) -> time::OffsetDateTime {
        time::OffsetDateTime::UNIX_EPOCH
            + time::Duration::seconds(seconds)
            + time::Duration::milliseconds(milliseconds)
    }

    #[test]
    fn a_slot_starts_where_the_interval_that_the_time_is_in_does_counted_from_the_epoch() {
        let minute = crate::queries::cron_runs::Interval::new(std::time::Duration::from_secs(60));
        assert_eq!(minute.slot_of(at(1_762_600_000, 0)), at(1_762_599_960, 0));
        assert_eq!(minute.slot_of(at(1_762_599_960, 0)), at(1_762_599_960, 0));
        assert_eq!(minute.slot_of(at(1_762_600_019, 999)), at(1_762_599_960, 0));
        let short = crate::queries::cron_runs::Interval::new(std::time::Duration::from_millis(300));
        assert_eq!(short.slot_of(at(10, 499)), at(10, 200));
        assert_eq!(short.slot_of(at(10, 500)), at(10, 500));
        assert_eq!(short.slot_of(at(10, 199)), at(9, 900));
        assert_eq!(
            short.slot_of(time::OffsetDateTime::UNIX_EPOCH),
            time::OffsetDateTime::UNIX_EPOCH
        );
    }

    #[test]
    fn an_interval_is_of_1ms_to_a_week_in_milliseconds() {
        let least = crate::queries::cron_runs::Interval::new(std::time::Duration::from_millis(1));
        assert_eq!((least.get(), *least.milliseconds()), (std::time::Duration::from_millis(1), 1));
        let week =
            crate::queries::cron_runs::Interval::new(std::time::Duration::from_hours(7 * 24));
        assert_eq!(
            (week.get(), *week.milliseconds()),
            (std::time::Duration::from_hours(7 * 24), 604_800_000)
        );
    }

    #[test]
    #[should_panic = "an interval of 1ms at least"]
    fn no_interval_is_refused() {
        let _ = crate::queries::cron_runs::Interval::new(std::time::Duration::ZERO);
    }

    #[test]
    fn a_timeout_is_of_1ms_to_a_day_in_milliseconds() {
        assert_eq!(
            crate::queries::cron_runs::Timeout::new(std::time::Duration::from_millis(1)).get(),
            std::time::Duration::from_millis(1)
        );
        assert_eq!(
            crate::queries::cron_runs::Timeout::new(std::time::Duration::from_hours(24)).get(),
            std::time::Duration::from_hours(24)
        );
    }

    #[test]
    #[should_panic = "a timeout of 1ms at least"]
    fn no_timeout_is_refused() {
        let _ = crate::queries::cron_runs::Timeout::new(std::time::Duration::from_micros(999));
    }

    #[test]
    #[should_panic = "a timeout of a day at most"]
    fn a_timeout_past_a_day_is_refused() {
        let _ = crate::queries::cron_runs::Timeout::new(
            std::time::Duration::from_hours(24) + std::time::Duration::from_millis(1),
        );
    }

    #[test]
    #[should_panic = "a timeout of whole milliseconds"]
    fn a_timeout_of_part_of_a_millisecond_is_refused() {
        let _ = crate::queries::cron_runs::Timeout::new(std::time::Duration::from_micros(1_500));
    }

    #[test]
    fn a_cut_is_text_that_the_column_takes() {
        assert_eq!(&*crate::queries::cron_runs::CronError::cut("refused"), "refused");
        assert_eq!(&*crate::queries::cron_runs::CronError::cut("a\0b"), "a\u{FFFD}b");
        assert_eq!(&*crate::queries::cron_runs::CronError::cut(""), "an error with no message");
        let long = "x".repeat(crate::queries::cron_runs::ERROR_SIZE_MAX + 1);
        assert_eq!(
            &*crate::queries::cron_runs::CronError::cut(&long),
            &long[..crate::queries::cron_runs::ERROR_SIZE_MAX]
        );
        let across = format!("{}é", "x".repeat(crate::queries::cron_runs::ERROR_SIZE_MAX - 1));
        assert_eq!(
            &*crate::queries::cron_runs::CronError::cut(&across),
            &across[..crate::queries::cron_runs::ERROR_SIZE_MAX - 1]
        );
        let exact = "x".repeat(crate::queries::cron_runs::ERROR_SIZE_MAX);
        assert_eq!(&*crate::queries::cron_runs::CronError::cut(&exact), exact);
    }
}
