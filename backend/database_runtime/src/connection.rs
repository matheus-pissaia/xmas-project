#[derive(Debug, Clone, Copy, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = diesel::sql_types::Timestamptz)]
pub struct TransactionAt(time::OffsetDateTime);

const NANOSECONDS_PER_MICROSECOND: u32 = 1_000;

impl TransactionAt {
    pub(crate) fn new(at: time::OffsetDateTime) -> Self {
        let at = at.to_offset(time::UtcOffset::UTC);
        let surplus = at.nanosecond() % NANOSECONDS_PER_MICROSECOND;
        let at = at - time::Duration::nanoseconds(i64::from(surplus));

        assert_eq!(at.nanosecond() % NANOSECONDS_PER_MICROSECOND, 0, "{at}");
        assert_eq!(at.offset(), time::UtcOffset::UTC, "{at}");
        Self(at)
    }

    #[must_use]
    pub const fn get(self) -> time::OffsetDateTime {
        self.0
    }
}

impl diesel::serialize::ToSql<diesel::sql_types::Timestamptz, diesel::pg::Pg> for TransactionAt {
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        assert_eq!(self.0.nanosecond() % NANOSECONDS_PER_MICROSECOND, 0, "{}", self.0);
        diesel::serialize::ToSql::<diesel::sql_types::Timestamptz, diesel::pg::Pg>::to_sql(
            &self.0,
            &mut out.reborrow(),
        )
    }
}

pub(crate) mod sealed {
    pub trait Session: Send {
        fn raw(&mut self) -> &mut crate::Connection;

        fn sent(&mut self);

        fn answered(&mut self);

        fn record_failure(&mut self, error: diesel::result::Error) -> crate::error::Refusal;

        fn standing(&self) -> Standing;

        fn metrics(&self) -> &crate::metrics::Metrics;
    }

    #[derive(Debug, Clone, Copy, PartialEq)]
    pub enum Standing {
        Alive,

        InDoubt,

        Miscounted { least: usize, most: usize, found: crate::Found },

        Aborted(diesel::result::DatabaseErrorKind),
    }

    pub trait Writable: Session {
        fn miscounted(&mut self, expected: &std::ops::RangeInclusive<usize>, found: crate::Found);
    }

    pub trait Runnable<S> {
        const OPERATION: crate::call::Operation;
    }

    pub trait ReadOnly {}

    pub trait Returning {}

    #[diagnostic::on_unimplemented(
        message = "`{Self}` is no shape that `database::Run` gives rows of",
        label = "a tuple of columns, the default select, or a value of a type that `shape.rs` \
                 doesn't list",
        note = "select a `#[derive(Queryable, Selectable)]` struct with `T::as_select()` or \
                `T::as_returning()`, or one value, as `database::queries` says",
        note = "a type of one value that `database::Run` should give rows of goes in \
                `database/src/shape.rs`"
    )]
    pub trait Shape {}
}

impl<From, Select, Distinct, Where, Order, LimitOffset, GroupBy, Having> sealed::ReadOnly
    for diesel::query_builder::SelectStatement<
        From,
        Select,
        Distinct,
        Where,
        Order,
        LimitOffset,
        GroupBy,
        Having,
    >
{
}

impl<SqlType, QuerySource, Backend, GroupBy> sealed::ReadOnly
    for diesel::query_builder::BoxedSelectStatement<'_, SqlType, QuerySource, Backend, GroupBy>
{
}

impl<Table: diesel::query_source::QuerySource, Values, Op, Expression> sealed::Returning
    for diesel::query_builder::InsertStatement<
        Table,
        Values,
        Op,
        diesel::query_builder::ReturningClause<Expression>,
    >
{
}

impl<Table: diesel::query_source::QuerySource, Where, Values, Expression> sealed::Returning
    for diesel::query_builder::UpdateStatement<
        Table,
        Where,
        Values,
        diesel::query_builder::ReturningClause<Expression>,
    >
{
}

impl<Table: diesel::query_source::QuerySource, Where, Expression> sealed::Returning
    for diesel::query_builder::DeleteStatement<
        Table,
        Where,
        diesel::query_builder::ReturningClause<Expression>,
    >
{
}

pub struct ReadConnection<'connection> {
    connection: &'connection mut crate::Connection,
    now: TransactionAt,
    standing: sealed::Standing,
    metrics: &'connection crate::metrics::Metrics,
}

impl<'connection> ReadConnection<'connection> {
    pub(crate) const fn new(
        connection: &'connection mut crate::Connection,
        now: TransactionAt,
        metrics: &'connection crate::metrics::Metrics,
    ) -> Self {
        Self { connection, now, standing: sealed::Standing::Alive, metrics }
    }

    #[must_use]
    pub const fn now(&self) -> TransactionAt {
        self.now
    }
}

pub struct WriteConnection<'connection> {
    read: ReadConnection<'connection>,
}

impl<'connection> WriteConnection<'connection> {
    pub(crate) const fn new(
        connection: &'connection mut crate::Connection,
        now: TransactionAt,
        metrics: &'connection crate::metrics::Metrics,
    ) -> Self {
        Self { read: ReadConnection::new(connection, now, metrics) }
    }
}

impl<'connection> std::ops::Deref for WriteConnection<'connection> {
    type Target = ReadConnection<'connection>;

    fn deref(&self) -> &Self::Target {
        &self.read
    }
}

impl std::ops::DerefMut for WriteConnection<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.read
    }
}

impl sealed::Session for ReadConnection<'_> {
    fn raw(&mut self) -> &mut crate::Connection {
        self.connection
    }

    fn sent(&mut self) {
        if self.standing == sealed::Standing::Alive {
            self.standing = sealed::Standing::InDoubt;
        }
    }

    fn answered(&mut self) {
        if self.standing == sealed::Standing::InDoubt {
            self.standing = sealed::Standing::Alive;
        }
    }

    fn record_failure(&mut self, error: diesel::result::Error) -> crate::error::Refusal {
        let diesel::result::Error::DatabaseError(kind, _) = &error else {
            return crate::error::Refusal::Query(error);
        };
        if let sealed::Standing::Aborted(first) = self.standing {
            return crate::error::Refusal::Aborted { first, own: *kind };
        }
        self.standing = sealed::Standing::Aborted(*kind);
        crate::error::Refusal::Query(error)
    }

    fn standing(&self) -> sealed::Standing {
        self.standing
    }

    fn metrics(&self) -> &crate::metrics::Metrics {
        self.metrics
    }
}

impl sealed::Session for WriteConnection<'_> {
    fn raw(&mut self) -> &mut crate::Connection {
        self.read.raw()
    }

    fn sent(&mut self) {
        self.read.sent();
    }

    fn answered(&mut self) {
        self.read.answered();
    }

    fn record_failure(&mut self, error: diesel::result::Error) -> crate::error::Refusal {
        self.read.record_failure(error)
    }

    fn standing(&self) -> sealed::Standing {
        self.read.standing()
    }

    fn metrics(&self) -> &crate::metrics::Metrics {
        self.read.metrics()
    }
}

impl sealed::Writable for WriteConnection<'_> {
    fn miscounted(&mut self, expected: &std::ops::RangeInclusive<usize>, found: crate::Found) {
        let within = matches!(found, crate::Found::Exactly(rows) if expected.contains(&rows));
        assert!(!within, "{expected:?} {found:?}");
        if matches!(self.read.standing, sealed::Standing::Alive | sealed::Standing::InDoubt) {
            let (least, most) = (*expected.start(), *expected.end());
            self.read.standing = sealed::Standing::Miscounted { least, most, found };
        }
    }
}

impl<Statement> sealed::Runnable<ReadConnection<'_>> for Statement
where
    Statement: diesel::query_builder::AsQuery,
    Statement::Query: sealed::ReadOnly,
{
    const OPERATION: crate::call::Operation = crate::call::Operation::Select;
}

impl<From, Select, Distinct, Where, Order, LimitOffset, GroupBy, Having, Locking>
    sealed::Runnable<WriteConnection<'_>>
    for diesel::query_builder::SelectStatement<
        From,
        Select,
        Distinct,
        Where,
        Order,
        LimitOffset,
        GroupBy,
        Having,
        Locking,
    >
{
    const OPERATION: crate::call::Operation = crate::call::Operation::Select;
}

impl<SqlType, QuerySource, Backend, GroupBy> sealed::Runnable<WriteConnection<'_>>
    for diesel::query_builder::BoxedSelectStatement<'_, SqlType, QuerySource, Backend, GroupBy>
{
    const OPERATION: crate::call::Operation = crate::call::Operation::Select;
}

impl<Table: diesel::query_source::QuerySource, Values, Op, Returning>
    sealed::Runnable<WriteConnection<'_>>
    for diesel::query_builder::InsertStatement<Table, Values, Op, Returning>
{
    const OPERATION: crate::call::Operation = crate::call::Operation::Insert;
}

impl<Table: diesel::query_source::QuerySource, Where, Values, Returning>
    sealed::Runnable<WriteConnection<'_>>
    for diesel::query_builder::UpdateStatement<Table, Where, Values, Returning>
{
    const OPERATION: crate::call::Operation = crate::call::Operation::Update;
}

impl<Table: diesel::query_source::QuerySource, Where, Returning>
    sealed::Runnable<WriteConnection<'_>>
    for diesel::query_builder::DeleteStatement<Table, Where, Returning>
{
    const OPERATION: crate::call::Operation = crate::call::Operation::Delete;
}

type RunResult<Value> = Result<Value, crate::Error>;

pub trait Run<S>: sealed::Runnable<S> + Sized
where
    S: sealed::Session,
{
    #[track_caller]
    fn load_one<'session, 'query, Row>(
        self,
        connection: &'session mut S,
    ) -> impl Future<Output = RunResult<Row>> + Send + use<'session, 'query, Self, S, Row>
    where
        Self: diesel::query_dsl::methods::LimitDsl,
        diesel::dsl::Limit<Self>: Run<S>
            + diesel::query_builder::AsQuery<SqlType: sealed::Shape>
            + diesel_async::methods::LoadQuery<'query, crate::Connection, Row>
            + Send
            + 'query,
        Row: Send,
    {
        let loaded = load_counted(
            self,
            connection,
            1..=1,
            crate::call::Call::here(<Self as sealed::Runnable<S>>::OPERATION),
        );
        async move { Ok(one(loaded.await?)) }
    }

    #[track_caller]
    fn load_at_most_one<'session, 'query, Row>(
        self,
        connection: &'session mut S,
    ) -> impl Future<Output = RunResult<Option<Row>>> + Send + use<'session, 'query, Self, S, Row>
    where
        Self: diesel::query_dsl::methods::LimitDsl,
        diesel::dsl::Limit<Self>: Run<S>
            + diesel::query_builder::AsQuery<SqlType: sealed::Shape>
            + diesel_async::methods::LoadQuery<'query, crate::Connection, Row>
            + Send
            + 'query,
        Row: Send,
    {
        let loaded = load_counted(
            self,
            connection,
            0..=1,
            crate::call::Call::here(<Self as sealed::Runnable<S>>::OPERATION),
        );
        async move { Ok(at_most_one(loaded.await?)) }
    }

    #[track_caller]
    fn load_exact<'session, 'query, Row>(
        self,
        connection: &'session mut S,
        n: u16,
    ) -> impl Future<Output = RunResult<Vec<Row>>> + Send + use<'session, 'query, Self, S, Row>
    where
        Self: diesel::query_dsl::methods::LimitDsl,
        diesel::dsl::Limit<Self>: Run<S>
            + diesel::query_builder::AsQuery<SqlType: sealed::Shape>
            + diesel_async::methods::LoadQuery<'query, crate::Connection, Row>
            + Send
            + 'query,
        Row: Send,
    {
        load_counted(
            self,
            connection,
            n..=n,
            crate::call::Call::here(<Self as sealed::Runnable<S>>::OPERATION),
        )
    }

    #[track_caller]
    fn load_at_most<'session, 'query, Row>(
        self,
        connection: &'session mut S,
        n: u16,
    ) -> impl Future<Output = RunResult<Vec<Row>>> + Send + use<'session, 'query, Self, S, Row>
    where
        Self: diesel::query_dsl::methods::LimitDsl,
        diesel::dsl::Limit<Self>: Run<S>
            + diesel::query_builder::AsQuery<SqlType: sealed::Shape>
            + diesel_async::methods::LoadQuery<'query, crate::Connection, Row>
            + Send
            + 'query,
        Row: Send,
    {
        load_counted(
            self,
            connection,
            0..=n,
            crate::call::Call::here(<Self as sealed::Runnable<S>>::OPERATION),
        )
    }

    #[track_caller]
    fn load_page<'session, 'query, Row>(
        self,
        connection: &'session mut S,
        n: std::num::NonZeroU16,
    ) -> impl Future<Output = RunResult<Page<Row>>> + Send + use<'session, 'query, Self, S, Row>
    where
        Self: diesel::query_dsl::methods::LimitDsl,
        diesel::dsl::Limit<Self>: Run<S>
            + diesel::query_builder::AsQuery<SqlType: sealed::Shape>
            + diesel_async::methods::LoadQuery<'query, crate::Connection, Row>
            + Send
            + 'query,
        Row: Send,
    {
        let call = crate::call::Call::here(<Self as sealed::Runnable<S>>::OPERATION);
        let rows_max = usize::from(n.get());
        let limited = diesel::query_dsl::methods::LimitDsl::limit(self, i64::from(n.get()) + 1);
        async move {
            let (answered, loaded) = load_limited(limited, connection, call).await;
            answered.record(connection.metrics(), loaded.as_ref().err());
            let mut rows = loaded?;
            assert!(rows.len() <= rows_max + 1, "{} rows", rows.len());
            let more = rows.len() > rows_max;
            rows.truncate(rows_max);
            Ok(Page { rows, more })
        }
    }

    #[track_caller]
    fn load_up_to<'session, 'query, Row>(
        self,
        connection: &'session mut S,
        n: std::num::NonZeroU16,
    ) -> impl Future<Output = RunResult<Vec<Row>>> + Send + use<'session, 'query, Self, S, Row>
    where
        Self: diesel::query_dsl::methods::LimitDsl,
        diesel::dsl::Limit<Self>: Run<S>
            + diesel::query_builder::AsQuery<SqlType: sealed::Shape>
            + diesel_async::methods::LoadQuery<'query, crate::Connection, Row>
            + Send
            + 'query,
        Row: Send,
    {
        let call = crate::call::Call::here(<Self as sealed::Runnable<S>>::OPERATION);
        let rows_max = usize::from(n.get());
        let limited = diesel::query_dsl::methods::LimitDsl::limit(self, i64::from(n.get()));
        async move {
            let (answered, loaded) = load_limited(limited, connection, call).await;
            answered.record(connection.metrics(), loaded.as_ref().err());
            let rows = loaded?;
            assert!(rows.len() <= rows_max, "{} rows", rows.len());
            Ok(rows)
        }
    }

    #[track_caller]
    fn get_one<'session, 'query, Row>(
        self,
        connection: &'session mut S,
    ) -> impl Future<Output = RunResult<Row>> + Send + use<'session, 'query, Self, S, Row>
    where
        S: sealed::Writable,
        Self: sealed::Returning
            + diesel::query_builder::AsQuery<SqlType: sealed::Shape>
            + diesel_async::methods::LoadQuery<'query, crate::Connection, Row>
            + Send
            + 'query,
        Row: Send,
    {
        let returned = get_counted(
            self,
            connection,
            1..=1,
            crate::call::Call::here(<Self as sealed::Runnable<S>>::OPERATION),
        );
        async move { Ok(one(returned.await?)) }
    }

    #[track_caller]
    fn get_at_most_one<'session, 'query, Row>(
        self,
        connection: &'session mut S,
    ) -> impl Future<Output = RunResult<Option<Row>>> + Send + use<'session, 'query, Self, S, Row>
    where
        S: sealed::Writable,
        Self: sealed::Returning
            + diesel::query_builder::AsQuery<SqlType: sealed::Shape>
            + diesel_async::methods::LoadQuery<'query, crate::Connection, Row>
            + Send
            + 'query,
        Row: Send,
    {
        let returned = get_counted(
            self,
            connection,
            0..=1,
            crate::call::Call::here(<Self as sealed::Runnable<S>>::OPERATION),
        );
        async move { Ok(at_most_one(returned.await?)) }
    }

    #[track_caller]
    fn get_exact<'session, 'query, Row>(
        self,
        connection: &'session mut S,
        n: u16,
    ) -> impl Future<Output = RunResult<Vec<Row>>> + Send + use<'session, 'query, Self, S, Row>
    where
        S: sealed::Writable,
        Self: sealed::Returning
            + diesel::query_builder::AsQuery<SqlType: sealed::Shape>
            + diesel_async::methods::LoadQuery<'query, crate::Connection, Row>
            + Send
            + 'query,
        Row: Send,
    {
        get_counted(
            self,
            connection,
            n..=n,
            crate::call::Call::here(<Self as sealed::Runnable<S>>::OPERATION),
        )
    }

    #[track_caller]
    fn get_at_most<'session, 'query, Row>(
        self,
        connection: &'session mut S,
        n: u16,
    ) -> impl Future<Output = RunResult<Vec<Row>>> + Send + use<'session, 'query, Self, S, Row>
    where
        S: sealed::Writable,
        Self: sealed::Returning
            + diesel::query_builder::AsQuery<SqlType: sealed::Shape>
            + diesel_async::methods::LoadQuery<'query, crate::Connection, Row>
            + Send
            + 'query,
        Row: Send,
    {
        get_counted(
            self,
            connection,
            0..=n,
            crate::call::Call::here(<Self as sealed::Runnable<S>>::OPERATION),
        )
    }

    #[track_caller]
    fn execute_interval<'session, 'query>(
        self,
        connection: &'session mut S,
        expected: std::ops::RangeInclusive<usize>,
    ) -> impl Future<Output = RunResult<usize>> + Send + use<'session, 'query, Self, S>
    where
        'session: 'query,
        S: sealed::Writable,
        Self: diesel_async::methods::ExecuteDsl<crate::Connection> + Send + 'query,
    {
        assert!(!expected.is_empty(), "{expected:?}");
        let call = crate::call::Call::here(<Self as sealed::Runnable<S>>::OPERATION);
        async move {
            connection.sent();
            let sent = std::time::Instant::now();
            #[expect(
                clippy::disallowed_methods,
                reason = "`Run` is built on it, and counts its rows"
            )]
            let executed = diesel_async::RunQueryDsl::execute(self, connection.raw()).await;
            let answered = call.answered(sent);
            let outcome = settled(connection, executed).and_then(|affected| {
                write_counted(connection, expected, crate::Found::Exactly(affected))
                    .map(|()| affected)
            });
            answered.record(connection.metrics(), outcome.as_ref().err());
            outcome.map_err(crate::Error::from)
        }
    }

    #[track_caller]
    fn execute_one<'session, 'query>(
        self,
        connection: &'session mut S,
    ) -> impl Future<Output = RunResult<()>> + Send + use<'session, 'query, Self, S>
    where
        'session: 'query,
        S: sealed::Writable,
        Self: diesel_async::methods::ExecuteDsl<crate::Connection> + Send + 'query,
    {
        let executed = Run::execute_interval(self, connection, 1..=1);
        async move { executed.await.map(drop) }
    }

    #[track_caller]
    fn execute_at_most_one<'session, 'query>(
        self,
        connection: &'session mut S,
    ) -> impl Future<Output = RunResult<bool>> + Send + use<'session, 'query, Self, S>
    where
        'session: 'query,
        S: sealed::Writable,
        Self: diesel_async::methods::ExecuteDsl<crate::Connection> + Send + 'query,
    {
        let executed = Run::execute_interval(self, connection, 0..=1);
        async move {
            let affected = executed.await?;
            assert!(affected <= 1, "{affected} rows");
            Ok(affected == 1)
        }
    }

    #[track_caller]
    fn execute_exact<'session, 'query>(
        self,
        connection: &'session mut S,
        n: usize,
    ) -> impl Future<Output = RunResult<()>> + Send + use<'session, 'query, Self, S>
    where
        'session: 'query,
        S: sealed::Writable,
        Self: diesel_async::methods::ExecuteDsl<crate::Connection> + Send + 'query,
    {
        let executed = Run::execute_interval(self, connection, n..=n);
        async move { executed.await.map(drop) }
    }

    #[track_caller]
    fn execute_at_most<'session, 'query>(
        self,
        connection: &'session mut S,
        n: usize,
    ) -> impl Future<Output = RunResult<usize>> + Send + use<'session, 'query, Self, S>
    where
        'session: 'query,
        S: sealed::Writable,
        Self: diesel_async::methods::ExecuteDsl<crate::Connection> + Send + 'query,
    {
        Run::execute_interval(self, connection, 0..=n)
    }

    #[track_caller]
    fn execute_command<'session, 'query>(
        self,
        connection: &'session mut S,
    ) -> impl Future<Output = RunResult<()>> + Send + use<'session, 'query, Self, S>
    where
        'session: 'query,
        S: sealed::Writable,
        Self: diesel_async::methods::ExecuteDsl<crate::Connection> + Send + 'query,
    {
        let executed = Run::execute_interval(self, connection, 0..=0);
        async move { executed.await.map(drop) }
    }

    #[track_caller]
    fn execute_any<'session, 'query>(
        self,
        connection: &'session mut S,
    ) -> impl Future<Output = RunResult<usize>> + Send + use<'session, 'query, Self, S>
    where
        'session: 'query,
        S: sealed::Writable,
        Self: diesel_async::methods::ExecuteDsl<crate::Connection> + Send + 'query,
    {
        Run::execute_interval(self, connection, 0..=usize::MAX)
    }
}

fn one<Row>(mut rows: Vec<Row>) -> Row {
    assert_eq!(rows.len(), 1);
    #[expect(clippy::expect_used, reason = "the assertion above")]
    rows.pop().expect("one row")
}

fn at_most_one<Row>(mut rows: Vec<Row>) -> Option<Row> {
    assert!(rows.len() <= 1, "{} rows", rows.len());
    rows.pop()
}

fn widened(expected: &std::ops::RangeInclusive<u16>) -> std::ops::RangeInclusive<usize> {
    usize::from(*expected.start())..=usize::from(*expected.end())
}

fn counted(
    expected: std::ops::RangeInclusive<usize>,
    found: crate::Found,
) -> Result<(), crate::error::Refusal> {
    match found {
        crate::Found::Exactly(rows) if expected.contains(&rows) => Ok(()),
        crate::Found::Exactly(_) | crate::Found::PastMax => {
            Err(crate::error::Refusal::RowCount { expected, found })
        },
    }
}

fn write_counted<S: sealed::Writable>(
    connection: &mut S,
    expected: std::ops::RangeInclusive<usize>,
    found: crate::Found,
) -> Result<(), crate::error::Refusal> {
    let checked = counted(expected, found);
    if let Err(crate::error::Refusal::RowCount { expected, found }) = &checked {
        connection.miscounted(expected, *found);
    }
    checked
}

fn load_counted<'session, 'query, S, Statement, Row>(
    statement: Statement,
    connection: &'session mut S,
    expected: std::ops::RangeInclusive<u16>,
    call: crate::call::Call,
) -> impl Future<Output = RunResult<Vec<Row>>> + Send + use<'session, 'query, S, Statement, Row>
where
    S: sealed::Session,
    Statement: diesel::query_dsl::methods::LimitDsl,
    diesel::dsl::Limit<Statement>:
        diesel_async::methods::LoadQuery<'query, crate::Connection, Row> + Send + 'query,
    Row: Send,
{
    assert!(!expected.is_empty(), "{expected:?}");
    let limit = i64::from(*expected.end()) + 1;
    let limited = diesel::query_dsl::methods::LimitDsl::limit(statement, limit);
    async move {
        let (answered, loaded) = load_limited(limited, connection, call).await;
        let outcome = loaded.and_then(|rows| {
            let rows_max = usize::from(*expected.end());
            assert!(rows.len() <= rows_max + 1, "{} rows", rows.len());
            let found = if rows.len() > rows_max {
                crate::Found::PastMax
            } else {
                crate::Found::Exactly(rows.len())
            };
            counted(widened(&expected), found).map(|()| rows)
        });
        answered.record(connection.metrics(), outcome.as_ref().err());
        outcome.map_err(crate::Error::from)
    }
}

async fn load_limited<'query, S, Statement, Row>(
    statement: Statement,
    connection: &mut S,
    call: crate::call::Call,
) -> (crate::call::Answered, Result<Vec<Row>, crate::error::Refusal>)
where
    S: sealed::Session,
    Statement: diesel_async::methods::LoadQuery<'query, crate::Connection, Row> + Send + 'query,
    Row: Send,
{
    connection.sent();
    let sent = std::time::Instant::now();
    #[expect(clippy::disallowed_methods, reason = "`Run` is built on it, and counts its rows")]
    let loaded = diesel_async::RunQueryDsl::load(statement, connection.raw()).await;
    let answered = call.answered(sent);
    (answered, settled(connection, loaded))
}

fn get_counted<'session, 'query, S, Statement, Row>(
    statement: Statement,
    connection: &'session mut S,
    expected: std::ops::RangeInclusive<u16>,
    call: crate::call::Call,
) -> impl Future<Output = RunResult<Vec<Row>>> + Send + use<'session, 'query, S, Statement, Row>
where
    S: sealed::Writable,
    Statement: sealed::Returning
        + diesel_async::methods::LoadQuery<'query, crate::Connection, Row>
        + Send
        + 'query,
    Row: Send,
{
    assert!(!expected.is_empty(), "{expected:?}");
    async move {
        connection.sent();
        let sent = std::time::Instant::now();
        #[expect(clippy::disallowed_methods, reason = "`Run` is built on it, and counts its rows")]
        let returned =
            match diesel_async::RunQueryDsl::load_stream(statement, connection.raw()).await {
                Ok(stream) => 'read: {
                    let mut stream = std::pin::pin!(stream);
                    let rows_max = *expected.end();
                    let mut rows = Vec::new();
                    let mut came: usize = 0;
                    let mut undecoded = None;
                    for _ in 0..=rows_max {
                        let next = std::future::poll_fn(|context| {
                            futures_core::Stream::poll_next(stream.as_mut(), context)
                        });
                        let Some(row) = next.await else {
                            let found = crate::Found::Exactly(came);
                            break 'read Ok(Returned { rows, found, undecoded });
                        };
                        match row {
                            Ok(row) => rows.push(row),
                            Err(error @ diesel::result::Error::DatabaseError(..)) => {
                                break 'read Err(error);
                            },
                            Err(error) => {
                                if undecoded.is_none() {
                                    undecoded = Some(error);
                                }
                            },
                        }
                        came += 1;
                    }
                    assert_eq!(came, usize::from(rows_max) + 1);
                    Ok(Returned { rows, found: crate::Found::PastMax, undecoded })
                },
                Err(error) => Err(error),
            };
        let answered = call.answered(sent);
        let Returned { rows, found, undecoded } = match returned {
            Ok(returned) => returned,
            Err(error) => {
                let refusal = connection.record_failure(error);
                answered.record(connection.metrics(), Some(&refusal));
                return Err(refusal.into());
            },
        };
        if matches!(found, crate::Found::Exactly(_)) {
            connection.answered();
        }
        let counted = write_counted(connection, widened(&expected), found);
        let outcome = match undecoded {
            Some(error) => Err(crate::error::Refusal::Query(error)),
            None => counted.map(|()| rows),
        };
        answered.record(connection.metrics(), outcome.as_ref().err());
        outcome.map_err(crate::Error::from)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Page<Row> {
    rows: Vec<Row>,
    more: bool,
}

impl<Row> Page<Row> {
    #[must_use]
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    #[must_use]
    pub fn more_after(&self) -> Option<&Row> {
        self.rows.last().filter(|_| self.more)
    }

    #[must_use]
    pub fn into_rows(self) -> Vec<Row> {
        self.rows
    }

    #[must_use]
    pub fn map<Mapped>(self, map: impl FnMut(Row) -> Mapped) -> Page<Mapped> {
        let count = self.rows.len();
        let rows: Vec<Mapped> = self.rows.into_iter().map(map).collect();
        assert_eq!(rows.len(), count);
        Page { rows, more: self.more }
    }

    pub fn try_map<Mapped, E>(
        self,
        map: impl FnMut(Row) -> Result<Mapped, E>,
    ) -> Result<Page<Mapped>, E> {
        let count = self.rows.len();
        let rows = self.rows.into_iter().map(map).collect::<Result<Vec<_>, _>>()?;
        assert_eq!(rows.len(), count);
        Ok(Page { rows, more: self.more })
    }
}

struct Returned<Row> {
    rows: Vec<Row>,
    found: crate::Found,
    undecoded: Option<diesel::result::Error>,
}

pub(crate) fn settled<S: sealed::Session, T>(
    session: &mut S,
    result: Result<T, diesel::result::Error>,
) -> Result<T, crate::error::Refusal> {
    match result {
        Ok(value) => {
            session.answered();
            Ok(value)
        },
        Err(error) => Err(session.record_failure(error)),
    }
}

impl<Statement, S> Run<S> for Statement
where
    Statement: sealed::Runnable<S>,
    S: sealed::Session,
{
}
