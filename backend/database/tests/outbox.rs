#![expect(clippy::disallowed_types, reason = "integration tests use database_runtime")]

use proptest::strategy::Strategy as _;

use database::Run as _;

const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

const WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(10);

const QUIET: std::time::Duration = std::time::Duration::from_millis(500);

const ADDRESS: database::queries::outbox::Address =
    database::queries::outbox::Address::new("a-message");
const OTHER: database::queries::outbox::Address =
    database::queries::outbox::Address::new("another-message");

const LAST: i16 = database::queries::outbox::Policy::DEFAULT.tries_max().cast_signed();

const LASTING: database::queries::outbox::Kind = database::queries::outbox::Kind::Lasting;

const BATCH: std::num::NonZeroU16 = std::num::NonZeroU16::new(4).unwrap();

fn batches(addresses: &[database::queries::outbox::Address]) -> database::queries::outbox::Rooms {
    let batch = |&address| database::queries::outbox::AddressRoom {
        address,
        room: database::queries::outbox::Room::Open(
            database::queries::outbox::OpenRoom::Concurrent(BATCH),
        ),
    };
    database::queries::outbox::Rooms::new(addresses.iter().map(batch).collect())
        .unwrap_or_else(|error| unreachable!("{error}"))
}

fn at(microseconds: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::UNIX_EPOCH
        + time::Duration::seconds(1_762_599_960)
        + time::Duration::microseconds(microseconds)
}

fn micros_of(time: time::OffsetDateTime) -> i64 {
    let microseconds = (time - time::OffsetDateTime::UNIX_EPOCH).whole_microseconds();
    i64::try_from(microseconds).unwrap_or_else(|_| unreachable!("{time}"))
}

fn microseconds(duration: std::time::Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or_else(|_| unreachable!("{duration:?}"))
}

type Failed = Box<dyn std::error::Error + Send + Sync>;

struct Setup {
    test_database: database::testing::TestDatabase,
    database: database_runtime::Database,
    sessions: database_runtime::Sessions,
    microseconds: std::sync::Arc<std::sync::atomic::AtomicI64>,
    client: tokio_postgres::Client,
}

impl Setup {
    async fn new() -> Result<Self, Failed> {
        let test_database = database::testing::test_database().await;
        let microseconds = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(0));
        let database = database_at(&test_database, &microseconds, std::num::NonZeroU16::MIN);
        let (sessions, _close_sessions) =
            database_runtime::Sessions::new(test_database.database_url());
        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await?;
        tokio::spawn(connection);
        let isolation = "SET default_transaction_isolation = 'read committed'";
        client.batch_execute(isolation).await?;
        Ok(Self { test_database, database, sessions, microseconds, client })
    }

    fn at(&self, microseconds: i64) {
        self.microseconds.store(microseconds, std::sync::atomic::Ordering::SeqCst);
    }

    fn reconnect(&mut self) {
        self.database =
            database_at(&self.test_database, &self.microseconds, std::num::NonZeroU16::MIN);
    }

    async fn send(
        &self,
        address: database::queries::outbox::Address,
        payload: serde_json::Value,
    ) -> Result<database::queries::outbox::MessageId, Failed> {
        self.send_kind(address, payload, LASTING).await
    }

    async fn send_serial(
        &self,
        address: database::queries::outbox::Address,
        payload: serde_json::Value,
    ) -> Result<database::queries::outbox::MessageId, Failed> {
        let payload = database::queries::outbox::Payload::new(payload)?;
        let sent = self.database.write(async |connection| {
            database::queries::outbox::send(
                connection,
                address,
                &payload,
                LASTING,
                database::queries::outbox::Policy::DEFAULT,
                database::queries::outbox::Concurrency::Serial,
            )
            .await
        });
        Ok(sent.await?)
    }

    async fn send_kind(
        &self,
        address: database::queries::outbox::Address,
        payload: serde_json::Value,
        kind: database::queries::outbox::Kind,
    ) -> Result<database::queries::outbox::MessageId, Failed> {
        self.send_under(address, payload, kind, database::queries::outbox::Policy::DEFAULT).await
    }

    async fn send_under(
        &self,
        address: database::queries::outbox::Address,
        payload: serde_json::Value,
        kind: database::queries::outbox::Kind,
        policy: database::queries::outbox::Policy,
    ) -> Result<database::queries::outbox::MessageId, Failed> {
        let payload = database::queries::outbox::Payload::new(payload)?;
        let sent = self.database.write(async |connection| {
            database::queries::outbox::send(
                connection,
                address,
                &payload,
                kind,
                policy,
                database::queries::outbox::Concurrency::Concurrent,
            )
            .await
        });
        Ok(sent.await?)
    }

    async fn claim(
        &self,
        addresses: &[database::queries::outbox::Address],
    ) -> Result<database::queries::outbox::Claim, database::Error> {
        let rooms = batches(addresses);
        self.database
            .write(async |connection| database::queries::outbox::claim(connection, &rooms).await)
            .await
    }

    async fn claim_of(
        &self,
        rooms: &[database::queries::outbox::AddressRoom],
    ) -> Result<database::queries::outbox::Claim, database::Error> {
        let rooms = database::queries::outbox::Rooms::new(rooms.to_vec())
            .unwrap_or_else(|error| unreachable!("{error}"));
        self.database
            .write(async |connection| database::queries::outbox::claim(connection, &rooms).await)
            .await
    }

    async fn count(
        &self,
        addresses: &[database::queries::outbox::Address],
    ) -> Result<database::queries::outbox::Counts, database::Error> {
        self.database
            .read(async |connection| {
                database::queries::outbox::count_by_state(connection, addresses).await
            })
            .await
    }

    async fn finish(&self, hold: database::queries::outbox::Hold) -> Result<bool, database::Error> {
        self.database
            .write(async |connection| database::queries::outbox::finish(connection, hold).await)
            .await
    }

    async fn fail(
        &self,
        hold: database::queries::outbox::Hold,
        error: &str,
    ) -> Result<database::queries::outbox::PutBack, database::Error> {
        let error = database::queries::outbox::OutboxError::cut(error);
        self.database
            .write(async |connection| {
                database::queries::outbox::fail(connection, hold, &error).await
            })
            .await
    }

    async fn revive(
        &self,
        id: database::queries::outbox::MessageId,
        addresses: &[database::queries::outbox::Address],
    ) -> Result<database::queries::outbox::Revival, database::Error> {
        self.database
            .write(async |connection| {
                database::queries::outbox::revive(connection, id, addresses).await
            })
            .await
    }

    async fn revive_all(
        &self,
        address: database::queries::outbox::Address,
    ) -> Result<Vec<database::queries::outbox::MessageId>, database::Error> {
        let handled = database::queries::outbox::HandledAddresses::new(&[ADDRESS, OTHER])
            .unwrap_or_else(|error| unreachable!("{error}"));
        let address = handled
            .resolve(address)
            .unwrap_or_else(|| unreachable!("{} is not handled", address.get()));
        self.database
            .write(async |connection| {
                database::queries::outbox::revive_all(connection, address).await
            })
            .await
    }

    async fn dead(
        &self,
        address: Option<database::queries::outbox::Address>,
        after: Option<database::queries::outbox::MessageId>,
    ) -> Result<database::queries::outbox::DeadPage, database::Error> {
        self.database
            .read(async |connection| {
                database::queries::outbox::list_dead(connection, address, after).await
            })
            .await
    }

    async fn dead_after_one_try(
        &self,
        address: database::queries::outbox::Address,
        error: &str,
    ) -> Result<database::queries::outbox::MessageId, Failed> {
        let id = self.send_under(address, serde_json::json!({}), LASTING, policy(1, 1, 1)).await?;
        let claim = self.claim(&[address]).await?;
        let claimed = claim.messages.into_iter().find(|claimed| claimed.id() == id);
        let claimed = claimed.ok_or_else(|| format!("{id:?} not claimed"))?;
        let put = self.fail(claimed.hold(), error).await?;
        if put != database::queries::outbox::PutBack::Dead {
            return Err(format!("{id:?}: {put:?}").into());
        }
        Ok(id)
    }

    async fn rows(&self) -> Result<Vec<Row>, Failed> {
        let rows = self
            .client
            .query(
                "SELECT id, address::text, payload::text, attempts::smallint,
                   (EXTRACT(EPOCH FROM available_at) * 1000000)::bigint - $1, claim::text,
                   last_error::text, (EXTRACT(EPOCH FROM dead_at) * 1000000)::bigint - $1,
                   (EXTRACT(EPOCH FROM expires_at) * 1000000)::bigint - $1,
                   (EXTRACT(EPOCH FROM expired_at) * 1000000)::bigint - $1, revivals::integer
                 FROM outbox ORDER BY id",
                &[&micros_of(at(0))],
            )
            .await?;
        let row = |row: &tokio_postgres::Row| -> Result<Row, Failed> {
            Ok(Row {
                id: row.get(0),
                address: row.get(1),
                payload: serde_json::from_str(row.get(2))?,
                attempts: row.get(3),
                available_at: row.get(4),
                claim: row.get::<_, Option<&str>>(5).map(uuid::Uuid::parse_str).transpose()?,
                last_error: row.get(6),
                dead_at: row.get(7),
                expires_at: row.get(8),
                expired_at: row.get(9),
                revivals: row.get(10),
            })
        };
        rows.iter().map(row).collect()
    }

    async fn row(&self, id: database::queries::outbox::MessageId) -> Result<Row, Failed> {
        let rows = self.rows().await?;
        rows.into_iter().find(|row| row.id == *id).ok_or_else(|| format!("no {id:?}").into())
    }
}

fn policy(tries_max: u16, first_ms: u64, max_ms: u64) -> database::queries::outbox::Policy {
    database::queries::outbox::Policy::new(
        tries_max,
        std::time::Duration::from_millis(first_ms),
        std::time::Duration::from_millis(max_ms),
    )
    .unwrap_or_else(|error| unreachable!("{error}"))
}

fn database_at(
    test_database: &database::testing::TestDatabase,
    microseconds: &std::sync::Arc<std::sync::atomic::AtomicI64>,
    connections: std::num::NonZeroU16,
) -> database_runtime::Database {
    let read = std::sync::Arc::clone(microseconds);
    let clock = std::sync::Arc::new(move || at(read.load(std::sync::atomic::Ordering::SeqCst)));
    let (database, _close) = database_runtime::Database::build_with_clock(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", connections, CONNECTION_WAIT_MAX),
        clock,
        database::Budgeting::WhenScoped,
    );
    database
}

#[derive(Debug, Clone, PartialEq)]
struct Row {
    id: i64,
    address: String,
    payload: serde_json::Value,
    attempts: i16,
    available_at: i64,
    claim: Option<uuid::Uuid>,
    last_error: Option<String>,
    dead_at: Option<i64>,
    expires_at: Option<i64>,
    expired_at: Option<i64>,
    revivals: i32,
}

fn one(
    claim: database::queries::outbox::Claim,
) -> Result<database::queries::outbox::Claimed, Vec<database::queries::outbox::Claimed>> {
    let [claimed] = <[database::queries::outbox::Claimed; 1]>::try_from(claim.messages)?;
    Ok(claimed)
}

async fn listening(
    setup: &Setup,
) -> Result<database_runtime::listen::Listener, database_runtime::listen::Error> {
    setup.sessions.listen(database::listen::Channel::Outbox).await
}

async fn notified_soon(
    listener: &mut database_runtime::listen::Listener,
) -> Result<bool, database_runtime::listen::Ended> {
    match tokio::time::timeout(QUIET, listener.notified()).await {
        Ok(notified) => notified.map(|()| true),
        Err(_elapsed) => Ok(false),
    }
}

#[tokio::test]
async fn a_message_sent_in_a_write_that_rolls_back_leaves_no_row_and_wakes_nobody() {
    let setup = Setup::new().await.unwrap();
    let mut listener = listening(&setup).await.unwrap();
    let payload = database::queries::outbox::Payload::new(serde_json::json!({"n": 1})).unwrap();

    let rolled_back = setup.database.write(async |connection| {
        database::queries::outbox::send(
            connection,
            ADDRESS,
            &payload,
            LASTING,
            database::queries::outbox::Policy::DEFAULT,
            database::queries::outbox::Concurrency::Concurrent,
        )
        .await?;
        Err::<(), _>(database::Error::RowCount {
            expected: 1..=1,
            found: database::Found::Exactly(0),
        })
    });
    assert!(rolled_back.await.is_err());
    assert_eq!(setup.rows().await.unwrap(), []);
    assert!(!notified_soon(&mut listener).await.unwrap());

    setup.at(5);
    let sent = setup.database.write(async |connection| {
        let mut ids = Vec::new();
        for _ in 0..3 {
            ids.push(
                database::queries::outbox::send(
                    connection,
                    ADDRESS,
                    &payload,
                    LASTING,
                    database::queries::outbox::Policy::DEFAULT,
                    database::queries::outbox::Concurrency::Concurrent,
                )
                .await?,
            );
        }
        Ok(ids)
    });
    let ids = sent.await.unwrap();
    tokio::time::timeout(WAIT_MAX, listener.notified()).await.unwrap().unwrap();
    assert_eq!(listener.drain().unwrap(), 0);
    assert!(!notified_soon(&mut listener).await.unwrap());

    let rows = setup.rows().await.unwrap();
    let mut expected: Vec<_> = ids
        .iter()
        .map(|id| Row {
            id: **id,
            address: "a-message".to_owned(),
            payload: serde_json::json!({"n": 1}),
            attempts: 0,
            available_at: 5,
            claim: None,
            last_error: None,
            dead_at: None,
            expires_at: None,
            expired_at: None,
            revivals: 0,
        })
        .collect();
    expected.sort_by_key(|row| row.id);
    assert_eq!(rows, expected);
}

#[tokio::test]
async fn each_send_gives_an_id_greater_than_every_one_before_it() {
    let setup = Setup::new().await.unwrap();
    let payload = database::queries::outbox::Payload::new(serde_json::json!({"n": 1})).unwrap();

    let first = setup.send(ADDRESS, serde_json::json!(1)).await.unwrap();
    let gap = std::sync::atomic::AtomicI64::new(0);
    let rolled_back = setup.database.write(async |connection| {
        gap.store(
            *database::queries::outbox::send(
                connection,
                ADDRESS,
                &payload,
                LASTING,
                database::queries::outbox::Policy::DEFAULT,
                database::queries::outbox::Concurrency::Concurrent,
            )
            .await?,
            std::sync::atomic::Ordering::SeqCst,
        );
        Err::<(), _>(database::Error::RowCount {
            expected: 1..=1,
            found: database::Found::Exactly(0),
        })
    });
    assert!(rolled_back.await.is_err());
    let gap = gap.into_inner();
    let together = setup.database.write(async |connection| {
        let second = database::queries::outbox::send(
            connection,
            ADDRESS,
            &payload,
            LASTING,
            database::queries::outbox::Policy::DEFAULT,
            database::queries::outbox::Concurrency::Concurrent,
        )
        .await?;
        let third = database::queries::outbox::send(
            connection,
            OTHER,
            &payload,
            LASTING,
            database::queries::outbox::Policy::DEFAULT,
            database::queries::outbox::Concurrency::Concurrent,
        )
        .await?;
        Ok((second, third))
    });
    let (second, third) = together.await.unwrap();
    let fourth = setup.send(ADDRESS, serde_json::json!(4)).await.unwrap();

    assert!(*first < gap && gap < *second, "{first:?} {gap} {second:?}");
    assert!(second < third && third < fourth, "{second:?} {third:?} {fourth:?}");
    let rows = setup.rows().await.unwrap();
    let ids: Vec<_> = rows.iter().map(|row| row.id).collect();
    assert_eq!(ids, [*first, *second, *third, *fourth]);
}

#[tokio::test]
async fn a_drain_takes_the_notifications_that_came_already() {
    let setup = Setup::new().await.unwrap();
    let mut listener = listening(&setup).await.unwrap();
    for index in 0..3 {
        setup.send(ADDRESS, serde_json::json!(index)).await.unwrap();
    }
    tokio::time::timeout(WAIT_MAX, listener.notified()).await.unwrap().unwrap();
    let mut drained = 0;
    tokio::time::timeout(WAIT_MAX, async {
        while drained < 2 {
            drained += listener.drain().unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(drained, 2);
    assert_eq!(listener.drain().unwrap(), 0);
    assert!(!notified_soon(&mut listener).await.unwrap());
}

#[tokio::test]
async fn a_message_sent_in_an_attempt_that_fails_to_serialize_is_one_row() {
    #[diesel::expression::functions::declare_sql_function]
    extern "SQL" {
        fn fail_with(sqlstate: diesel::sql_types::Text) -> diesel::sql_types::Integer;
    }

    let setup = Setup::new().await.unwrap();
    setup
        .client
        .batch_execute(
            "CREATE FUNCTION fail_with(sqlstate TEXT) RETURNS INT LANGUAGE plpgsql AS $$
             BEGIN
               RAISE EXCEPTION 'failed on purpose' USING ERRCODE = sqlstate;
             END $$",
        )
        .await
        .unwrap();
    let mut listener = listening(&setup).await.unwrap();
    let payload = database::queries::outbox::Payload::new(serde_json::json!({"n": 1})).unwrap();
    let attempts = std::sync::atomic::AtomicUsize::new(0);
    let replaced = std::sync::Mutex::new(None);

    let sent = setup.database.write(async |connection| {
        let id = database::queries::outbox::send(
            connection,
            ADDRESS,
            &payload,
            LASTING,
            database::queries::outbox::Policy::DEFAULT,
            database::queries::outbox::Concurrency::Concurrent,
        )
        .await?;
        if attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            *replaced.lock().unwrap() = Some(id);
            diesel::select(fail_with("40001")).load_one::<i32>(connection).await?;
        }
        Ok(id)
    });
    let id = sent.await.unwrap();

    assert_eq!(attempts.into_inner(), 2);
    let rows = setup.rows().await.unwrap();
    assert_eq!(rows.iter().map(|row| row.id).collect::<Vec<_>>(), [*id]);
    assert!(replaced.into_inner().unwrap().unwrap() < id);
    tokio::time::timeout(WAIT_MAX, listener.notified()).await.unwrap().unwrap();
    assert!(!notified_soon(&mut listener).await.unwrap());
}

#[tokio::test]
async fn a_claim_takes_its_batch_of_what_is_due_and_a_finish_deletes_it_once() {
    let setup = Setup::new().await.unwrap();
    let mut sent = Vec::new();
    for microseconds in 0..6 {
        setup.at(microseconds);
        sent.push(setup.send(ADDRESS, serde_json::json!(microseconds)).await.unwrap());
    }

    setup.at(4);
    let claim = setup.claim(&[ADDRESS]).await.unwrap();
    let ids: Vec<_> = claim.messages.iter().map(database::queries::outbox::Claimed::id).collect();
    let mut first = sent[..4].to_vec();
    first.sort();
    let mut claimed = ids.clone();
    claimed.sort();
    assert_eq!(claimed, first);
    assert!(claim.messages.iter().all(|message| message.tries().get() == 1));
    assert!(claim.messages.iter().all(|message| message.address() == ADDRESS));
    assert_eq!(claim.next_due, Some(at(5)));
    assert_eq!((claim.now, claim.buried), (at(4), 0));
    let rows = setup.rows().await.unwrap();
    let tokens: std::collections::BTreeSet<_> = rows.iter().filter_map(|row| row.claim).collect();
    assert_eq!(tokens.len(), 1);
    for row in rows.iter().filter(|row| first.iter().any(|id| **id == row.id)) {
        assert_eq!(
            (row.attempts, row.available_at),
            (1, 4 + microseconds(database::queries::outbox::CLAIM_FOR)),
            "{row:?}"
        );
    }
    let mut payloads: Vec<_> =
        claim.messages.iter().map(|message| message.payload().as_i64().unwrap()).collect();
    payloads.sort_unstable();
    assert_eq!(payloads, [0, 1, 2, 3]);

    setup.at(5);
    let rest = setup.claim(&[ADDRESS]).await.unwrap();
    let mut rest_ids: Vec<_> =
        rest.messages.iter().map(database::queries::outbox::Claimed::id).collect();
    rest_ids.sort();
    let mut last = sent[4..].to_vec();
    last.sort();
    assert_eq!(rest_ids, last);
    assert_eq!(rest.next_due, Some(at(4) + database::queries::outbox::CLAIM_FOR));
    assert_eq!(setup.claim(&[ADDRESS]).await.unwrap().messages, []);

    let hold = claim.messages[0].hold();
    assert!(setup.finish(hold).await.unwrap());
    assert!(!setup.finish(hold).await.unwrap());
    assert_eq!(setup.rows().await.unwrap().len(), 5);
}

#[tokio::test]
async fn a_claim_takes_only_the_addresses_that_it_names() {
    let setup = Setup::new().await.unwrap();
    let other = setup.send(OTHER, serde_json::json!("other")).await.unwrap();
    setup.at(1);
    let named = setup.send(ADDRESS, serde_json::json!("named")).await.unwrap();

    let claim = setup.claim(&[ADDRESS]).await.unwrap();
    assert_eq!(one(claim.clone()).unwrap().id(), named);
    assert_eq!(claim.next_due, Some(at(1) + database::queries::outbox::CLAIM_FOR));
    let both = setup.claim(&[ADDRESS, OTHER]).await.unwrap();
    let claimed = one(both).unwrap();
    assert_eq!((claimed.id(), claimed.address()), (other, OTHER));
}

fn room(
    address: database::queries::outbox::Address,
    room: database::queries::outbox::Room,
) -> database::queries::outbox::AddressRoom {
    database::queries::outbox::AddressRoom { address, room }
}

fn rows(rows: u16) -> database::queries::outbox::Room {
    let rows = std::num::NonZeroU16::new(rows).unwrap_or_else(|| unreachable!("{rows} rows"));
    database::queries::outbox::Room::Open(database::queries::outbox::OpenRoom::Concurrent(rows))
}

const FULL: database::queries::outbox::Room = database::queries::outbox::Room::Full;
const SERIAL: database::queries::outbox::Room =
    database::queries::outbox::Room::Open(database::queries::outbox::OpenRoom::Serial);

fn ids(claim: &database::queries::outbox::Claim) -> Vec<database::queries::outbox::MessageId> {
    let mut ids: Vec<_> =
        claim.messages.iter().map(database::queries::outbox::Claimed::id).collect();
    ids.sort_unstable();
    ids
}

#[tokio::test]
async fn a_claim_takes_of_each_address_what_it_has_room_for_oldest_first_and_none_of_a_full_one() {
    let setup = Setup::new().await.unwrap();
    let (mut named, mut other) = (Vec::new(), Vec::new());
    for microseconds in 0..3 {
        setup.at(microseconds);
        named.push(setup.send(ADDRESS, serde_json::json!("named")).await.unwrap());
        other.push(setup.send(OTHER, serde_json::json!("other")).await.unwrap());
    }

    let claim = setup.claim_of(&[room(ADDRESS, rows(2)), room(OTHER, FULL)]).await.unwrap();
    assert_eq!(ids(&claim), named[..2]);
    assert_eq!(claim.next_due, Some(at(2) + database::queries::outbox::CLAIM_FOR));
    let claim = setup.claim_of(&[room(ADDRESS, FULL), room(OTHER, rows(4))]).await.unwrap();
    assert_eq!(ids(&claim), other);
    let claim = setup.claim_of(&[room(OTHER, rows(1)), room(ADDRESS, rows(1))]).await.unwrap();
    assert_eq!(ids(&claim), named[2..]);
}

#[tokio::test]
async fn a_serial_address_is_claimed_while_no_claim_of_it_lives_and_one_at_a_time() {
    let setup = Setup::new().await.unwrap();
    let mut sent = Vec::new();
    for microseconds in 0..4 {
        setup.at(microseconds);
        sent.push(setup.send_serial(ADDRESS, serde_json::json!(microseconds)).await.unwrap());
    }
    let other = setup.send(OTHER, serde_json::json!("other")).await.unwrap();
    let held = setup.claim(&[OTHER]).await.unwrap();
    assert_eq!(ids(&held), [other]);

    let serial = [room(ADDRESS, SERIAL)];
    let first = one(setup.claim_of(&serial).await.unwrap()).unwrap();
    assert_eq!(first.id(), sent[0]);
    let held = setup.claim_of(&serial).await.unwrap();
    assert_eq!(
        (held.messages, held.next_due),
        (vec![], Some(at(3) + database::queries::outbox::CLAIM_FOR))
    );
    assert!(setup.finish(first.hold()).await.unwrap());

    let second = one(setup.claim_of(&serial).await.unwrap()).unwrap();
    assert_eq!(second.id(), sent[1]);
    setup.fail(second.hold(), "refused").await.unwrap();
    let third = one(setup.claim_of(&serial).await.unwrap()).unwrap();
    assert_eq!(third.id(), sent[2]);

    setup.at(3 + microseconds(database::queries::outbox::CLAIM_FOR) - 1);
    assert_eq!(setup.claim_of(&serial).await.unwrap().messages, []);
    setup.at(3 + microseconds(database::queries::outbox::CLAIM_FOR));
    let fourth_claim = setup.claim_of(&serial).await.unwrap();
    assert_eq!(fourth_claim.released, 1);
    let fourth = one(fourth_claim).unwrap();
    assert_eq!(fourth.id(), sent[3]);
    let lapsed = setup.row(sent[2]).await.unwrap();
    assert_eq!(
        (lapsed.claim, lapsed.last_error.as_deref()),
        (None, Some("the claim of its try lapsed, as its worker died or ran past it"))
    );
    assert!(!setup.finish(third.hold()).await.unwrap());
    assert_eq!(
        setup.fail(third.hold(), "late").await.unwrap(),
        database::queries::outbox::PutBack::Lost
    );
    assert!(setup.finish(fourth.hold()).await.unwrap());
    let fifth = one(setup.claim_of(&serial).await.unwrap()).unwrap();
    assert_eq!((fifth.id(), fifth.tries().get()), (sent[1], 2));
}

#[tokio::test]
async fn a_serial_address_cannot_hold_two_claims_at_once_even_under_read_committed() {
    let setup = Setup::new().await.unwrap();
    let first = setup.send_serial(ADDRESS, serde_json::json!(1)).await.unwrap();
    let second = setup.send_serial(ADDRESS, serde_json::json!(2)).await.unwrap();
    let claimed = one(setup.claim_of(&[room(ADDRESS, SERIAL)]).await.unwrap()).unwrap();
    assert_eq!(claimed.id(), first);

    let conflict = setup
        .client
        .execute(
            "UPDATE outbox SET attempts = 1, available_at = now() + INTERVAL '130 seconds',
               claim = uuidv7()
             WHERE id = $1",
            &[&*second],
        )
        .await
        .unwrap_err();
    assert_eq!(conflict.code(), Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION));
    assert_eq!(
        conflict.as_db_error().and_then(tokio_postgres::error::DbError::constraint),
        Some("outbox_serial_claimed")
    );
}

#[tokio::test]
async fn a_lapsed_claim_cannot_finish_or_fail_even_before_another_claim_releases_it() {
    let setup = Setup::new().await.unwrap();
    let id = setup.send(ADDRESS, serde_json::json!({})).await.unwrap();
    let first = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap();
    let before = setup.row(id).await.unwrap();

    setup.at(microseconds(database::queries::outbox::CLAIM_FOR));
    assert!(!setup.finish(first.hold()).await.unwrap());
    assert_eq!(
        setup.fail(first.hold(), "late").await.unwrap(),
        database::queries::outbox::PutBack::Lost
    );
    assert_eq!(setup.row(id).await.unwrap(), before);
}

#[tokio::test]
async fn a_lapsed_claim_past_what_a_claim_releases_is_released_across_claims() {
    let setup = Setup::new().await.unwrap();
    let total = usize::from(database::queries::outbox::RELEASED_MAX.get()) + 1;
    let lapsed = format!(
        "INSERT INTO outbox (
           address, payload, created_at, attempts, available_at, claim, tries_max,
           pause_first_ms, pause_max_ms, revivals, kind, concurrency
         ) SELECT 'a-message', '{{}}', due - INTERVAL '1 second', 1,
             CASE n WHEN {total} THEN due - INTERVAL '1 second' ELSE due END,
             uuidv7(), 12, 1000, 600000, 0, 'lasting', 'concurrent'
         FROM generate_series(1, {total}) AS n,
           (SELECT TIMESTAMPTZ '2025-11-08 11:06:00+00') AS at(due)"
    );
    setup.client.batch_execute(&lapsed).await.unwrap();
    setup.at(1);

    let first = setup.claim_of(&[room(ADDRESS, rows(1))]).await.unwrap();
    let released_max = usize::from(database::queries::outbox::RELEASED_MAX.get());
    assert_eq!((first.released, first.messages.len()), (released_max, 1));
    assert!(first.swept_a_full_batch());
    let second = setup.claim_of(&[room(ADDRESS, rows(1))]).await.unwrap();
    assert_eq!((second.released, second.messages.len()), (1, 1));
    assert!(!second.swept_a_full_batch());
    let rows = setup.rows().await.unwrap();
    let claimed_count = rows.iter().filter(|row| row.claim.is_some()).count();
    assert_eq!(claimed_count, 2);
    let error = Some("the claim of its try lapsed, as its worker died or ran past it");
    assert!(rows.iter().all(|row| row.last_error.as_deref() == error), "{rows:?}");
}

#[tokio::test]
async fn a_claim_updates_a_row_s_concurrency_when_an_address_changes_mode() {
    let setup = Setup::new().await.unwrap();
    let mut serial_rows = Vec::new();
    for microseconds in 0..3 {
        setup.at(microseconds);
        serial_rows
            .push(setup.send_serial(ADDRESS, serde_json::json!(microseconds)).await.unwrap());
    }
    let concurrent = setup.claim_of(&[room(ADDRESS, rows(3))]).await.unwrap();
    assert_eq!(ids(&concurrent), serial_rows);
    for message in concurrent.messages {
        assert!(setup.finish(message.hold()).await.unwrap());
    }

    let first = setup.send(OTHER, serde_json::json!(1)).await.unwrap();
    let second = setup.send(OTHER, serde_json::json!(2)).await.unwrap();
    let serial = one(setup.claim_of(&[room(OTHER, SERIAL)]).await.unwrap()).unwrap();
    assert_eq!(serial.id(), first);

    let conflict = setup
        .client
        .execute(
            "UPDATE outbox SET attempts = 1, available_at = now() + INTERVAL '130 seconds',
               claim = uuidv7(), concurrency = 'serial'
             WHERE id = $1",
            &[&*second],
        )
        .await
        .unwrap_err();
    assert_eq!(conflict.code(), Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION));
    assert_eq!(
        conflict.as_db_error().and_then(tokio_postgres::error::DbError::constraint),
        Some("outbox_serial_claimed")
    );
}

#[tokio::test]
async fn a_concurrent_claim_waits_while_a_serial_claim_on_the_address_lives() {
    let setup = Setup::new().await.unwrap();
    let first = setup.send_serial(ADDRESS, serde_json::json!(1)).await.unwrap();
    let second = setup.send_serial(ADDRESS, serde_json::json!(2)).await.unwrap();
    let other = setup.send(OTHER, serde_json::json!(3)).await.unwrap();

    let held = one(setup.claim_of(&[room(ADDRESS, SERIAL)]).await.unwrap()).unwrap();
    assert_eq!(held.id(), first);

    let open_blocked = setup.claim_of(&[room(ADDRESS, rows(2))]).await.unwrap();
    assert_eq!(open_blocked.messages, []);
    assert_eq!(open_blocked.next_due, Some(at(0) + database::queries::outbox::CLAIM_FOR));

    let shared_concurrent =
        database::queries::outbox::Room::Shared(database::queries::outbox::Concurrency::Concurrent);
    let shared_blocked = setup
        .claim_of(&[room(ADDRESS, shared_concurrent), room(OTHER, shared_concurrent)])
        .await
        .unwrap();
    assert_eq!(ids(&shared_blocked), [other]);
    assert!(setup.finish(shared_blocked.messages[0].hold()).await.unwrap());

    assert!(setup.finish(held.hold()).await.unwrap());
    let resumed = setup.claim_of(&[room(ADDRESS, rows(2))]).await.unwrap();
    assert_eq!(ids(&resumed), [second]);
}

#[tokio::test]
async fn a_payload_with_scientific_floats_at_the_64_kib_limit_claims_back_from_postgres() {
    let setup = Setup::new().await.unwrap();
    let positive = setup
        .send(ADDRESS, serde_json::json!({ "n": 1e19, "pad": "x".repeat(65_501) }))
        .await
        .unwrap();
    let negative = setup
        .send(ADDRESS, serde_json::json!({ "n": -1e18, "pad": "x".repeat(65_501) }))
        .await
        .unwrap();
    let fractional = setup
        .send(ADDRESS, serde_json::json!({ "n": 1.5e18, "pad": "x".repeat(65_502) }))
        .await
        .unwrap();
    let shrinking_payload = serde_json::json!({
        "a": 1e19,
        "b": 1.234_567_890_123_456_8e16,
        "pad": "x".repeat(65_479),
    });
    let shrinking = setup.send(ADDRESS, shrinking_payload).await.unwrap();
    let with_neg_zero = setup
        .send(ADDRESS, serde_json::json!({ "a": 1e19, "b": -0.0, "pad": "x".repeat(65_493) }))
        .await
        .unwrap();

    let claim = setup.claim_of(&[room(ADDRESS, rows(5))]).await.unwrap();
    assert_eq!(ids(&claim), [positive, negative, fractional, shrinking, with_neg_zero]);
    for message in claim.messages {
        assert!(setup.finish(message.hold()).await.unwrap());
    }
}

#[tokio::test]
async fn a_claim_respects_its_row_limit_after_analyze_on_an_empty_table() {
    let setup = Setup::new().await.unwrap();
    setup.client.batch_execute("TRUNCATE outbox RESTART IDENTITY; ANALYZE outbox;").await.unwrap();
    let first = setup.send_serial(ADDRESS, serde_json::json!(1)).await.unwrap();
    let second = setup.send_serial(ADDRESS, serde_json::json!(2)).await.unwrap();
    let third = setup.send_serial(ADDRESS, serde_json::json!(3)).await.unwrap();

    let serial = one(setup.claim_of(&[room(ADDRESS, SERIAL)]).await.unwrap()).unwrap();
    assert_eq!(serial.id(), first);
    assert!(setup.finish(serial.hold()).await.unwrap());

    let shared = one(setup.claim_of(&[room(ADDRESS, SHARED_SERIAL)]).await.unwrap()).unwrap();
    assert_eq!(shared.id(), second);
    assert!(setup.finish(shared.hold()).await.unwrap());

    let bounded = one(setup.claim_of(&[room(ADDRESS, rows(1))]).await.unwrap()).unwrap();
    assert_eq!(bounded.id(), third);
    assert!(setup.finish(bounded.hold()).await.unwrap());
}

const SHARED_SERIAL: database::queries::outbox::Room =
    database::queries::outbox::Room::Shared(database::queries::outbox::Concurrency::Serial);

#[tokio::test]
async fn shared_addresses_claim_one_row_oldest_first_across_all_and_skip_held_serial() {
    const THIRD: database::queries::outbox::Address =
        database::queries::outbox::Address::new("third-message");
    const SHARED_CONCURRENT: database::queries::outbox::Room =
        database::queries::outbox::Room::Shared(database::queries::outbox::Concurrency::Concurrent);

    let setup = Setup::new().await.unwrap();
    setup.at(0);
    let serial_first = setup.send_serial(OTHER, serde_json::json!(0)).await.unwrap();
    setup.at(1);
    let serial_second = setup.send_serial(OTHER, serde_json::json!(1)).await.unwrap();
    setup.at(2);
    let concurrent_first = setup.send(ADDRESS, serde_json::json!(2)).await.unwrap();
    setup.at(3);
    let third_first = setup.send_serial(THIRD, serde_json::json!(3)).await.unwrap();

    let all_shared =
        [room(ADDRESS, SHARED_CONCURRENT), room(OTHER, SHARED_SERIAL), room(THIRD, SHARED_SERIAL)];
    let first = one(setup.claim_of(&all_shared).await.unwrap()).unwrap();
    assert_eq!((first.id(), first.address()), (serial_first, OTHER));

    let second = one(setup.claim_of(&all_shared).await.unwrap()).unwrap();
    assert_eq!((second.id(), second.address()), (concurrent_first, ADDRESS));

    let third = one(setup.claim_of(&all_shared).await.unwrap()).unwrap();
    assert_eq!((third.id(), third.address()), (third_first, THIRD));

    assert_eq!(setup.claim_of(&all_shared).await.unwrap().messages, []);

    assert!(setup.finish(first.hold()).await.unwrap());
    let only_serial = [room(OTHER, SHARED_SERIAL), room(THIRD, SHARED_SERIAL)];
    let fourth = one(setup.claim_of(&only_serial).await.unwrap()).unwrap();
    assert_eq!((fourth.id(), fourth.address()), (serial_second, OTHER));
    assert_eq!(setup.claim_of(&only_serial).await.unwrap().messages, []);

    assert!(setup.finish(second.hold()).await.unwrap());
    assert!(setup.finish(third.hold()).await.unwrap());
    assert!(setup.finish(fourth.hold()).await.unwrap());

    setup.at(4);
    let concurrent_second = setup.send(ADDRESS, serde_json::json!(4)).await.unwrap();
    let only_concurrent = [room(ADDRESS, SHARED_CONCURRENT)];
    let fifth_claim = setup.claim_of(&only_concurrent).await.unwrap();
    assert_eq!(fifth_claim.next_due, Some(at(4) + database::queries::outbox::CLAIM_FOR));
    let fifth = one(fifth_claim).unwrap();
    assert_eq!((fifth.id(), fifth.address()), (concurrent_second, ADDRESS));
    assert_eq!(
        setup.row(concurrent_second).await.unwrap().available_at,
        4 + microseconds(database::queries::outbox::CLAIM_FOR)
    );
    assert!(setup.finish(fifth.hold()).await.unwrap());
    assert_eq!(setup.rows().await.unwrap(), []);
}

#[tokio::test]
async fn two_workers_claiming_different_rows_of_a_serial_address_retry_and_take_one() {
    let setup = Setup::new().await.unwrap();
    setup.at(0);
    let first = setup.send_serial(ADDRESS, serde_json::json!(1)).await.unwrap();
    setup.at(1);
    let second = setup.send_serial(ADDRESS, serde_json::json!(2)).await.unwrap();
    setup.at(2);

    let b_claimed = std::sync::Arc::new(tokio::sync::Notify::new());
    let a_blocked = std::sync::Arc::new(tokio::sync::Notify::new());
    let b_attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let a_attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let db_b = database_at(&setup.test_database, &setup.microseconds, std::num::NonZeroU16::MIN);
    let worker_b = tokio::spawn({
        let b_claimed = std::sync::Arc::clone(&b_claimed);
        let a_blocked = std::sync::Arc::clone(&a_blocked);
        let b_attempts = std::sync::Arc::clone(&b_attempts);
        async move {
            db_b.write(async move |connection| {
                let attempt = b_attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let shared =
                    database::queries::outbox::Rooms::new(vec![room(ADDRESS, SHARED_SERIAL)])
                        .unwrap();
                let claim = database::queries::outbox::claim(connection, &shared).await?;
                if attempt == 0 {
                    b_claimed.notify_one();
                    a_blocked.notified().await;
                }
                Ok(claim)
            })
            .await
        }
    });

    tokio::time::timeout(WAIT_MAX, b_claimed.notified()).await.unwrap();

    let db_a = database_at(&setup.test_database, &setup.microseconds, std::num::NonZeroU16::MIN);
    let worker_a = tokio::spawn({
        let a_attempts = std::sync::Arc::clone(&a_attempts);
        async move {
            db_a.write(async move |connection| {
                a_attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let shared =
                    database::queries::outbox::Rooms::new(vec![room(ADDRESS, SHARED_SERIAL)])
                        .unwrap();
                database::queries::outbox::claim(connection, &shared).await
            })
            .await
        }
    });

    let blocked = tokio::time::timeout(std::time::Duration::from_millis(500), async {
        loop {
            let waiting = setup
                .client
                .query(
                    "SELECT 1 FROM pg_stat_activity
                     WHERE datname = current_database()
                       AND wait_event_type = 'Lock'
                       AND wait_event = 'transactionid'",
                    &[],
                )
                .await
                .unwrap();
            if !waiting.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await;
    let second_locked = setup
        .client
        .query("SELECT 1 FROM outbox WHERE id = $1 FOR UPDATE NOWAIT", &[&*second])
        .await;
    a_blocked.notify_one();
    blocked.unwrap();
    let lock_error = second_locked.unwrap_err();
    assert_eq!(lock_error.code(), Some(&tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE));

    let claim_b = tokio::time::timeout(WAIT_MAX, worker_b).await.unwrap().unwrap().unwrap();
    let claim_a = tokio::time::timeout(WAIT_MAX, worker_a).await.unwrap().unwrap().unwrap();
    assert_eq!(b_attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(a_attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(ids(&claim_b), [first]);
    assert_eq!(claim_a.messages, []);
    assert!(setup.finish(claim_b.messages[0].hold()).await.unwrap());
    let next = one(setup.claim_of(&[room(ADDRESS, SHARED_SERIAL)]).await.unwrap()).unwrap();
    assert_eq!(next.id(), second);
}

#[tokio::test]
async fn the_partial_indexes_serve_each_sweep_each_claim_predicate_and_the_expired_count() {
    let setup = Setup::new().await.unwrap();
    setup.client.batch_execute("BEGIN; SET LOCAL enable_seqscan = off;").await.unwrap();
    let uses_index = async |query: &str, index: &str| {
        let plan = setup.client.query(query, &[]).await.unwrap();
        let text: Vec<String> = plan.iter().map(|row| row.get(0)).collect();
        assert!(
            text.iter().any(|line| line.contains(index)),
            "expected {index} in:\n{}",
            text.join("\n")
        );
    };
    uses_index(
        "EXPLAIN SELECT id FROM outbox
         WHERE dead_at IS NULL
           AND expired_at IS NULL
           AND claim IS NOT NULL
           AND available_at <= TIMESTAMPTZ '2025-11-08 11:06:00+00'
           AND (kind = 'lasting' OR expires_at > TIMESTAMPTZ '2025-11-08 11:06:00+00')
           AND attempts >= tries_max
           AND address = ANY(ARRAY['a-message'::outbox_address])
         LIMIT 64",
        "outbox_claimed_of_address",
    )
    .await;
    uses_index(
        "EXPLAIN SELECT id FROM outbox
         WHERE kind = 'expiring'
           AND dead_at IS NULL
           AND expired_at IS NULL
           AND available_at <= TIMESTAMPTZ '2025-11-08 11:06:00+00'
           AND expires_at <= TIMESTAMPTZ '2025-11-08 11:06:00+00'
           AND address = ANY(ARRAY['a-message'::outbox_address])
         LIMIT 64",
        "outbox_expiring",
    )
    .await;
    uses_index(
        "EXPLAIN SELECT id FROM outbox
         WHERE expired_at <= TIMESTAMPTZ '2025-11-08 11:06:00+00'
         LIMIT 128",
        "outbox_expired",
    )
    .await;
    uses_index(
        "EXPLAIN SELECT address, count(*) FROM outbox
         WHERE expired_at IS NOT NULL
         GROUP BY address
         ORDER BY count(*) DESC, address
         LIMIT 65",
        "outbox_expired",
    )
    .await;
    uses_index(
        "EXPLAIN SELECT id FROM outbox
         WHERE address = 'a-message'
           AND claim IS NOT NULL
           AND dead_at IS NULL
           AND expired_at IS NULL",
        "outbox_claimed_of_address",
    )
    .await;
    uses_index(
        "EXPLAIN SELECT id FROM outbox
         WHERE dead_at IS NULL
           AND expired_at IS NULL
           AND claim IS NOT NULL
           AND available_at <= TIMESTAMPTZ '2025-11-08 11:06:00+00'
           AND address = ANY(ARRAY['a-message'::outbox_address])
         LIMIT 64",
        "outbox_claimed_of_address",
    )
    .await;
    uses_index(
        "EXPLAIN SELECT id FROM outbox
         WHERE dead_at IS NULL
           AND expired_at IS NULL
           AND claim IS NULL
           AND available_at <= TIMESTAMPTZ '2025-11-08 11:06:00+00'
           AND address = 'a-message'
         ORDER BY available_at, id
         LIMIT 1",
        "outbox_available_of_address",
    )
    .await;
    setup.client.batch_execute("ROLLBACK;").await.unwrap();
}

#[tokio::test]
async fn a_lapsed_claim_passes_to_the_next_and_the_first_changes_nothing() {
    let setup = Setup::new().await.unwrap();
    let id = setup.send(ADDRESS, serde_json::json!({})).await.unwrap();
    let first = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap();

    setup.at(microseconds(database::queries::outbox::CLAIM_FOR) - 1);
    assert_eq!(setup.claim(&[ADDRESS]).await.unwrap().messages, []);
    setup.at(microseconds(database::queries::outbox::CLAIM_FOR));
    let second_claim = setup.claim(&[ADDRESS]).await.unwrap();
    assert_eq!(second_claim.released, 1);
    let second = one(second_claim).unwrap();
    assert_eq!((second.id(), second.tries().get()), (id, 2));
    let row = setup.row(id).await.unwrap();
    assert_eq!(
        (row.attempts, row.available_at),
        (2, 2 * microseconds(database::queries::outbox::CLAIM_FOR))
    );

    assert!(!setup.finish(first.hold()).await.unwrap());
    assert_eq!(
        setup.fail(first.hold(), "late").await.unwrap(),
        database::queries::outbox::PutBack::Lost
    );
    assert_eq!(setup.row(id).await.unwrap(), row);
    assert!(setup.finish(second.hold()).await.unwrap());
    assert_eq!(setup.rows().await.unwrap(), []);
}

#[tokio::test]
async fn a_failed_try_is_put_back_for_its_pause_and_the_last_leaves_it_dead() {
    let setup = Setup::new().await.unwrap();
    let id = setup.send(ADDRESS, serde_json::json!({})).await.unwrap();
    let mut now = 0;
    for tries in 1..LAST {
        let claimed = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap();
        assert_eq!(claimed.tries().get(), tries);
        now += 1;
        setup.at(now);
        let due = now + microseconds(claimed.tries().pause().unwrap());
        let error = format!("try {tries}");
        assert_eq!(
            setup.fail(claimed.hold(), &error).await.unwrap(),
            database::queries::outbox::PutBack::Retry { at: at(due) }
        );
        let row = setup.row(id).await.unwrap();
        let state = (row.attempts, row.available_at, row.claim, row.last_error, row.dead_at);
        assert_eq!(state, (tries, due, None, Some(error), None));

        setup.at(due - 1);
        assert_eq!(setup.claim(&[ADDRESS]).await.unwrap().messages, []);
        now = due;
        setup.at(now);
    }

    let last = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap();
    assert_eq!(
        last.tries(),
        database::queries::outbox::Try::new(LAST, database::queries::outbox::Policy::DEFAULT)
            .unwrap()
    );
    setup.at(now + 1);
    assert_eq!(
        setup.fail(last.hold(), "the last").await.unwrap(),
        database::queries::outbox::PutBack::Dead
    );
    let row = setup.row(id).await.unwrap();
    let state = (row.attempts, row.claim, row.last_error.as_deref(), row.dead_at);
    assert_eq!(state, (LAST, None, Some("the last"), Some(now + 1)));

    setup.at(now + microseconds(std::time::Duration::from_hours(24 * 365)));
    let claim = setup.claim(&[ADDRESS]).await.unwrap();
    assert_eq!((claim.messages, claim.buried, claim.next_due), (vec![], 0, None));
}

#[tokio::test]
async fn a_last_try_whose_claim_lapses_is_buried_by_the_next_claim() {
    let setup = Setup::new().await.unwrap();
    let id = setup.send(ADDRESS, serde_json::json!({})).await.unwrap();
    let mut now = 0;
    for _ in 1..LAST {
        let claimed = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap();
        now += microseconds(claimed.tries().pause().unwrap());
        setup.fail(claimed.hold(), "failed").await.unwrap();
        setup.at(now);
    }
    let last = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap();
    assert_eq!(
        last.tries(),
        database::queries::outbox::Try::new(LAST, database::queries::outbox::Policy::DEFAULT)
            .unwrap()
    );

    setup.at(now + microseconds(database::queries::outbox::CLAIM_FOR) - 1);
    let early = setup.claim(&[ADDRESS]).await.unwrap();
    assert_eq!((early.messages, early.buried), (vec![], 0));
    setup.at(now + microseconds(database::queries::outbox::CLAIM_FOR));
    let claim = setup.claim(&[ADDRESS]).await.unwrap();
    assert_eq!((claim.messages, claim.buried, claim.next_due), (vec![], 1, None));
    let row = setup.row(id).await.unwrap();
    let error = "the claim of its last try lapsed, as its worker died or ran past it";
    let state = (row.attempts, row.claim, row.last_error.as_deref(), row.dead_at);
    assert_eq!(
        state,
        (LAST, None, Some(error), Some(now + microseconds(database::queries::outbox::CLAIM_FOR)))
    );
    assert!(!setup.finish(last.hold()).await.unwrap());
}

#[tokio::test]
async fn a_last_try_past_what_a_claim_buries_is_never_claimed() {
    let setup = Setup::new().await.unwrap();
    let lapsed = "INSERT INTO outbox (
                     address, payload, created_at, attempts, available_at, claim, tries_max,
                     pause_first_ms, pause_max_ms, revivals, kind, concurrency
                   ) SELECT 'a-message', '{}', due, 12, due, uuidv7(), 12, 1000, 600000, 0,
                     'lasting', 'concurrent'
                   FROM generate_series(1, 65),
                     (SELECT TIMESTAMPTZ '2025-11-08 11:06:00+00') AS at(due)";
    setup.client.batch_execute(lapsed).await.unwrap();
    assert_eq!(setup.rows().await.unwrap()[0].available_at, 0);
    setup.at(1);

    let first = setup.claim(&[ADDRESS]).await.unwrap();
    let buried_max = usize::from(database::queries::outbox::BURIED_MAX.get());
    assert!(first.swept_a_full_batch());
    assert_eq!((first.messages, first.buried), (vec![], buried_max));
    let second = setup.claim(&[ADDRESS]).await.unwrap();
    assert!(!second.swept_a_full_batch());
    assert_eq!((second.messages, second.buried, second.next_due), (vec![], 1, None));
    let rows = setup.rows().await.unwrap();
    assert!(rows.iter().all(|row| row.dead_at.is_some() && row.attempts == LAST), "{rows:?}");
}

const SECOND: database::queries::outbox::TimeToLive =
    database::queries::outbox::TimeToLive::new(std::time::Duration::from_secs(1));

const EXPIRING_IN_A_SECOND: database::queries::outbox::Kind =
    database::queries::outbox::Kind::Expiring(SECOND);

#[tokio::test]
async fn a_message_still_waiting_at_its_expiry_is_never_claimed() {
    let setup = Setup::new().await.unwrap();
    setup.at(5);
    let expiring =
        setup.send_kind(ADDRESS, serde_json::json!("stale"), EXPIRING_IN_A_SECOND).await.unwrap();
    let lasting = setup.send(ADDRESS, serde_json::json!("fresh")).await.unwrap();
    let expires_at = 5 + microseconds(SECOND.get());
    let row = setup.row(expiring).await.unwrap();
    assert_eq!((row.expires_at, row.expired_at), (Some(expires_at), None));

    setup.at(expires_at);
    let claim = setup.claim(&[ADDRESS]).await.unwrap();
    assert_eq!(
        claim.expired,
        [database::queries::outbox::Expired { id: expiring, address: ADDRESS }]
    );
    assert_eq!(claim.buried, 0);
    let claimed = one(claim.clone()).unwrap();
    assert_eq!(claimed.id(), lasting);
    assert_eq!(claim.next_due, Some(at(expires_at) + database::queries::outbox::CLAIM_FOR));
    let row = setup.row(expiring).await.unwrap();
    let state = (row.attempts, row.claim, row.last_error, row.dead_at, row.expired_at);
    assert_eq!(state, (0, None, None, None, Some(expires_at)));
    let counts = setup.count(&[ADDRESS]).await.unwrap();
    let (waiting, expired) = (vec![counted(ADDRESS, 1)], vec![counted(ADDRESS, 1)]);
    assert_eq!(
        counts,
        database::queries::outbox::Counts {
            waiting,
            unhandled: vec![],
            dead: vec![],
            expired,
            more: false
        }
    );

    assert!(setup.finish(claimed.hold()).await.unwrap());
    setup.at(expires_at + microseconds(database::queries::outbox::EXPIRED_KEPT_FOR) - 1);
    let claim = setup.claim(&[ADDRESS]).await.unwrap();
    assert_eq!((claim.messages, claim.expired, claim.next_due), (vec![], vec![], None));
    assert_eq!(setup.row(expiring).await.unwrap().expired_at, Some(expires_at));
}

#[tokio::test]
async fn a_message_that_keeps_failing_expires_before_its_last_try_and_is_not_dead() {
    let setup = Setup::new().await.unwrap();
    let ten = database::queries::outbox::TimeToLive::new(std::time::Duration::from_secs(10));
    let id = setup
        .send_kind(ADDRESS, serde_json::json!({}), database::queries::outbox::Kind::Expiring(ten))
        .await
        .unwrap();
    let expires_at = microseconds(ten.get());
    let mut now = 0;
    let (ended, tries) = loop {
        let claimed = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap();
        let tries = claimed.tries().get();
        now += 1;
        setup.at(now);
        match setup.fail(claimed.hold(), &format!("try {tries}")).await.unwrap() {
            database::queries::outbox::PutBack::Retry { at: due } => {
                let due = micros_of(due) - micros_of(at(0));
                assert!(due < expires_at, "try {tries} put back to {due}");
                assert_eq!(setup.row(id).await.unwrap().available_at, due);
                now = due;
                setup.at(now);
            },
            ended => break (ended, tries),
        }
    };
    assert_eq!((ended, tries), (database::queries::outbox::PutBack::Expired, 4));
    let row = setup.row(id).await.unwrap();
    let state = (row.attempts, row.claim, row.last_error.as_deref(), row.dead_at, row.expired_at);
    assert_eq!(state, (4, None, Some("try 4"), None, Some(now)));

    setup.at(expires_at + microseconds(std::time::Duration::from_hours(1)));
    let claim = setup.claim(&[ADDRESS]).await.unwrap();
    assert_eq!((claim.messages, claim.expired, claim.next_due), (vec![], vec![], None));
}

#[tokio::test]
async fn a_try_that_began_before_the_expiry_runs_past_it_and_is_handled() {
    let setup = Setup::new().await.unwrap();
    let id = setup.send_kind(ADDRESS, serde_json::json!({}), EXPIRING_IN_A_SECOND).await.unwrap();
    let expires_at = microseconds(SECOND.get());
    setup.at(expires_at - 1);
    let claim = setup.claim(&[ADDRESS]).await.unwrap();
    assert_eq!(claim.next_due, None);
    let claimed = one(claim).unwrap();
    assert_eq!(claimed.id(), id);

    setup.at(expires_at + microseconds(std::time::Duration::from_secs(9)));
    let later = setup.claim(&[ADDRESS]).await.unwrap();
    assert_eq!((later.messages, later.expired, later.next_due), (vec![], vec![], None));
    assert!(setup.finish(claimed.hold()).await.unwrap());
    assert_eq!(setup.rows().await.unwrap(), []);
}

#[tokio::test]
async fn a_try_whose_claim_lapses_past_the_expiry_leaves_it_expired() {
    let setup = Setup::new().await.unwrap();
    let id = setup.send_kind(ADDRESS, serde_json::json!({}), EXPIRING_IN_A_SECOND).await.unwrap();
    let first = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap();

    setup.at(microseconds(database::queries::outbox::CLAIM_FOR));
    let claim = setup.claim(&[ADDRESS]).await.unwrap();
    assert_eq!(claim.messages, []);
    assert_eq!(claim.expired, [database::queries::outbox::Expired { id, address: ADDRESS }]);
    let row = setup.row(id).await.unwrap();
    let state = (row.attempts, row.claim, row.dead_at, row.expired_at);
    assert_eq!(state, (1, None, None, Some(microseconds(database::queries::outbox::CLAIM_FOR))));
    let lapsed = "the claim of its try lapsed past its expiry, as its worker died or ran past it";
    assert_eq!(row.last_error.as_deref(), Some(lapsed));
    assert!(!setup.finish(first.hold()).await.unwrap());
    assert_eq!(
        setup.fail(first.hold(), "late").await.unwrap(),
        database::queries::outbox::PutBack::Lost
    );
    assert_eq!(setup.row(id).await.unwrap(), row);
}

#[tokio::test]
async fn a_message_put_back_and_waiting_at_its_expiry_keeps_its_error() {
    let setup = Setup::new().await.unwrap();
    let ten = database::queries::outbox::TimeToLive::new(std::time::Duration::from_secs(10));
    let id = setup
        .send_kind(ADDRESS, serde_json::json!({}), database::queries::outbox::Kind::Expiring(ten))
        .await
        .unwrap();
    let first = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap();
    assert!(matches!(
        setup.fail(first.hold(), "refused").await.unwrap(),
        database::queries::outbox::PutBack::Retry { .. }
    ));

    let expires_at = microseconds(ten.get());
    setup.at(expires_at);
    let claim = setup.claim(&[ADDRESS]).await.unwrap();
    assert_eq!(
        (claim.messages, claim.expired),
        (vec![], vec![database::queries::outbox::Expired { id, address: ADDRESS }])
    );
    let row = setup.row(id).await.unwrap();
    let state = (row.attempts, row.claim, row.last_error.as_deref(), row.dead_at, row.expired_at);
    assert_eq!(state, (1, None, Some("refused"), None, Some(expires_at)));
}

#[tokio::test]
async fn a_last_try_failed_past_its_expiry_leaves_it_expired_and_before_it_dead() {
    let setup = Setup::new().await.unwrap();
    let last_tries = "INSERT INTO outbox (
                        address, payload, created_at, attempts, available_at, last_error,
                        expires_at, tries_max, pause_first_ms, pause_max_ms, revivals, kind,
                        concurrency
                      ) SELECT 'a-message', '{}', due - INTERVAL '1 hour', 11, due, 'refused',
                          due + INTERVAL '1 second', 12, 1000, 600000, 0, 'expiring', 'concurrent'
                      FROM generate_series(1, 2),
                        (SELECT TIMESTAMPTZ '2025-11-08 11:06:00+00') AS at(due)";
    setup.client.batch_execute(last_tries).await.unwrap();
    let claim = setup.claim(&[ADDRESS]).await.unwrap();
    let [early, late] =
        <[database::queries::outbox::Claimed; 2]>::try_from(claim.messages).unwrap();
    let last =
        database::queries::outbox::Try::new(LAST, database::queries::outbox::Policy::DEFAULT)
            .unwrap();
    assert_eq!((early.tries(), late.tries()), (last, last));

    let expires_at = microseconds(SECOND.get());
    setup.at(expires_at - 1);
    assert_eq!(
        setup.fail(early.hold(), "before").await.unwrap(),
        database::queries::outbox::PutBack::Dead
    );
    setup.at(expires_at);
    assert_eq!(
        setup.fail(late.hold(), "after").await.unwrap(),
        database::queries::outbox::PutBack::Expired
    );
    let early = setup.row(early.id()).await.unwrap();
    assert_eq!((early.dead_at, early.expired_at), (Some(expires_at - 1), None));
    let late = setup.row(late.id()).await.unwrap();
    assert_eq!((late.dead_at, late.expired_at), (None, Some(expires_at)));
}

#[tokio::test]
async fn a_last_try_past_what_a_claim_expires_is_neither_buried_nor_claimed() {
    let setup = Setup::new().await.unwrap();
    let expired = format!(
        "INSERT INTO outbox (
           address, payload, created_at, attempts, available_at, claim, expires_at, tries_max,
           pause_first_ms, pause_max_ms, revivals, kind, concurrency
         ) SELECT 'a-message', '{{}}', due - INTERVAL '1 hour', 12, due,
             uuidv7(due - INTERVAL '130 seconds' - clock_timestamp()), due, 12, 1000, 600000, 0,
             'expiring', 'concurrent'
         FROM generate_series(1, {}),
           (SELECT TIMESTAMPTZ '2025-11-08 11:06:00+00') AS at(due)",
        database::queries::outbox::EXPIRED_MAX.get() + 1,
    );
    setup.client.batch_execute(&expired).await.unwrap();
    setup.at(1);
    assert_past_what_a_claim_expires(&setup).await.unwrap();
}

#[tokio::test]
async fn a_message_past_what_a_claim_expires_is_never_claimed() {
    let setup = Setup::new().await.unwrap();
    let expired = format!(
        "INSERT INTO outbox (address, payload, created_at, attempts, available_at, expires_at,
           tries_max, pause_first_ms, pause_max_ms, revivals, kind, concurrency)
         SELECT 'a-message', '{{}}', due - INTERVAL '1 second', 0, due - INTERVAL '1 second', due,
           12, 1000, 600000, 0, 'expiring', 'concurrent'
         FROM generate_series(1, {}),
           (SELECT TIMESTAMPTZ '2025-11-08 11:06:00+00') AS at(due)",
        database::queries::outbox::EXPIRED_MAX.get() + 1,
    );
    setup.client.batch_execute(&expired).await.unwrap();
    setup.at(1);
    assert_past_what_a_claim_expires(&setup).await.unwrap();
}

async fn assert_past_what_a_claim_expires(setup: &Setup) -> Result<(), Failed> {
    let first = setup.claim(&[ADDRESS]).await?;
    assert!(first.swept_a_full_batch());
    let state = (first.messages, first.expired.len(), first.buried, first.next_due);
    assert_eq!(state, (vec![], usize::from(database::queries::outbox::EXPIRED_MAX.get()), 0, None));
    let second = setup.claim(&[ADDRESS]).await?;
    assert!(!second.swept_a_full_batch());
    let state = (second.messages, second.expired.len(), second.buried, second.next_due);
    assert_eq!(state, (vec![], 1, 0, None));
    let rows = setup.rows().await?;
    assert!(rows.iter().all(|row| row.expired_at == Some(1) && row.dead_at.is_none()), "{rows:?}");
    Ok(())
}

#[tokio::test]
async fn an_expired_message_of_any_address_is_purged_once_kept_its_week_and_the_dead_stay() {
    let setup = Setup::new().await.unwrap();
    let dead = setup.dead_after_one_try(ADDRESS, "refused").await.unwrap();
    setup.send_kind(ADDRESS, serde_json::json!("a"), EXPIRING_IN_A_SECOND).await.unwrap();
    setup.send_kind(OTHER, serde_json::json!("b"), EXPIRING_IN_A_SECOND).await.unwrap();
    let expired_at = microseconds(SECOND.get());
    setup.at(expired_at);
    let claim = setup.claim(&[ADDRESS, OTHER]).await.unwrap();
    assert_eq!((claim.expired.len(), claim.purged), (2, 0));

    let week = microseconds(std::time::Duration::from_hours(24 * 7));
    setup.at(expired_at + week - 1);
    assert_eq!(setup.claim(&[ADDRESS]).await.unwrap().purged, 0);
    assert_eq!(setup.rows().await.unwrap().len(), 3);
    setup.at(expired_at + week);
    assert_eq!(setup.claim(&[ADDRESS]).await.unwrap().purged, 2);
    let rows = setup.rows().await.unwrap();
    let ids: Vec<i64> = rows.iter().map(|row| row.id).collect();
    assert_eq!(ids, [*dead]);
    assert_eq!(setup.claim(&[ADDRESS]).await.unwrap().purged, 0);
}

#[tokio::test]
async fn an_expired_message_past_what_a_claim_purges_is_purged_by_the_next() {
    let setup = Setup::new().await.unwrap();
    let expired = format!(
        "INSERT INTO outbox (
           address, payload, created_at, attempts, available_at, expires_at, expired_at,
           tries_max, pause_first_ms, pause_max_ms, revivals, kind, concurrency
         ) SELECT 'a-removed-message', '{{}}', sent, 0, sent, sent + INTERVAL '1 second',
           sent + INTERVAL '1 second', 12, 1000, 600000, 0, 'expiring', 'concurrent'
         FROM generate_series(1, {}),
           (SELECT TIMESTAMPTZ '2025-11-08 11:06:00+00' - INTERVAL '8 days') AS at(sent)",
        database::queries::outbox::PURGED_MAX.get() + 1
    );
    setup.client.batch_execute(&expired).await.unwrap();

    let purged_max = usize::from(database::queries::outbox::PURGED_MAX.get());
    let first = setup.claim(&[ADDRESS]).await.unwrap();
    assert_eq!((first.purged, first.swept_a_full_batch()), (purged_max, true));
    assert_eq!(setup.rows().await.unwrap().len(), 1);
    let second = setup.claim(&[ADDRESS]).await.unwrap();
    assert_eq!((second.purged, second.swept_a_full_batch()), (1, false));
    assert_eq!(setup.rows().await.unwrap(), []);
}

#[tokio::test]
async fn each_message_is_counted_in_its_state_by_the_addresses_handled() {
    let setup = Setup::new().await.unwrap();
    let claimed = setup.send(ADDRESS, serde_json::json!({})).await.unwrap();
    let put_back = setup.send(ADDRESS, serde_json::json!({})).await.unwrap();
    setup.send(OTHER, serde_json::json!({})).await.unwrap();
    let claim = setup.claim(&[ADDRESS]).await.unwrap();
    let ids: std::collections::BTreeSet<_> =
        claim.messages.iter().map(database::queries::outbox::Claimed::id).collect();
    assert_eq!(ids, std::collections::BTreeSet::from([claimed, put_back]));
    let hold = claim.messages.iter().find(|message| message.id() == put_back).unwrap().hold();
    assert!(matches!(
        setup.fail(hold, "refused").await.unwrap(),
        database::queries::outbox::PutBack::Retry { .. }
    ));
    let dead = "INSERT INTO outbox (
                  address, payload, created_at, attempts, available_at, last_error, dead_at,
                  tries_max, pause_first_ms, pause_max_ms, revivals, kind, concurrency
                ) VALUES (
                  'a-message', '{}', now(), 12, now(), 'refused', now(), 12, 1000, 600000, 0,
                  'lasting', 'concurrent'
                )";
    setup.client.batch_execute(dead).await.unwrap();
    let expired = "INSERT INTO outbox (
                     address, payload, created_at, attempts, available_at, expires_at, expired_at,
                     tries_max, pause_first_ms, pause_max_ms, revivals, kind, concurrency
                   ) VALUES ('another-message', '{}', now(), 0, now(), now() + INTERVAL '1 second',
                     now() + INTERVAL '1 second', 12, 1000, 600000, 0, 'expiring', 'concurrent'),
                     ('another-message', '{}', now(), 0, now(), now() + INTERVAL '1 second',
                     now() + INTERVAL '1 second', 12, 1000, 600000, 0, 'expiring', 'concurrent')";
    setup.client.batch_execute(expired).await.unwrap();

    let (dead, expired) = (vec![counted(ADDRESS, 1)], vec![counted(OTHER, 2)]);
    let counts = |waiting, unhandled| database::queries::outbox::Counts {
        waiting,
        unhandled,
        dead: dead.clone(),
        expired: expired.clone(),
        more: false,
    };
    let handled = setup.count(&[ADDRESS]).await.unwrap();
    assert_eq!(handled, counts(vec![counted(ADDRESS, 2)], vec![counted(OTHER, 1)]));
    let each = vec![counted(ADDRESS, 2), counted(OTHER, 1)];
    let both = setup.count(&[ADDRESS, OTHER]).await.unwrap();
    assert_eq!(both, counts(each.clone(), vec![]));
    let none = setup.count(&[]).await.unwrap();
    assert_eq!(none, counts(vec![], each));
}

fn counted(
    address: database::queries::outbox::Address,
    messages: u64,
) -> database::queries::outbox::AddressCount {
    database::queries::outbox::AddressCount { address: address.get().to_owned(), messages }
}

#[tokio::test]
async fn a_state_of_more_addresses_than_a_count_gives_says_so_and_gives_the_most() {
    let setup = Setup::new().await.unwrap();
    let addresses = usize::from(database::queries::outbox::COUNTED_ADDRESSES_MAX.get()) + 1;
    let dead = format!(
        "INSERT INTO outbox (
           address, payload, created_at, attempts, available_at, last_error, dead_at, tries_max,
           pause_first_ms, pause_max_ms, revivals, kind, concurrency
         ) SELECT 'dead-' || n, '{{}}', now(), 12, now(), 'refused', now(), 12, 1000, 600000, 0,
             'lasting', 'concurrent'
         FROM generate_series(1, {addresses}) AS n,
           generate_series(1, CASE n WHEN 1 THEN 2 ELSE 1 END)"
    );
    setup.client.batch_execute(&dead).await.unwrap();

    let counts = setup.count(&[ADDRESS]).await.unwrap();
    assert!(counts.more);
    assert_eq!(
        counts.dead.len(),
        usize::from(database::queries::outbox::COUNTED_ADDRESSES_MAX.get())
    );
    let first =
        database::queries::outbox::AddressCount { address: "dead-1".to_owned(), messages: 2 };
    let second =
        database::queries::outbox::AddressCount { address: "dead-10".to_owned(), messages: 1 };
    assert_eq!(counts.dead[..2], [first, second]);
    let last = counts.dead.last().unwrap();
    assert_eq!((last.address.as_str(), last.messages), ("dead-8", 1));
    assert_eq!((counts.waiting, counts.unhandled, counts.expired), (vec![], vec![], vec![]));
}

#[tokio::test]
async fn one_try_is_dead_after_its_first_failure_and_twenty_still_wait_after_their_twelfth() {
    let setup = Setup::new().await.unwrap();
    let once = setup
        .send_under(ADDRESS, serde_json::json!("once"), LASTING, policy(1, 1, 1))
        .await
        .unwrap();
    let twenty = setup
        .send_under(OTHER, serde_json::json!("twenty"), LASTING, policy(20, 1, 1))
        .await
        .unwrap();

    let claimed = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap();
    assert_eq!((claimed.id(), claimed.tries().get(), claimed.tries().pause()), (once, 1, None));
    assert_eq!(
        setup.fail(claimed.hold(), "the only").await.unwrap(),
        database::queries::outbox::PutBack::Dead
    );
    let row = setup.row(once).await.unwrap();
    assert_eq!(
        (row.attempts, row.dead_at, row.last_error.as_deref()),
        (1, Some(0), Some("the only"))
    );

    let mut now = 0;
    for tries in 1..20 {
        let claimed = one(setup.claim(&[OTHER]).await.unwrap()).unwrap();
        assert_eq!((claimed.id(), claimed.tries().get()), (twenty, tries));
        assert_eq!(
            setup.fail(claimed.hold(), "refused").await.unwrap(),
            database::queries::outbox::PutBack::Retry { at: at(now + 1_000) }
        );
        now += 1_000;
        setup.at(now);
        if tries == 12 {
            let row = setup.row(twenty).await.unwrap();
            assert_eq!(
                (row.attempts, row.available_at, row.claim, row.dead_at),
                (12, now, None, None)
            );
        }
    }
    let last = one(setup.claim(&[OTHER]).await.unwrap()).unwrap();
    assert_eq!((last.tries().get(), last.tries().pause()), (20, None));
    assert_eq!(
        setup.fail(last.hold(), "refused").await.unwrap(),
        database::queries::outbox::PutBack::Dead
    );
    assert_eq!(setup.row(twenty).await.unwrap().attempts, 20);
}

#[tokio::test]
async fn each_message_keeps_the_policy_it_was_sent_under_whatever_its_address_has_since() {
    let setup = Setup::new().await.unwrap();
    let (first, second) = (policy(2, 5, 5), policy(3, 7, 7));
    let before =
        setup.send_under(ADDRESS, serde_json::json!("before"), LASTING, first).await.unwrap();
    let after =
        setup.send_under(ADDRESS, serde_json::json!("after"), LASTING, second).await.unwrap();

    let fail_each = async |expected: [(
        database::queries::outbox::MessageId,
        database::queries::outbox::PutBack,
    ); 2]| {
        let claim = setup.claim(&[ADDRESS]).await.unwrap();
        let mut put = Vec::new();
        for claimed in claim.messages {
            let policy = if claimed.id() == before { first } else { second };
            assert_eq!(claimed.tries().policy(), policy);
            put.push((claimed.id(), setup.fail(claimed.hold(), "refused").await.unwrap()));
        }
        put.sort_by_key(|(id, _)| *id);
        assert_eq!(put, expected);
    };
    fail_each([
        (before, database::queries::outbox::PutBack::Retry { at: at(5_000) }),
        (after, database::queries::outbox::PutBack::Retry { at: at(7_000) }),
    ])
    .await;
    setup.at(7_000);
    fail_each([
        (before, database::queries::outbox::PutBack::Dead),
        (after, database::queries::outbox::PutBack::Retry { at: at(14_000) }),
    ])
    .await;
}

#[tokio::test]
async fn a_revived_message_waits_under_its_id_with_its_error_and_a_fresh_round_of_tries() {
    let setup = Setup::new().await.unwrap();
    let mut listener = listening(&setup).await.unwrap();
    let two = policy(2, 1, 1);
    let id = setup.send_under(ADDRESS, serde_json::json!({"n": 1}), LASTING, two).await.unwrap();
    assert!(notified_soon(&mut listener).await.unwrap());
    let die = async |from: i64| {
        let first = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap();
        assert_eq!((first.id(), first.tries().get(), first.tries().policy()), (id, 1, two));
        setup.fail(first.hold(), "refused").await.unwrap();
        setup.at(from + 1_000);
        let last = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap();
        assert_eq!((last.id(), last.tries().get()), (id, 2));
        let put = setup.fail(last.hold(), "the last").await.unwrap();
        assert_eq!(put, database::queries::outbox::PutBack::Dead);
    };
    die(0).await;
    let dead = database::queries::outbox::Counts {
        waiting: vec![],
        unhandled: vec![],
        dead: vec![counted(ADDRESS, 1)],
        expired: vec![],
        more: false,
    };
    assert_eq!(setup.count(&[ADDRESS]).await.unwrap(), dead);
    assert!(!notified_soon(&mut listener).await.unwrap());

    setup.at(5_000);
    assert_eq!(
        setup.revive(id, &[OTHER, ADDRESS]).await.unwrap(),
        database::queries::outbox::Revival::Revived
    );
    assert!(notified_soon(&mut listener).await.unwrap());
    let row = setup.row(id).await.unwrap();
    let state = (row.attempts, row.available_at, row.claim, row.last_error.as_deref(), row.dead_at);
    assert_eq!((state, row.revivals), ((0, 5_000, None, Some("the last"), None), 1));
    let waiting = database::queries::outbox::Counts {
        waiting: vec![counted(ADDRESS, 1)],
        dead: vec![],
        ..dead.clone()
    };
    assert_eq!(setup.count(&[ADDRESS]).await.unwrap(), waiting);
    assert_eq!(setup.dead(None, None).await.unwrap().messages, []);

    die(5_000).await;
    let row = setup.row(id).await.unwrap();
    assert_eq!((row.attempts, row.dead_at, row.revivals), (2, Some(6_000), 1));
    assert_eq!(
        setup.revive(id, &[ADDRESS]).await.unwrap(),
        database::queries::outbox::Revival::Revived
    );
    assert_eq!(setup.row(id).await.unwrap().revivals, 2);
    let claimed = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap();
    assert_eq!((claimed.id(), claimed.tries().get()), (id, 1));
    assert!(setup.finish(claimed.hold()).await.unwrap());
    assert_eq!(setup.rows().await.unwrap(), []);
}

#[tokio::test]
async fn a_revive_of_a_message_not_dead_past_its_expiry_or_of_another_address_changes_nothing() {
    let setup = Setup::new().await.unwrap();
    let one_try = policy(1, 1, 1);
    let dead_expiring = setup
        .send_under(ADDRESS, serde_json::json!({}), EXPIRING_IN_A_SECOND, one_try)
        .await
        .unwrap();
    let claimed = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap();
    let put = setup.fail(claimed.hold(), "refused").await.unwrap();
    assert_eq!(put, database::queries::outbox::PutBack::Dead);
    let claimed = setup.send(ADDRESS, serde_json::json!({})).await.unwrap();
    assert_eq!(one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap().id(), claimed);
    let dead_of_other = setup.dead_after_one_try(OTHER, "refused").await.unwrap();
    let expired =
        setup.send_kind(OTHER, serde_json::json!({}), EXPIRING_IN_A_SECOND).await.unwrap();
    setup.at(microseconds(SECOND.get()));
    let claim = setup.claim(&[OTHER]).await.unwrap();
    assert_eq!(claim.expired, [database::queries::outbox::Expired { id: expired, address: OTHER }]);
    let waiting = setup.send(ADDRESS, serde_json::json!({})).await.unwrap();
    let before = setup.rows().await.unwrap();

    let none_dead = database::queries::outbox::Revival::NoneDead;
    for id in [waiting, claimed, expired] {
        assert_eq!(setup.revive(id, &[ADDRESS, OTHER]).await.unwrap(), none_dead, "{id:?}");
    }
    let past = database::queries::outbox::Revival::PastItsExpiry {
        expires_at: at(microseconds(SECOND.get())),
    };
    assert_eq!(setup.revive(dead_expiring, &[ADDRESS, OTHER]).await.unwrap(), past);
    assert_eq!(setup.revive(dead_expiring, &[OTHER]).await.unwrap(), none_dead);
    assert_eq!(setup.revive(dead_of_other, &[ADDRESS]).await.unwrap(), none_dead);
    let unsent = database::queries::outbox::MessageId::parse("999").unwrap();
    assert_eq!(setup.revive(unsent, &[ADDRESS, OTHER]).await.unwrap(), none_dead);
    let listed = setup.dead(Some(ADDRESS), None).await.unwrap();
    let expiries: Vec<_> = listed.messages.iter().map(|dead| (dead.id, dead.expiry)).collect();
    assert_eq!(
        expiries,
        [(
            dead_expiring,
            database::queries::outbox::Expiry::Expiring(at(microseconds(SECOND.get())))
        )]
    );
    assert_eq!(listed.now, at(microseconds(SECOND.get())));
    assert_eq!(setup.revive_all(ADDRESS).await.unwrap(), []);
    assert_eq!(setup.rows().await.unwrap(), before);

    assert_eq!(setup.revive_all(OTHER).await.unwrap(), [dead_of_other]);
}

#[tokio::test]
async fn a_revive_of_an_address_takes_its_dead_alone_in_order_a_thousand_at_most() {
    let setup = Setup::new().await.unwrap();
    let dead = "INSERT INTO outbox (
                  address, payload, created_at, attempts, available_at, last_error, dead_at,
                  tries_max, pause_first_ms, pause_max_ms, revivals, kind, concurrency
                ) SELECT CASE n WHEN 2 THEN 'another-message' ELSE 'a-message' END, '{}', due,
                    12, due, 'refused', due, 12, 1000, 600000, 0, 'lasting', 'concurrent'
                FROM generate_series(1, 1002) AS n,
                  (SELECT TIMESTAMPTZ '2025-11-08 11:06:00+00') AS at(due)";
    setup.client.batch_execute(dead).await.unwrap();
    let ids = setup.client.query("SELECT id FROM outbox ORDER BY id", &[]).await.unwrap();
    let ids: Vec<i64> = ids.iter().map(|row| row.get(0)).collect();
    let of_address: Vec<i64> = [&ids[..1], &ids[2..]].concat();
    let mut listener = listening(&setup).await.unwrap();

    let revived = setup.revive_all(ADDRESS).await.unwrap();
    assert_eq!(revived.iter().map(|id| **id).collect::<Vec<_>>(), of_address[..1000]);
    assert!(notified_soon(&mut listener).await.unwrap());
    let revived = setup.revive_all(ADDRESS).await.unwrap();
    assert_eq!(revived.iter().map(|id| **id).collect::<Vec<_>>(), of_address[1000..]);
    assert!(notified_soon(&mut listener).await.unwrap());
    listener.drain().unwrap();
    assert_eq!(setup.revive_all(ADDRESS).await.unwrap(), []);
    assert!(!notified_soon(&mut listener).await.unwrap());

    let counts = setup.count(&[ADDRESS, OTHER]).await.unwrap();
    let state = (counts.waiting, counts.dead, counts.unhandled, counts.expired);
    assert_eq!(
        state,
        (
            vec![counted(ADDRESS, 1001), counted(OTHER, 0)]
                .into_iter()
                .filter(|count| count.messages > 0)
                .collect(),
            vec![counted(OTHER, 1)],
            vec![],
            vec![]
        )
    );
    let rows = setup.rows().await.unwrap();
    assert!(
        rows.iter().all(|row| (row.address == "a-message")
            == (row.dead_at.is_none() && row.attempts == 0 && row.revivals == 1)),
        "{rows:?}"
    );
}

#[tokio::test]
async fn the_dead_are_listed_in_order_a_hundred_at_a_time_with_their_last_error() {
    let setup = Setup::new().await.unwrap();
    let first = setup.dead_after_one_try(ADDRESS, "first refused").await.unwrap();
    setup.at(5);
    let other = setup.dead_after_one_try(OTHER, "other refused").await.unwrap();
    setup.send(ADDRESS, serde_json::json!({})).await.unwrap();

    let page = setup.dead(None, None).await.unwrap();
    let first_dead = database::queries::outbox::Dead {
        id: first,
        address: "a-message".to_owned(),
        created_at: at(0),
        dead_at: at(0),
        attempts: 1,
        revivals: 0,
        last_error: database::queries::outbox::OutboxError::cut("first refused"),
        expiry: database::queries::outbox::Expiry::Lasting,
    };
    let other_dead = database::queries::outbox::Dead {
        id: other,
        address: "another-message".to_owned(),
        created_at: at(5),
        dead_at: at(5),
        last_error: database::queries::outbox::OutboxError::cut("other refused"),
        ..first_dead.clone()
    };
    let listed = database::queries::outbox::DeadPage {
        now: at(5),
        messages: vec![first_dead.clone(), other_dead.clone()],
        more: false,
    };
    assert_eq!(page, listed);
    let of_other = setup.dead(Some(OTHER), None).await.unwrap();
    assert_eq!((of_other.messages, of_other.more), (vec![other_dead.clone()], false));
    let after_first = setup.dead(None, Some(first)).await.unwrap();
    assert_eq!(after_first.messages, std::slice::from_ref(&other_dead));
    assert_eq!(setup.dead(Some(ADDRESS), Some(first)).await.unwrap().messages, []);

    let more = "INSERT INTO outbox (
                  address, payload, created_at, attempts, available_at, last_error, dead_at,
                  tries_max, pause_first_ms, pause_max_ms, revivals, kind, concurrency
                ) SELECT 'a-message', '{}', now(), 12, now(), 'refused', now(), 12, 1000, 600000,
                    0, 'lasting', 'concurrent'
                FROM generate_series(1, 99)";
    setup.client.batch_execute(more).await.unwrap();
    let page = setup.dead(None, None).await.unwrap();
    assert_eq!((page.messages.len(), page.more), (100, true));
    assert_eq!(page.messages[..2], [first_dead, other_dead]);
    let last = page.messages.last().unwrap().id;
    let rest = setup.dead(None, Some(last)).await.unwrap();
    assert_eq!((rest.messages.len(), rest.more), (1, false));
    assert!(*rest.messages[0].id > *last);
    let of_address = setup.dead(Some(ADDRESS), None).await.unwrap();
    assert_eq!((of_address.messages.len(), of_address.more), (100, false));
}

const MESSAGES: usize = 200;
const WORKERS: usize = 2;
#[expect(clippy::as_conversions, reason = "a u16 to a usize, which widens, as `From` isn't const")]
const ROUNDS: usize = MESSAGES / (WORKERS * BATCH.get() as usize);

#[expect(clippy::as_conversions, reason = "a u16 to a usize, which widens, as `From` isn't const")]
const _: () = assert!(ROUNDS * WORKERS * BATCH.get() as usize == MESSAGES);

#[tokio::test]
async fn two_workers_claiming_together_each_round_take_disjoint_messages_and_never_fail_each_other()
{
    let setup = Setup::new().await.unwrap();
    let payload = database::queries::outbox::Payload::new(serde_json::json!({})).unwrap();
    let sent = setup.database.write(async |connection| {
        let mut ids = Vec::with_capacity(MESSAGES);
        for _ in 0..MESSAGES {
            ids.push(
                database::queries::outbox::send(
                    connection,
                    ADDRESS,
                    &payload,
                    LASTING,
                    database::queries::outbox::Policy::DEFAULT,
                    database::queries::outbox::Concurrency::Concurrent,
                )
                .await?,
            );
        }
        Ok(ids)
    });
    let sent: std::collections::BTreeSet<_> = sent.await.unwrap().into_iter().collect();
    assert_eq!(sent.len(), MESSAGES);

    let together = std::sync::Arc::new(tokio::sync::Barrier::new(WORKERS));
    let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let workers: Vec<_> = (0..WORKERS)
        .map(|_| {
            let database =
                database_at(&setup.test_database, &setup.microseconds, std::num::NonZeroU16::MIN);
            let together = std::sync::Arc::clone(&together);
            let attempts = std::sync::Arc::clone(&attempts);
            tokio::spawn(async move {
                let mut held = Vec::new();
                for round in 0..=ROUNDS {
                    together.wait().await;
                    let counted = std::sync::Arc::clone(&attempts);
                    let claim = database.write(async move |connection| {
                        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        database::queries::outbox::claim(connection, &batches(&[ADDRESS])).await
                    });
                    let claim = claim.await?;
                    let expected = if round < ROUNDS { usize::from(BATCH.get()) } else { 0 };
                    if claim.messages.len() != expected {
                        return Err(
                            format!("round {round}: {} messages", claim.messages.len()).into()
                        );
                    }
                    held.extend(
                        claim.messages.iter().map(database::queries::outbox::Claimed::hold),
                    );
                }
                Ok::<_, Failed>(held)
            })
        })
        .collect();
    let mut held = Vec::new();
    for worker in workers {
        let its_own = worker.await.unwrap().unwrap();
        assert_eq!(its_own.len(), MESSAGES / WORKERS);
        held.extend(its_own);
    }
    let attempts = attempts.load(std::sync::atomic::Ordering::SeqCst);
    let claims = WORKERS * (ROUNDS + 1);
    assert!(attempts > claims, "no claim was made again: {attempts} attempts of {claims} claims");

    let taken: std::collections::BTreeSet<_> = held.iter().map(|hold| hold.id()).collect();
    assert_eq!(taken.len(), held.len(), "a message claimed twice");
    assert_eq!(taken, sent);
    for hold in held {
        assert!(setup.finish(hold).await.unwrap());
    }
    assert_eq!(setup.rows().await.unwrap(), []);
}

const SERIAL_ROUNDS: usize = 20;

#[tokio::test]
async fn two_workers_claiming_a_serial_address_together_take_one_message_between_them() {
    let setup = Setup::new().await.unwrap();
    for _ in 0..SERIAL_ROUNDS {
        setup.send_serial(ADDRESS, serde_json::json!({})).await.unwrap();
    }

    let together = std::sync::Arc::new(tokio::sync::Barrier::new(WORKERS));
    let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let taken = std::sync::Arc::new(std::sync::Mutex::new(vec![0_usize; SERIAL_ROUNDS]));
    let workers: Vec<_> = (0..WORKERS)
        .map(|_| {
            let database =
                database_at(&setup.test_database, &setup.microseconds, std::num::NonZeroU16::MIN);
            let (together, attempts, taken) = (
                std::sync::Arc::clone(&together),
                std::sync::Arc::clone(&attempts),
                std::sync::Arc::clone(&taken),
            );
            tokio::spawn(async move {
                for round in 0..SERIAL_ROUNDS {
                    together.wait().await;
                    let counted = std::sync::Arc::clone(&attempts);
                    let claim = database.write(async move |connection| {
                        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let serial =
                            database::queries::outbox::Rooms::new(vec![room(ADDRESS, SERIAL)])
                                .unwrap();
                        database::queries::outbox::claim(connection, &serial).await
                    });
                    let claim = claim.await?;
                    taken.lock().unwrap()[round] += claim.messages.len();
                    together.wait().await;
                    for message in claim.messages {
                        let hold = message.hold();
                        let finished = database.write(async move |connection| {
                            database::queries::outbox::finish(connection, hold).await
                        });
                        assert!(finished.await?);
                    }
                    together.wait().await;
                }
                Ok::<_, Failed>(())
            })
        })
        .collect();
    for worker in workers {
        worker.await.unwrap().unwrap();
    }
    let attempts = attempts.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(*taken.lock().unwrap(), [1; SERIAL_ROUNDS], "{attempts} attempts");
    let claims = WORKERS * SERIAL_ROUNDS;
    assert!(attempts > claims, "no claim was made again: {attempts} attempts of {claims} claims");
    assert_eq!(setup.rows().await.unwrap(), []);
}

#[tokio::test]
async fn a_payload_past_what_a_notification_holds_is_claimed_whole() {
    let setup = Setup::new().await.unwrap();
    let mut listener = listening(&setup).await.unwrap();
    let large = serde_json::json!({"text": "x".repeat(20_000)});
    setup.send(ADDRESS, large.clone()).await.unwrap();
    tokio::time::timeout(WAIT_MAX, listener.notified()).await.unwrap().unwrap();
    let claimed = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap();
    assert_eq!(**claimed.payload(), large);
}

#[tokio::test]
async fn a_listener_whose_session_ends_says_so() {
    let setup = Setup::new().await.unwrap();
    let mut listener = listening(&setup).await.unwrap();
    let ended = setup
        .client
        .query_one(
            "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity
             WHERE application_name = 'outbox listener' AND datname = current_database()",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(ended.get::<_, i64>(0), 1);
    let notified = tokio::time::timeout(WAIT_MAX, listener.notified()).await.unwrap();
    let ended = notified.unwrap_err().to_string();
    assert!(ended.starts_with("the session that listened ended"), "{ended}");
}

fn kind(address: &str) -> &'static str {
    if address.is_empty() {
        "empty"
    } else if address.len() > database::queries::outbox::ADDRESS_SIZE_MAX {
        "long"
    } else if address.starts_with('-') || address.ends_with('-') || address.contains("--") {
        "a dash out of place"
    } else if address
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        "words"
    } else {
        "another byte"
    }
}

#[test]
fn an_address_is_valid_exactly_when_the_domain_takes_it() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let setup = runtime.block_on(Setup::new()).unwrap();
    let select = "SELECT $1::text::outbox_address";

    let config = proptest::test_runner::Config {
        cases: 2 * proptest::test_runner::Config::default().cases,
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
    let bytes = proptest::prop_oneof![
        4 => proptest::sample::select(b"az09-".to_vec()),
        1 => proptest::sample::select(b"AZ_ .`{/:".to_vec()),
    ];
    let short = proptest::collection::vec(bytes.clone(), 0..8);
    let long = proptest::collection::vec(
        proptest::prop_oneof![9 => proptest::strategy::Just(b'a'), 1 => bytes],
        60..70,
    );
    let addresses = proptest::prop_oneof![short, long]
        .prop_map(|bytes| bytes.into_iter().map(char::from).collect::<String>());
    runner
        .run(&addresses, |address| {
            seen.borrow_mut().insert(kind(&address));
            let taken = match runtime.block_on(setup.client.query_one(select, &[&address])) {
                Ok(_) => true,
                Err(error)
                    if error.code() == Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION) =>
                {
                    false
                },
                Err(error) => {
                    return Err(proptest::test_runner::TestCaseError::fail(error.to_string()));
                },
            };
            proptest::prop_assert_eq!(
                database::queries::outbox::Address::is_valid(&address),
                taken,
                "{:?}",
                address
            );
            Ok(())
        })
        .unwrap();

    let kinds = ["empty", "long", "a dash out of place", "words", "another byte"];
    assert_eq!(seen.into_inner(), kinds.into_iter().collect());
}

fn error() -> impl proptest::strategy::Strategy<Value = String> {
    let chars = proptest::sample::select(vec!['x', ' ', '\0', '\u{e9}', '\u{20ac}']);
    let short = proptest::collection::vec(chars.clone(), 0..8);
    let long = proptest::collection::vec(
        proptest::prop_oneof![9 => proptest::strategy::Just('x'), 1 => chars],
        1000..1100,
    );
    proptest::prop_oneof![short, long].prop_map(|chars| chars.into_iter().collect())
}

#[test]
fn a_cut_error_is_one_that_the_domain_takes_and_is_the_text_where_it_takes_that() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let setup = runtime.block_on(Setup::new()).unwrap();
    let select = "SELECT $1::text::outbox_error";
    let domain_takes = async |text: &str| match setup.client.query_one(select, &[&text]).await {
        Ok(_) => Ok(true),
        Err(error) => match error.code() {
            Some(
                &tokio_postgres::error::SqlState::CHECK_VIOLATION
                | &tokio_postgres::error::SqlState::CHARACTER_NOT_IN_REPERTOIRE,
            ) => Ok(false),
            _ => Err(error),
        },
    };

    let config = proptest::test_runner::Config {
        cases: 2 * proptest::test_runner::Config::default().cases,
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let (kept, changed) = (std::cell::Cell::new(0), std::cell::Cell::new(0));
    runner
        .run(&error(), |text| {
            let cut = database::queries::outbox::OutboxError::cut(&text);
            let as_is = runtime
                .block_on(domain_takes(&text))
                .map_err(|error| proptest::test_runner::TestCaseError::fail(error.to_string()))?;
            proptest::prop_assert!(runtime.block_on(domain_takes(&cut)).unwrap(), "{:?}", text);
            if as_is {
                kept.set(kept.get() + 1);
                proptest::prop_assert_eq!(&*cut, text.as_str());
            } else {
                changed.set(changed.get() + 1);
                proptest::prop_assert!(cut.len() <= database::queries::outbox::ERROR_SIZE_MAX);
            }
            Ok(())
        })
        .unwrap();

    assert!(kept.get() > 0 && changed.get() > 0, "{} {}", kept.get(), changed.get());
}

const SERIAL_UP: &str =
    include_str!("../../migrations/2026-11-12-150000-0000_outbox_incremental_id/up.sql");
const RULES_UP: &str = include_str!("../../migrations/2026-11-27-120000-0000_rules_in_rust/up.sql");
const RULES_DOWN: &str =
    include_str!("../../migrations/2026-11-27-120000-0000_rules_in_rust/down.sql");
const CONCURRENCY_UP: &str =
    include_str!("../../migrations/2026-11-28-140000-0000_outbox_concurrency/up.sql");
const CONCURRENCY_DOWN: &str =
    include_str!("../../migrations/2026-11-28-140000-0000_outbox_concurrency/down.sql");
const BLIND_INDEX_KINDS_UP: &str =
    include_str!("../../migrations/2026-12-01-120000-0000_blind_index_kinds/up.sql");
const BLIND_INDEX_KINDS_DOWN: &str =
    include_str!("../../migrations/2026-12-01-120000-0000_blind_index_kinds/down.sql");

const KIND_UP: &str = include_str!("../../migrations/2026-11-28-120000-0000_outbox_kind/up.sql");
const KIND_DOWN: &str =
    include_str!("../../migrations/2026-11-28-120000-0000_outbox_kind/down.sql");

const SERIAL_DOWN: &str =
    include_str!("../../migrations/2026-11-12-150000-0000_outbox_incremental_id/down.sql");

const NAMES_UP: &str = include_str!("../../migrations/2026-11-12-160000-0000_names_in_full/up.sql");
const NAMES_DOWN: &str =
    include_str!("../../migrations/2026-11-12-160000-0000_names_in_full/down.sql");

const EXPIRY_UP: &str =
    include_str!("../../migrations/2026-11-13-180000-0000_outbox_expiry/up.sql");
const EXPIRY_DOWN: &str =
    include_str!("../../migrations/2026-11-13-180000-0000_outbox_expiry/down.sql");

const POLICY_UP: &str =
    include_str!("../../migrations/2026-11-13-200000-0000_outbox_retry_policy/up.sql");
const POLICY_DOWN: &str =
    include_str!("../../migrations/2026-11-13-200000-0000_outbox_retry_policy/down.sql");

const ROWS_BUT_THE_ID: &str = "SELECT (to_jsonb(outbox) - 'id')::text FROM outbox ORDER BY id";

#[tokio::test]
async fn the_migration_numbers_the_messages_already_sent_in_the_order_that_they_were_sent() {
    let setup = Setup::new().await.unwrap();
    setup.client.batch_execute(BLIND_INDEX_KINDS_DOWN).await.unwrap();
    setup.client.batch_execute(CONCURRENCY_DOWN).await.unwrap();
    setup.client.batch_execute(KIND_DOWN).await.unwrap();
    setup.client.batch_execute(RULES_DOWN).await.unwrap();
    setup.client.batch_execute(POLICY_DOWN).await.unwrap();
    setup.client.batch_execute(EXPIRY_DOWN).await.unwrap();
    setup.client.batch_execute(NAMES_DOWN).await.unwrap();
    setup.client.batch_execute(SERIAL_DOWN).await.unwrap();
    let sent = "INSERT INTO outbox (
                  id, address, payload, created_at, attempts, available_at, claim, last_error,
                  dead_at
                ) VALUES
                  ('01a1bb07-9a00-7000-8000-000000000002', 'a-message', '{\"n\": 3}',
                   '2026-11-08 12:00:01+00', 1, '2026-11-08 12:01:11+00',
                   '01a1bb07-9a00-7000-8000-0000000000c1', NULL, NULL),
                  ('01a1bb07-9a00-7000-8000-000000000001', 'a-message', '{\"n\": 2}',
                   '2026-11-08 12:00:01+00', 0, '2026-11-08 12:00:01+00', NULL, NULL, NULL),
                  ('01a1bb07-9a00-7000-8000-000000000003', 'another-message', '{\"n\": 4}',
                   '2026-11-08 12:00:02+00', 2, '2026-11-08 12:00:06+00', NULL, 'refused', NULL),
                  ('01a1bb07-9a00-7000-8000-000000000000', 'a-message', '{\"n\": 1}',
                   '2026-11-08 12:00:00+00', 12, '2026-11-08 12:00:00+00', NULL, 'refused',
                   '2026-11-08 12:30:00+00')";
    setup.client.batch_execute(sent).await.unwrap();
    let in_order = "SELECT (to_jsonb(outbox) - 'id')::text FROM outbox ORDER BY created_at, id";
    let rows = |rows: Vec<tokio_postgres::Row>| -> Vec<serde_json::Value> {
        rows.iter().map(|row| serde_json::from_str(row.get(0)).unwrap()).collect()
    };
    let before = rows(setup.client.query(in_order, &[]).await.unwrap());
    let payloads: Vec<_> = before.iter().map(|row| row["payload"]["n"].clone()).collect();
    assert_eq!(
        payloads,
        [serde_json::json!(1), serde_json::json!(2), serde_json::json!(3), serde_json::json!(4)]
    );

    setup.client.batch_execute(SERIAL_UP).await.unwrap();
    setup.client.batch_execute(NAMES_UP).await.unwrap();
    let ids = setup.client.query("SELECT id FROM outbox ORDER BY id", &[]).await.unwrap();
    let ids: Vec<i64> = ids.iter().map(|row| row.get(0)).collect();
    assert_eq!(ids, [1, 2, 3, 4]);
    assert_eq!(rows(setup.client.query(ROWS_BUT_THE_ID, &[]).await.unwrap()), before);
    setup.client.batch_execute(EXPIRY_UP).await.unwrap();
    setup.client.batch_execute(POLICY_UP).await.unwrap();
    setup.client.batch_execute(RULES_UP).await.unwrap();
    setup.client.batch_execute(KIND_UP).await.unwrap();
    setup.client.batch_execute(CONCURRENCY_UP).await.unwrap();
    setup.client.batch_execute(BLIND_INDEX_KINDS_UP).await.unwrap();
    let next = setup.send(ADDRESS, serde_json::json!({"n": 5})).await.unwrap();
    assert_eq!(*next, 5);

    setup.client.batch_execute("DELETE FROM outbox WHERE id = 5").await.unwrap();
    setup.client.batch_execute(BLIND_INDEX_KINDS_DOWN).await.unwrap();
    setup.client.batch_execute(CONCURRENCY_DOWN).await.unwrap();
    setup.client.batch_execute(KIND_DOWN).await.unwrap();
    setup.client.batch_execute(RULES_DOWN).await.unwrap();
    setup.client.batch_execute(POLICY_DOWN).await.unwrap();
    setup.client.batch_execute(EXPIRY_DOWN).await.unwrap();
    setup.client.batch_execute(NAMES_DOWN).await.unwrap();
    setup.client.batch_execute(SERIAL_DOWN).await.unwrap();
    let by_payload = "SELECT (to_jsonb(outbox) - 'id')::text FROM outbox ORDER BY payload";
    assert_eq!(rows(setup.client.query(by_payload, &[]).await.unwrap()), before);
    let times = "SELECT count(*) FROM outbox
                  WHERE uuid_extract_timestamp(id) - created_at
                    BETWEEN INTERVAL '0' AND INTERVAL '1 second'";
    assert_eq!(setup.client.query_one(times, &[]).await.unwrap().get::<_, i64>(0), 4);
}

#[tokio::test]
async fn the_expiry_s_down_deletes_the_expired_and_keeps_the_rest_and_its_up_expires_none() {
    let mut setup = Setup::new().await.unwrap();
    let lasting = setup.send(ADDRESS, serde_json::json!("lasting")).await.unwrap();
    let expiring = setup
        .send_kind(ADDRESS, serde_json::json!("expiring"), EXPIRING_IN_A_SECOND)
        .await
        .unwrap();
    let stale =
        setup.send_kind(OTHER, serde_json::json!("stale"), EXPIRING_IN_A_SECOND).await.unwrap();
    setup.at(microseconds(SECOND.get()));
    let claim = setup.claim(&[OTHER]).await.unwrap();
    assert_eq!(claim.expired, [database::queries::outbox::Expired { id: stale, address: OTHER }]);
    let all_but_the_expiry = "SELECT (to_jsonb(outbox) - 'expires_at' - 'expired_at')::text
                              FROM outbox WHERE id <> $1 ORDER BY id";
    let rows = |rows: Vec<tokio_postgres::Row>| -> Vec<serde_json::Value> {
        rows.iter().map(|row| serde_json::from_str(row.get(0)).unwrap()).collect()
    };
    setup.client.batch_execute(CONCURRENCY_DOWN).await.unwrap();
    setup.client.batch_execute(KIND_DOWN).await.unwrap();
    setup.client.batch_execute(RULES_DOWN).await.unwrap();
    setup.client.batch_execute(POLICY_DOWN).await.unwrap();
    let before = rows(setup.client.query(all_but_the_expiry, &[&*stale]).await.unwrap());

    setup.client.batch_execute(EXPIRY_DOWN).await.unwrap();
    let kept = "SELECT to_jsonb(outbox)::text FROM outbox WHERE id <> $1 ORDER BY id";
    assert_eq!(rows(setup.client.query(kept, &[&*stale]).await.unwrap()), before);
    let ids = setup.client.query("SELECT id FROM outbox ORDER BY id", &[]).await.unwrap();
    let ids: Vec<i64> = ids.iter().map(|row| row.get(0)).collect();
    assert_eq!(ids, [*lasting, *expiring]);

    setup.client.batch_execute(EXPIRY_UP).await.unwrap();
    setup.client.batch_execute(POLICY_UP).await.unwrap();
    setup.client.batch_execute(RULES_UP).await.unwrap();
    setup.client.batch_execute(KIND_UP).await.unwrap();
    setup.client.batch_execute(CONCURRENCY_UP).await.unwrap();
    setup.reconnect();
    let rows = setup.rows().await.unwrap();
    assert!(rows.iter().all(|row| row.expires_at.is_none() && row.expired_at.is_none()));
    let claim = setup.claim(&[ADDRESS]).await.unwrap();
    let mut claimed: Vec<_> =
        claim.messages.iter().map(database::queries::outbox::Claimed::id).collect();
    claimed.sort();
    assert_eq!((claimed, claim.expired), (vec![lasting, expiring], vec![]));
}

#[tokio::test]
async fn the_policy_s_down_deletes_what_the_release_before_cannot_hold_and_its_up_keeps_the_rest() {
    let mut setup = Setup::new().await.unwrap();
    let dead_of_one_try = setup.dead_after_one_try(OTHER, "refused").await.unwrap();
    let revived = setup.dead_after_one_try(ADDRESS, "refused").await.unwrap();
    assert_eq!(
        setup.revive(revived, &[ADDRESS]).await.unwrap(),
        database::queries::outbox::Revival::Revived
    );
    let waiting = setup.send(ADDRESS, serde_json::json!("waiting")).await.unwrap();
    let past = "INSERT INTO outbox (
                  address, payload, created_at, attempts, available_at, last_error, dead_at,
                  tries_max, pause_first_ms, pause_max_ms, revivals, kind, concurrency
                ) VALUES
                  ('a-message', '\"twelfth\"', now(), 12, now(), 'refused', NULL,
                   20, 1000, 600000, 0, 'lasting', 'concurrent'),
                  ('a-message', '\"thirteenth\"', now(), 13, now(), 'refused', now(),
                   13, 1000, 600000, 0, 'lasting', 'concurrent'),
                  ('a-message', '\"dead\"', now(), 12, now(), 'refused', now(),
                   12, 1000, 600000, 0, 'lasting', 'concurrent')";
    setup.client.batch_execute(past).await.unwrap();
    setup.client.batch_execute(CONCURRENCY_DOWN).await.unwrap();
    let all_but_the_policy = "SELECT (to_jsonb(outbox) - 'tries_max' - 'pause_first_ms'
                                - 'pause_max_ms' - 'revivals' - 'kind')::text
                              FROM outbox WHERE payload <> '\"twelfth\"'
                                AND payload <> '\"thirteenth\"' AND id <> $1
                              ORDER BY id";
    let rows = |rows: Vec<tokio_postgres::Row>| -> Vec<serde_json::Value> {
        rows.iter().map(|row| serde_json::from_str(row.get(0)).unwrap()).collect()
    };
    let before = rows(setup.client.query(all_but_the_policy, &[&*revived]).await.unwrap());
    assert_eq!(before.len(), 3);

    setup.client.batch_execute(KIND_DOWN).await.unwrap();
    setup.client.batch_execute(RULES_DOWN).await.unwrap();
    setup.client.batch_execute(POLICY_DOWN).await.unwrap();
    let kept = "SELECT to_jsonb(outbox)::text FROM outbox ORDER BY id";
    assert_eq!(rows(setup.client.query(kept, &[]).await.unwrap()), before);
    let ids = setup.client.query("SELECT id FROM outbox ORDER BY id LIMIT 2", &[]).await.unwrap();
    let ids: Vec<i64> = ids.iter().map(|row| row.get(0)).collect();
    assert_eq!(ids, [*dead_of_one_try, *waiting]);

    setup.client.batch_execute(POLICY_UP).await.unwrap();
    setup.client.batch_execute(RULES_UP).await.unwrap();
    setup.client.batch_execute(KIND_UP).await.unwrap();
    setup.client.batch_execute(CONCURRENCY_UP).await.unwrap();
    setup.reconnect();
    let concurrencies =
        setup.client.query("SELECT DISTINCT concurrency::text FROM outbox", &[]).await.unwrap();
    let concurrencies: Vec<&str> = concurrencies.iter().map(|row| row.get(0)).collect();
    assert_eq!(concurrencies, ["concurrent"]);
    let policies = "SELECT DISTINCT tries_max::smallint, pause_first_ms::integer,
                      pause_max_ms::integer, revivals::integer
                    FROM outbox";
    let policies = setup.client.query(policies, &[]).await.unwrap();
    let policies: Vec<(i16, i32, i32, i32)> =
        policies.iter().map(|row| (row.get(0), row.get(1), row.get(2), row.get(3))).collect();
    assert_eq!(policies.len(), 2, "{policies:?}");
    assert!(policies.contains(&(12, 1_000, 600_000, 0)), "{policies:?}");
    assert!(policies.contains(&(1, 1_000, 600_000, 0)), "{policies:?}");
    let dead = setup.dead(Some(OTHER), None).await.unwrap();
    let tries = dead.messages.iter().map(|dead| (dead.id, dead.attempts)).collect::<Vec<_>>();
    assert_eq!(tries, [(dead_of_one_try, 1)]);
    assert_eq!(
        setup.revive(dead_of_one_try, &[OTHER]).await.unwrap(),
        database::queries::outbox::Revival::Revived
    );
    let claimed = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap();
    let default = database::queries::outbox::Policy::DEFAULT;
    assert_eq!((claimed.id(), claimed.tries().policy()), (waiting, default));
}

#[tokio::test]
async fn the_kind_s_up_names_each_message_by_its_expiry_and_its_down_keeps_the_rest() {
    let setup = Setup::new().await.unwrap();
    let dead = setup.dead_after_one_try(ADDRESS, "refused").await.unwrap();
    let lasting = setup.send(ADDRESS, serde_json::json!("lasting")).await.unwrap();
    let expiring = setup
        .send_kind(ADDRESS, serde_json::json!("expiring"), EXPIRING_IN_A_SECOND)
        .await
        .unwrap();
    let stale =
        setup.send_kind(OTHER, serde_json::json!("stale"), EXPIRING_IN_A_SECOND).await.unwrap();
    setup.at(microseconds(SECOND.get()));
    let claim = setup.claim(&[OTHER]).await.unwrap();
    assert_eq!(claim.expired, [database::queries::outbox::Expired { id: stale, address: OTHER }]);
    let rows = |rows: Vec<tokio_postgres::Row>| -> Vec<serde_json::Value> {
        rows.iter().map(|row| serde_json::from_str(row.get(0)).unwrap()).collect()
    };
    let all_but_the_kind = "SELECT (to_jsonb(outbox) - 'kind')::text FROM outbox ORDER BY id";
    let before = rows(setup.client.query(all_but_the_kind, &[]).await.unwrap());
    let named = |id: database::queries::outbox::MessageId, kind: &str| (*id, kind.to_owned());
    let expected_kinds = [
        named(dead, "lasting"),
        named(lasting, "lasting"),
        named(expiring, "expiring"),
        named(stale, "expiring"),
    ];
    let kinds = async || -> Vec<(i64, String)> {
        let rows = setup.client.query("SELECT id, kind::text FROM outbox ORDER BY id", &[]);
        rows.await.unwrap().iter().map(|row| (row.get(0), row.get(1))).collect()
    };
    assert_eq!(kinds().await, expected_kinds);

    setup.client.batch_execute(KIND_DOWN).await.unwrap();
    let all = "SELECT to_jsonb(outbox)::text FROM outbox ORDER BY id";
    assert_eq!(rows(setup.client.query(all, &[]).await.unwrap()), before);

    setup.client.batch_execute(KIND_UP).await.unwrap();
    assert_eq!(rows(setup.client.query(all_but_the_kind, &[]).await.unwrap()), before);
    assert_eq!(kinds().await, expected_kinds);
}

#[tokio::test]
async fn a_fail_whose_row_s_kind_or_expiry_moved_under_it_writes_nothing() {
    let setup = Setup::new().await.unwrap();
    let one_try = policy(1, 1, 1);
    let dead_id =
        setup.send_under(ADDRESS, serde_json::json!("dead"), LASTING, one_try).await.unwrap();
    let dead_hold = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap().hold();
    setup
        .client
        .batch_execute(&format!(
            "UPDATE outbox SET kind = 'expiring', expires_at = created_at + INTERVAL '1 second'
             WHERE id = {}",
            *dead_id
        ))
        .await
        .unwrap();
    setup.at(microseconds(SECOND.get()));
    assert_eq!(
        setup.fail(dead_hold, "refused").await.unwrap(),
        database::queries::outbox::PutBack::Lost
    );
    assert_eq!(setup.row(dead_id).await.unwrap().dead_at, None);

    setup.at(0);
    let expired_id = setup
        .send_under(OTHER, serde_json::json!("expired"), EXPIRING_IN_A_SECOND, one_try)
        .await
        .unwrap();
    let expired_hold = one(setup.claim(&[OTHER]).await.unwrap()).unwrap().hold();
    setup
        .client
        .batch_execute(&format!(
            "UPDATE outbox SET kind = 'lasting', expires_at = NULL WHERE id = {}",
            *expired_id
        ))
        .await
        .unwrap();
    setup.at(microseconds(SECOND.get()));
    assert_eq!(
        setup.fail(expired_hold, "refused").await.unwrap(),
        database::queries::outbox::PutBack::Lost
    );
    assert_eq!(setup.row(expired_id).await.unwrap().expired_at, None);

    setup.at(0);
    let extended_last_id = setup
        .send_under(OTHER, serde_json::json!("extended-last"), EXPIRING_IN_A_SECOND, one_try)
        .await
        .unwrap();
    let extended_last_hold = one(setup.claim(&[OTHER]).await.unwrap()).unwrap().hold();
    setup
        .client
        .batch_execute(&format!(
            "UPDATE outbox SET expires_at = created_at + INTERVAL '10 seconds' WHERE id = {}",
            *extended_last_id
        ))
        .await
        .unwrap();
    setup.at(microseconds(SECOND.get()));
    assert_eq!(
        setup.fail(extended_last_hold, "refused").await.unwrap(),
        database::queries::outbox::PutBack::Lost
    );
    let row = setup.row(extended_last_id).await.unwrap();
    assert_eq!((row.expired_at, row.claim.is_some()), (None, true));

    setup.at(0);
    let extended_retry_id = setup
        .send_kind(OTHER, serde_json::json!("extended-retry"), EXPIRING_IN_A_SECOND)
        .await
        .unwrap();
    let extended_retry_hold = one(setup.claim(&[OTHER]).await.unwrap()).unwrap().hold();
    setup
        .client
        .batch_execute(&format!(
            "UPDATE outbox SET expires_at = created_at + INTERVAL '10 seconds' WHERE id = {}",
            *extended_retry_id
        ))
        .await
        .unwrap();
    assert_eq!(
        setup.fail(extended_retry_hold, "refused").await.unwrap(),
        database::queries::outbox::PutBack::Lost
    );
    let row = setup.row(extended_retry_id).await.unwrap();
    assert_eq!((row.expired_at, row.claim.is_some()), (None, true));

    setup.at(0);
    let retry_id = setup.send(ADDRESS, serde_json::json!("retry")).await.unwrap();
    let retry_hold = one(setup.claim(&[ADDRESS]).await.unwrap()).unwrap().hold();
    setup
        .client
        .batch_execute(&format!(
            "UPDATE outbox SET kind = 'expiring', expires_at = created_at + INTERVAL '1 second'
             WHERE id = {}",
            *retry_id
        ))
        .await
        .unwrap();
    assert_eq!(
        setup.fail(retry_hold, "refused").await.unwrap(),
        database::queries::outbox::PutBack::Lost
    );
    assert!(setup.row(retry_id).await.unwrap().claim.is_some());
}

const ACTIONS_MAX: usize = 49;

const CONCURRENT_ROWS_MAX: u16 = 3;

const MODELLED: [database::queries::outbox::Address; 3] = [
    database::queries::outbox::Address::new("first"),
    database::queries::outbox::Address::new("second"),
    database::queries::outbox::Address::new("third"),
];

const TIMES_TO_LIVE: [database::queries::outbox::TimeToLive; 4] = [
    database::queries::outbox::TimeToLive::new(std::time::Duration::from_secs(1)),
    database::queries::outbox::TimeToLive::new(std::time::Duration::from_secs(3)),
    database::queries::outbox::TimeToLive::new(std::time::Duration::from_secs(131)),
    database::queries::outbox::TimeToLive::new(std::time::Duration::from_hours(24)),
];

const POLICIES: [database::queries::outbox::Policy; 4] = [
    database::queries::outbox::Policy::new_or_panic(
        1,
        std::time::Duration::from_millis(1),
        std::time::Duration::from_millis(1),
    ),
    database::queries::outbox::Policy::new_or_panic(
        2,
        std::time::Duration::from_secs(2),
        std::time::Duration::from_secs(2),
    ),
    database::queries::outbox::Policy::new_or_panic(
        3,
        std::time::Duration::from_millis(400),
        std::time::Duration::from_secs(1),
    ),
    database::queries::outbox::Policy::new_or_panic(
        12,
        std::time::Duration::from_secs(1),
        std::time::Duration::from_mins(10),
    ),
];

#[expect(clippy::as_conversions, reason = "a u16 widens to a usize, and `From` is not const")]
const _: () = {
    assert!(ACTIONS_MAX < database::queries::outbox::EXPIRED_MAX.get() as usize);
    assert!(ACTIONS_MAX < database::queries::outbox::BURIED_MAX.get() as usize);
    assert!(ACTIONS_MAX < database::queries::outbox::RELEASED_MAX.get() as usize);
    assert!(ACTIONS_MAX < database::queries::outbox::PURGED_MAX.get() as usize);
    assert!(ACTIONS_MAX < database::queries::outbox::REVIVED_MAX.get() as usize);
    assert!(MODELLED.len() <= database::queries::outbox::ADDRESSES_MAX);
    assert!(MODELLED.len() <= database::queries::outbox::COUNTED_ADDRESSES_MAX.get() as usize);
    assert!(CONCURRENT_ROWS_MAX >= 1);
    assert!(
        MODELLED.len() * (CONCURRENT_ROWS_MAX as usize)
            <= database::queries::outbox::CLAIMED_MAX.get() as usize
    );
};

const FAILED: &str = "refused";

const LAPSED: &str = "the claim of its try lapsed, as its worker died or ran past it";

const LAST_LAPSED: &str = "the claim of its last try lapsed, as its worker died or ran past it";

const LAPSED_PAST_ITS_EXPIRY: &str =
    "the claim of its try lapsed past its expiry, as its worker died or ran past it";

const MODELLED_COLUMNS: &str = "
    SELECT id, address::text, payload::text,
      (EXTRACT(EPOCH FROM created_at) * 1000000)::bigint - $1, attempts::smallint,
      (EXTRACT(EPOCH FROM available_at) * 1000000)::bigint - $1, claim::text, last_error::text,
      (EXTRACT(EPOCH FROM dead_at) * 1000000)::bigint - $1,
      (EXTRACT(EPOCH FROM expires_at) * 1000000)::bigint - $1,
      (EXTRACT(EPOCH FROM expired_at) * 1000000)::bigint - $1, revivals::integer, kind::text,
      concurrency::text, tries_max::smallint, pause_first_ms::integer, pause_max_ms::integer
    FROM outbox ORDER BY id LIMIT $2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Observed {
    Buried,
    ClaimedOpenConcurrent,
    ClaimedOpenSerial,
    ClaimedShared,
    ExpiredByAClaim,
    Finished,
    FinishedLost,
    OpenConcurrentHeldBack,
    OpenSerialHeldBack,
    Purged,
    PutBackDead,
    PutBackExpired,
    PutBackLost,
    PutBackToRetry,
    Released,
    ReviveNoneDead,
    RevivePastItsExpiry,
    Revived,
    RevivedAll,
    SentExpiring,
    SentLasting,
    SharedConcurrentHeldBack,
    SharedSerialHeldBack,
}

const ALL_OBSERVED: [Observed; 23] = [
    Observed::Buried,
    Observed::ClaimedOpenConcurrent,
    Observed::ClaimedOpenSerial,
    Observed::ClaimedShared,
    Observed::ExpiredByAClaim,
    Observed::Finished,
    Observed::FinishedLost,
    Observed::OpenConcurrentHeldBack,
    Observed::OpenSerialHeldBack,
    Observed::Purged,
    Observed::PutBackDead,
    Observed::PutBackExpired,
    Observed::PutBackLost,
    Observed::PutBackToRetry,
    Observed::Released,
    Observed::ReviveNoneDead,
    Observed::RevivePastItsExpiry,
    Observed::Revived,
    Observed::RevivedAll,
    Observed::SentExpiring,
    Observed::SentLasting,
    Observed::SharedConcurrentHeldBack,
    Observed::SharedSerialHeldBack,
];

#[derive(Debug, Clone, Copy)]
struct SendSpec {
    address: database::queries::outbox::Address,
    kind: database::queries::outbox::Kind,
    policy: database::queries::outbox::Policy,
    concurrency: database::queries::outbox::Concurrency,
}

#[derive(Debug, Clone, Copy)]
struct Pick {
    which: proptest::sample::Index,
    current: bool,
}

fn picked<Item: Copy>(all: &[Item], current: impl Fn(&Item) -> bool, pick: Pick) -> Option<Item> {
    if all.is_empty() {
        return None;
    }
    if pick.current {
        let currents: Vec<Item> = all.iter().copied().filter(|item| current(item)).collect();
        if !currents.is_empty() {
            return Some(currents[pick.which.index(currents.len())]);
        }
    }
    Some(all[pick.which.index(all.len())])
}

#[derive(Debug, Clone)]
enum Action {
    Wait(u64),
    Send(SendSpec),
    Claim([Option<database::queries::outbox::Room>; 3]),
    Finish(Pick),
    Fail(Pick),
    Revive(Pick, [bool; 3]),
    ReviveAll(database::queries::outbox::Address),
    Count([bool; 3]),
}

fn duration_microseconds(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or_else(|_| unreachable!("{duration:?}"))
}

fn actions() -> impl proptest::strategy::Strategy<Value = Vec<Action>> {
    let address = proptest::sample::select(MODELLED.to_vec());
    let millisecond = duration_microseconds(std::time::Duration::from_millis(1));
    let claim_for = duration_microseconds(database::queries::outbox::CLAIM_FOR);
    let kept_for = duration_microseconds(database::queries::outbox::EXPIRED_KEPT_FOR);
    let lives: Vec<u64> =
        TIMES_TO_LIVE.into_iter().map(|ttl| duration_microseconds(ttl.get())).collect();
    let wait = proptest::prop_oneof![
        2 => proptest::strategy::Just(0_u64),
        5 => (1..3_000_u64).prop_map(move |milliseconds| milliseconds * millisecond),
        2 => proptest::sample::select(vec![
            claim_for - millisecond,
            claim_for,
            claim_for + millisecond,
        ]),
        2 => proptest::sample::select(lives),
        2 => proptest::sample::select(vec![kept_for, kept_for + millisecond]),
    ];
    let room_choice = proptest::prop_oneof![
        2 => proptest::strategy::Just(None),
        1 => proptest::strategy::Just(Some(database::queries::outbox::Room::Full)),
        2 => (1..=CONCURRENT_ROWS_MAX).prop_map(|rows| {
            let rows = std::num::NonZeroU16::new(rows)
                .unwrap_or_else(|| unreachable!("{rows} rows"));
            Some(database::queries::outbox::Room::Open(
                database::queries::outbox::OpenRoom::Concurrent(rows),
            ))
        }),
        2 => proptest::strategy::Just(Some(database::queries::outbox::Room::Open(
            database::queries::outbox::OpenRoom::Serial,
        ))),
        1 => proptest::strategy::Just(Some(database::queries::outbox::Room::Shared(
            database::queries::outbox::Concurrency::Concurrent,
        ))),
        1 => proptest::strategy::Just(Some(database::queries::outbox::Room::Shared(
            database::queries::outbox::Concurrency::Serial,
        ))),
    ];
    let mask = proptest::prop_oneof![
        3 => proptest::strategy::Just([true; 3]),
        1 => proptest::arbitrary::any::<[bool; 3]>(),
    ];
    let kind = proptest::option::weighted(0.5, proptest::sample::select(TIMES_TO_LIVE.to_vec()))
        .prop_map(|time_to_live| {
            time_to_live.map_or(LASTING, database::queries::outbox::Kind::Expiring)
        });
    let policy = proptest::prop_oneof![
        3 => proptest::strategy::Just(POLICIES[0]),
        2 => proptest::sample::select(POLICIES[1..].to_vec()),
    ];
    let concurrency = proptest::sample::select(vec![
        database::queries::outbox::Concurrency::Concurrent,
        database::queries::outbox::Concurrency::Serial,
    ]);
    let send_spec = (address.clone(), kind, policy, concurrency).prop_map(
        |(address, kind, policy, concurrency)| SendSpec { address, kind, policy, concurrency },
    );
    let pick = || {
        (proptest::arbitrary::any::<proptest::sample::Index>(), proptest::bool::weighted(0.7))
            .prop_map(|(which, current)| Pick { which, current })
    };
    let action = proptest::prop_oneof![
        3 => wait.prop_map(Action::Wait),
        4 => send_spec.prop_map(Action::Send),
        4 => proptest::array::uniform3(room_choice).prop_map(Action::Claim),
        2 => pick().prop_map(Action::Finish),
        4 => pick().prop_map(Action::Fail),
        3 => (pick(), mask).prop_map(|(message, mask)| Action::Revive(message, mask)),
        2 => address.prop_map(Action::ReviveAll),
        1 => proptest::arbitrary::any::<[bool; 3]>().prop_map(Action::Count),
    ];
    proptest::collection::vec(action, 1..=ACTIONS_MAX)
}

fn masked(mask: [bool; 3]) -> Vec<database::queries::outbox::Address> {
    MODELLED.into_iter().zip(mask).filter(|&(_, named)| named).map(|(address, _)| address).collect()
}

fn since_start(time: time::OffsetDateTime) -> i64 {
    micros_of(time) - micros_of(at(0))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModelExpiry {
    Lasting,
    Expiring(i64),
}

impl ModelExpiry {
    const fn unexpired(self, now: i64) -> bool {
        match self {
            Self::Lasting => true,
            Self::Expiring(expires_at) => expires_at > now,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MessageState {
    Waiting {
        expiry: ModelExpiry,
        available_at: i64,
        attempts: u16,
        last_error: Option<String>,
    },
    Claimed {
        expiry: ModelExpiry,
        claim: u64,
        available_at: i64,
        tries: database::queries::outbox::Try,
        last_error: Option<String>,
    },
    Dead {
        expiry: ModelExpiry,
        dead_at: i64,
        available_at: i64,
        last_error: String,
    },
    Expired {
        expires_at: i64,
        expired_at: i64,
        available_at: i64,
        attempts: u16,
        last_error: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq)]
struct Message {
    id: database::queries::outbox::MessageId,
    address: database::queries::outbox::Address,
    payload: serde_json::Value,
    created_at: i64,
    revivals: u32,
    concurrency: database::queries::outbox::Concurrency,
    policy: database::queries::outbox::Policy,
    state: MessageState,
}

impl Message {
    fn from_columns(
        row: &tokio_postgres::Row,
        tokens: &mut std::collections::BTreeMap<database::types::Uuidv7, u64>,
        fresh: Option<u64>,
    ) -> Result<Self, Failed> {
        let id = database::queries::outbox::MessageId::try_from(row.get::<_, i64>(0))?;
        let address_text: &str = row.get(1);
        let address = MODELLED
            .into_iter()
            .find(|named| named.get() == address_text)
            .ok_or_else(|| format!("unmodelled address {address_text:?} on {id:?}"))?;
        let payload: serde_json::Value = serde_json::from_str(row.get(2))?;
        let created_at: i64 = row.get(3);
        let attempts_raw: i16 = row.get(4);
        let attempts = u16::try_from(attempts_raw)?;
        let available_at: i64 = row.get(5);
        let token = row
            .get::<_, Option<&str>>(6)
            .map(|text| {
                let raw = uuid::Uuid::parse_str(text)?;
                database::types::Uuidv7::try_from(raw).map_err(Failed::from)
            })
            .transpose()?;
        let claim = token.map(|token| claim_index(tokens, token, fresh)).transpose()?;
        let last_error: Option<String> = row.get(7);
        let dead_at: Option<i64> = row.get(8);
        let deadline: Option<i64> = row.get(9);
        let expired_at: Option<i64> = row.get(10);
        let revivals = u32::try_from(row.get::<_, i32>(11))?;
        let kind: &str = row.get(12);
        let expiry = match (kind, deadline) {
            ("lasting", None) => ModelExpiry::Lasting,
            ("expiring", Some(at)) => ModelExpiry::Expiring(at),
            _ => {
                return Err(format!(
                    "mismatched kind {kind:?} and expires_at {deadline:?} on {id:?}"
                )
                .into());
            },
        };
        let concurrency = match row.get::<_, &str>(13) {
            "concurrent" => database::queries::outbox::Concurrency::Concurrent,
            "serial" => database::queries::outbox::Concurrency::Serial,
            other => return Err(format!("unknown concurrency {other:?} on {id:?}").into()),
        };
        let tries_max = u16::try_from(row.get::<_, i16>(14))?;
        let pause_first_ms = u64::try_from(row.get::<_, i32>(15))?;
        let pause_max_ms = u64::try_from(row.get::<_, i32>(16))?;
        let policy = database::queries::outbox::Policy::new(
            tries_max,
            std::time::Duration::from_millis(pause_first_ms),
            std::time::Duration::from_millis(pause_max_ms),
        )?;
        let state = match (dead_at, expired_at, claim) {
            (Some(dead_at), None, None) => {
                if attempts != policy.tries_max() {
                    return Err(format!(
                        "dead {id:?} has {attempts} of {} tries",
                        policy.tries_max()
                    )
                    .into());
                }
                if !expiry.unexpired(dead_at) {
                    return Err(format!("dead {id:?} at {dead_at} past {expiry:?}").into());
                }
                let Some(last_error) = last_error else {
                    return Err(format!("dead {id:?} has no last_error").into());
                };
                MessageState::Dead { expiry, dead_at, available_at, last_error }
            },
            (None, Some(expired_at), None) => {
                let ModelExpiry::Expiring(deadline) = expiry else {
                    return Err(format!("lasting {id:?} has expired_at {expired_at}").into());
                };
                if attempts > policy.tries_max() {
                    return Err(format!(
                        "expired {id:?} has {attempts} past {}",
                        policy.tries_max()
                    )
                    .into());
                }
                if (attempts == 0 && revivals == 0) != last_error.is_none() {
                    return Err(format!("expired {id:?} last_error disagrees with tries").into());
                }
                if !((attempts > 0 && attempts < policy.tries_max()) || expired_at >= deadline) {
                    return Err(format!("expired {id:?} at {expired_at} before {deadline}").into());
                }
                MessageState::Expired {
                    expires_at: deadline,
                    expired_at,
                    available_at,
                    attempts,
                    last_error,
                }
            },
            (None, None, Some(claim)) => {
                let Some(tries) = database::queries::outbox::Try::new(attempts_raw, policy) else {
                    return Err(format!(
                        "claimed {id:?} has attempts {attempts_raw} for {policy:?}"
                    )
                    .into());
                };
                if revivals > 0 && last_error.is_none() {
                    return Err(format!("revived claimed {id:?} has no last_error").into());
                }
                if attempts == 1 && revivals == 0 && last_error.is_some() {
                    return Err(format!("first claim on {id:?} carries last_error").into());
                }
                MessageState::Claimed { expiry, claim, available_at, tries, last_error }
            },
            (None, None, None) => {
                if attempts >= policy.tries_max() {
                    return Err(
                        format!("waiting {id:?} reached {} tries", policy.tries_max()).into()
                    );
                }
                if (attempts == 0 && revivals == 0) != last_error.is_none() {
                    return Err(format!("waiting {id:?} last_error disagrees with tries").into());
                }
                if !expiry.unexpired(available_at) {
                    return Err(format!(
                        "waiting {id:?} available at {available_at} past {expiry:?}"
                    )
                    .into());
                }
                MessageState::Waiting { expiry, available_at, attempts, last_error }
            },
            _ => {
                return Err(format!(
                    "illegal state on {id:?}: \
                     dead={dead_at:?}, expired={expired_at:?}, claim={claim:?}"
                )
                .into());
            },
        };
        Ok(Self { id, address, payload, created_at, revivals, concurrency, policy, state })
    }
}

#[derive(Debug, Clone, Copy)]
struct Held {
    hold: database::queries::outbox::Hold,
    claim: u64,
    tries: database::queries::outbox::Try,
    expiry: ModelExpiry,
}

#[derive(Debug, Clone, PartialEq)]
struct Taken {
    id: database::queries::outbox::MessageId,
    address: database::queries::outbox::Address,
    payload: serde_json::Value,
    tries: database::queries::outbox::Try,
}

fn taken_of(claimed: &database::queries::outbox::Claimed) -> Taken {
    Taken {
        id: claimed.id(),
        address: claimed.address(),
        payload: (**claimed.payload()).clone(),
        tries: claimed.tries(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlannedPut {
    Retry(i64),
    Dead,
    Expired(i64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Put {
    Retry(i64),
    Dead,
    Expired,
    Lost,
}

fn put_of(put: database::queries::outbox::PutBack) -> Put {
    match put {
        database::queries::outbox::PutBack::Retry { at } => Put::Retry(since_start(at)),
        database::queries::outbox::PutBack::Dead => Put::Dead,
        database::queries::outbox::PutBack::Expired => Put::Expired,
        database::queries::outbox::PutBack::Lost => Put::Lost,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Revival {
    Revived,
    PastItsExpiry(i64),
    NoneDead,
}

fn revival_of(revival: database::queries::outbox::Revival) -> Revival {
    match revival {
        database::queries::outbox::Revival::Revived => Revival::Revived,
        database::queries::outbox::Revival::PastItsExpiry { expires_at } => {
            Revival::PastItsExpiry(since_start(expires_at))
        },
        database::queries::outbox::Revival::NoneDead => Revival::NoneDead,
    }
}

#[derive(Debug, Default)]
struct Outcome {
    expired: Vec<(database::queries::outbox::MessageId, database::queries::outbox::Address)>,
    buried: usize,
    released: usize,
    purged: usize,
    taken: Vec<(database::queries::outbox::MessageId, Observed)>,
    held_back: Vec<Observed>,
    next_due: Option<i64>,
}

#[derive(Debug, Default)]
struct Model {
    now: i64,
    claims: u64,
    messages: std::collections::BTreeMap<database::queries::outbox::MessageId, Message>,
}

impl Model {
    fn send(
        &mut self,
        id: database::queries::outbox::MessageId,
        payload: serde_json::Value,
        spec: SendSpec,
    ) {
        assert!(self.messages.len() < ACTIONS_MAX, "messages past {ACTIONS_MAX}");
        let expiry = match spec.kind {
            database::queries::outbox::Kind::Expiring(time_to_live) => {
                ModelExpiry::Expiring(self.now + microseconds(time_to_live.get()))
            },
            database::queries::outbox::Kind::Lasting => ModelExpiry::Lasting,
        };
        let message = Message {
            id,
            address: spec.address,
            payload,
            created_at: self.now,
            revivals: 0,
            concurrency: spec.concurrency,
            policy: spec.policy,
            state: MessageState::Waiting {
                expiry,
                available_at: self.now,
                attempts: 0,
                last_error: None,
            },
        };
        let replaced = self.messages.insert(id, message);
        assert!(replaced.is_none(), "duplicate outbox id {id:?}");
    }

    fn due(
        &self,
        addresses: &[database::queries::outbox::Address],
    ) -> Vec<database::queries::outbox::MessageId> {
        let now = self.now;
        let mut due: Vec<(i64, database::queries::outbox::MessageId)> = self
            .messages
            .values()
            .filter_map(|message| {
                if !addresses.contains(&message.address) {
                    return None;
                }
                match message.state {
                    MessageState::Waiting { expiry, available_at, attempts, .. }
                        if available_at <= now
                            && expiry.unexpired(now)
                            && attempts < message.policy.tries_max() =>
                    {
                        Some((available_at, message.id))
                    },
                    MessageState::Waiting { .. }
                    | MessageState::Claimed { .. }
                    | MessageState::Dead { .. }
                    | MessageState::Expired { .. } => None,
                }
            })
            .collect();
        due.sort_unstable();
        due.into_iter().map(|(_, id)| id).collect()
    }

    fn held(&self, address: database::queries::outbox::Address) -> bool {
        self.messages.values().any(|message| {
            message.address == address && matches!(message.state, MessageState::Claimed { .. })
        })
    }

    fn held_serial(&self, address: database::queries::outbox::Address) -> bool {
        self.messages.values().any(|message| {
            message.address == address
                && message.concurrency == database::queries::outbox::Concurrency::Serial
                && matches!(message.state, MessageState::Claimed { .. })
        })
    }

    fn take(
        &mut self,
        id: database::queries::outbox::MessageId,
        claim: u64,
        concurrency: database::queries::outbox::Concurrency,
    ) {
        let now = self.now;
        let address = self
            .messages
            .get(&id)
            .unwrap_or_else(|| unreachable!("taking missing message {id:?}"))
            .address;
        assert!(!self.held_serial(address), "claim on serial-held address {}", address.get());
        if concurrency == database::queries::outbox::Concurrency::Serial {
            assert!(!self.held(address), "serial claim on held address {}", address.get());
        }
        let until = now + microseconds(database::queries::outbox::CLAIM_FOR);
        let message = self
            .messages
            .get_mut(&id)
            .unwrap_or_else(|| unreachable!("taking missing message {id:?}"));
        let MessageState::Waiting { expiry, available_at, attempts, last_error } = &message.state
        else {
            unreachable!("taking non-waiting message {id:?}");
        };
        assert!(*available_at <= now, "taking future message {id:?}");
        assert!(expiry.unexpired(now), "taking expired message {id:?}");
        let next_attempt = i16::try_from(*attempts + 1).unwrap_or_else(|_| unreachable!());
        let tries = database::queries::outbox::Try::new(next_attempt, message.policy)
            .unwrap_or_else(|| unreachable!("taking exhausted message {id:?}"));
        message.state = MessageState::Claimed {
            expiry: *expiry,
            claim,
            available_at: until,
            tries,
            last_error: last_error.clone(),
        };
        message.concurrency = concurrency;
    }

    fn claim(&mut self, rooms: &database::queries::outbox::Rooms) -> Outcome {
        let now = self.now;
        let claim = self.claims;
        self.claims += 1;
        let entries = rooms.entries();
        let addresses: Vec<database::queries::outbox::Address> =
            entries.iter().map(|entry| entry.address).collect();
        let mut outcome = Outcome::default();
        for message in self.messages.values_mut() {
            if !addresses.contains(&message.address) {
                continue;
            }
            match &message.state {
                MessageState::Waiting { expiry, available_at, attempts, last_error }
                    if *available_at <= now =>
                {
                    if let ModelExpiry::Expiring(expires_at) = *expiry
                        && expires_at <= now
                    {
                        message.state = MessageState::Expired {
                            expires_at,
                            expired_at: now,
                            available_at: *available_at,
                            attempts: *attempts,
                            last_error: last_error.clone(),
                        };
                        outcome.expired.push((message.id, message.address));
                    }
                },
                MessageState::Claimed { expiry, available_at, tries, .. }
                    if *available_at <= now =>
                {
                    let attempts = tries.get().unsigned_abs();
                    if let ModelExpiry::Expiring(expires_at) = *expiry
                        && expires_at <= now
                    {
                        message.state = MessageState::Expired {
                            expires_at,
                            expired_at: now,
                            available_at: *available_at,
                            attempts,
                            last_error: Some(LAPSED_PAST_ITS_EXPIRY.to_owned()),
                        };
                        outcome.expired.push((message.id, message.address));
                    } else if attempts == message.policy.tries_max() {
                        message.state = MessageState::Dead {
                            expiry: *expiry,
                            dead_at: now,
                            available_at: *available_at,
                            last_error: LAST_LAPSED.to_owned(),
                        };
                        outcome.buried += 1;
                    } else {
                        message.state = MessageState::Waiting {
                            expiry: *expiry,
                            available_at: *available_at,
                            attempts,
                            last_error: Some(LAPSED.to_owned()),
                        };
                        outcome.released += 1;
                    }
                },
                MessageState::Waiting { .. }
                | MessageState::Claimed { .. }
                | MessageState::Dead { .. }
                | MessageState::Expired { .. } => {},
            }
        }
        let kept_since = now - microseconds(database::queries::outbox::EXPIRED_KEPT_FOR);
        let before = self.messages.len();
        self.messages.retain(|_, message| match message.state {
            MessageState::Expired { expired_at, .. } => expired_at > kept_since,
            MessageState::Waiting { .. }
            | MessageState::Claimed { .. }
            | MessageState::Dead { .. } => true,
        });
        assert!(self.messages.len() <= before);
        outcome.purged = before - self.messages.len();

        let mut shared_concurrent = Vec::new();
        let mut shared_serial = Vec::new();
        for &database::queries::outbox::AddressRoom { address, room } in entries {
            let (rows_max, concurrency, how) = match room {
                database::queries::outbox::Room::Open(
                    database::queries::outbox::OpenRoom::Concurrent(rows),
                ) => (
                    usize::from(rows.get()),
                    database::queries::outbox::Concurrency::Concurrent,
                    Observed::ClaimedOpenConcurrent,
                ),
                database::queries::outbox::Room::Open(
                    database::queries::outbox::OpenRoom::Serial,
                ) => {
                    (1, database::queries::outbox::Concurrency::Serial, Observed::ClaimedOpenSerial)
                },
                database::queries::outbox::Room::Shared(
                    database::queries::outbox::Concurrency::Concurrent,
                ) => {
                    shared_concurrent.push(address);
                    continue;
                },
                database::queries::outbox::Room::Shared(
                    database::queries::outbox::Concurrency::Serial,
                ) => {
                    shared_serial.push(address);
                    continue;
                },
                database::queries::outbox::Room::Full => continue,
            };
            let due = self.due(&[address]);
            if concurrency == database::queries::outbox::Concurrency::Serial && self.held(address) {
                if !due.is_empty() {
                    outcome.held_back.push(Observed::OpenSerialHeldBack);
                }
                continue;
            }
            if concurrency == database::queries::outbox::Concurrency::Concurrent
                && self.held_serial(address)
            {
                if !due.is_empty() {
                    outcome.held_back.push(Observed::OpenConcurrentHeldBack);
                }
                continue;
            }
            for id in due.into_iter().take(rows_max) {
                self.take(id, claim, concurrency);
                outcome.taken.push((id, how));
            }
        }
        let mut open_concurrent = Vec::new();
        for address in shared_concurrent {
            if self.held_serial(address) {
                if !self.due(&[address]).is_empty() {
                    outcome.held_back.push(Observed::SharedConcurrentHeldBack);
                }
            } else {
                open_concurrent.push(address);
            }
        }
        let mut open_serial = Vec::new();
        for address in shared_serial {
            if self.held(address) {
                if !self.due(&[address]).is_empty() {
                    outcome.held_back.push(Observed::SharedSerialHeldBack);
                }
            } else {
                open_serial.push(address);
            }
        }
        let mut claimable = open_concurrent;
        claimable.extend_from_slice(&open_serial);
        if let Some(&id) = self.due(&claimable).first() {
            let address = self
                .messages
                .get(&id)
                .unwrap_or_else(|| unreachable!("due shared message {id:?} missing"))
                .address;
            let concurrency = if open_serial.contains(&address) {
                database::queries::outbox::Concurrency::Serial
            } else {
                database::queries::outbox::Concurrency::Concurrent
            };
            self.take(id, claim, concurrency);
            outcome.taken.push((id, Observed::ClaimedShared));
        }

        outcome.next_due = self
            .messages
            .values()
            .filter_map(|message| {
                if !addresses.contains(&message.address) {
                    return None;
                }
                match message.state {
                    MessageState::Waiting { expiry, available_at, .. }
                    | MessageState::Claimed { expiry, available_at, .. }
                        if available_at > now && expiry.unexpired(available_at) =>
                    {
                        Some(available_at)
                    },
                    MessageState::Waiting { .. }
                    | MessageState::Claimed { .. }
                    | MessageState::Dead { .. }
                    | MessageState::Expired { .. } => None,
                }
            })
            .min();
        assert!(
            outcome.expired.len() < usize::from(database::queries::outbox::EXPIRED_MAX.get()),
            "{} expired reached sweep cap",
            outcome.expired.len()
        );
        assert!(
            outcome.buried < usize::from(database::queries::outbox::BURIED_MAX.get()),
            "{} buried reached sweep cap",
            outcome.buried
        );
        assert!(
            outcome.released < usize::from(database::queries::outbox::RELEASED_MAX.get()),
            "{} released reached sweep cap",
            outcome.released
        );
        assert!(
            outcome.purged < usize::from(database::queries::outbox::PURGED_MAX.get()),
            "{} purged reached sweep cap",
            outcome.purged
        );
        if let Some(next_due) = outcome.next_due {
            assert!(next_due > now, "next_due {next_due} is not after {now}");
        }
        outcome
    }

    fn held_of(&self, hold: database::queries::outbox::Hold, claim: u64) -> Held {
        let id = hold.id();
        let message = self
            .messages
            .get(&id)
            .unwrap_or_else(|| unreachable!("claimed message {id:?} missing from model"));
        let MessageState::Claimed { expiry, claim: current_claim, tries, .. } = message.state
        else {
            unreachable!("claimed message {id:?} is not in Claimed state");
        };
        assert_eq!(current_claim, claim, "message {id:?} does not carry claim {claim}");
        Held { hold, claim, tries, expiry }
    }

    fn carries(&self, held: &Held) -> bool {
        self.messages.get(&held.hold.id()).is_some_and(|message| {
            matches!(
                message.state,
                MessageState::Claimed { claim, available_at, .. }
                    if claim == held.claim && available_at > self.now
            )
        })
    }

    fn dead(&self, id: database::queries::outbox::MessageId) -> bool {
        self.messages
            .get(&id)
            .is_some_and(|message| matches!(message.state, MessageState::Dead { .. }))
    }

    fn finish(&mut self, held: &Held) -> bool {
        if !self.carries(held) {
            return false;
        }
        let removed = self
            .messages
            .remove(&held.hold.id())
            .unwrap_or_else(|| unreachable!("carried message {:?} missing", held.hold.id()));
        assert!(
            matches!(removed.state, MessageState::Claimed { .. }),
            "finished a non-claimed message {:?}",
            held.hold.id()
        );
        true
    }

    fn fail(&mut self, held: &Held) -> Put {
        let now = self.now;
        let policy = held.tries.policy();
        let tries = held.tries.get().unsigned_abs();
        let pause_first = microseconds(policy.pause_first());
        let pause_max = microseconds(policy.pause_max());
        let next = (tries < policy.tries_max()).then(|| {
            let doublings = u32::from(tries - 1);
            let pause = 2_i64
                .checked_pow(doublings)
                .and_then(|times| pause_first.checked_mul(times))
                .map_or(pause_max, |pause| pause.min(pause_max));
            assert!(pause >= pause_first);
            assert!(pause <= pause_max);
            now + pause
        });
        let ends_at = next.unwrap_or(now);
        let planned = match (held.expiry, next) {
            (ModelExpiry::Expiring(expires_at), _) if ends_at >= expires_at => {
                PlannedPut::Expired(expires_at)
            },
            (_, Some(at)) => PlannedPut::Retry(at),
            (_, None) => PlannedPut::Dead,
        };
        let Some(message) = self.messages.get_mut(&held.hold.id()) else {
            return Put::Lost;
        };
        let MessageState::Claimed { expiry, claim, available_at, tries: current_tries, .. } =
            message.state
        else {
            return Put::Lost;
        };
        if claim != held.claim || available_at <= now {
            return Put::Lost;
        }
        assert_eq!(current_tries, held.tries, "hold tries out of sync on {:?}", held.hold.id());
        assert_eq!(expiry, held.expiry, "hold expiry out of sync on {:?}", held.hold.id());
        match planned {
            PlannedPut::Retry(at) => {
                message.state = MessageState::Waiting {
                    expiry,
                    available_at: at,
                    attempts: tries,
                    last_error: Some(FAILED.to_owned()),
                };
                Put::Retry(at)
            },
            PlannedPut::Dead => {
                message.state = MessageState::Dead {
                    expiry,
                    dead_at: now,
                    available_at,
                    last_error: FAILED.to_owned(),
                };
                Put::Dead
            },
            PlannedPut::Expired(expires_at) => {
                message.state = MessageState::Expired {
                    expires_at,
                    expired_at: now,
                    available_at,
                    attempts: tries,
                    last_error: Some(FAILED.to_owned()),
                };
                Put::Expired
            },
        }
    }

    fn revive(
        &mut self,
        id: database::queries::outbox::MessageId,
        addresses: &[database::queries::outbox::Address],
    ) -> Revival {
        assert!(addresses.len() <= MODELLED.len(), "too many addresses: {}", addresses.len());
        let now = self.now;
        let Some(message) =
            self.messages.get_mut(&id).filter(|message| addresses.contains(&message.address))
        else {
            return Revival::NoneDead;
        };
        let MessageState::Dead { expiry, last_error, .. } = &message.state else {
            return Revival::NoneDead;
        };
        match *expiry {
            ModelExpiry::Lasting => {
                message.state = MessageState::Waiting {
                    expiry: ModelExpiry::Lasting,
                    available_at: now,
                    attempts: 0,
                    last_error: Some(last_error.clone()),
                };
                message.revivals += 1;
                Revival::Revived
            },
            ModelExpiry::Expiring(expires_at) if expires_at > now => {
                message.state = MessageState::Waiting {
                    expiry: ModelExpiry::Expiring(expires_at),
                    available_at: now,
                    attempts: 0,
                    last_error: Some(last_error.clone()),
                };
                message.revivals += 1;
                Revival::Revived
            },
            ModelExpiry::Expiring(expires_at) => Revival::PastItsExpiry(expires_at),
        }
    }

    fn revive_all(
        &mut self,
        address: database::queries::outbox::Address,
    ) -> Vec<database::queries::outbox::MessageId> {
        let now = self.now;
        let mut revived = Vec::new();
        for message in self.messages.values_mut() {
            if message.address == address
                && let MessageState::Dead { expiry, last_error, .. } = &message.state
                && expiry.unexpired(now)
            {
                let expiry = *expiry;
                let last_error = last_error.clone();
                message.state = MessageState::Waiting {
                    expiry,
                    available_at: now,
                    attempts: 0,
                    last_error: Some(last_error),
                };
                message.revivals += 1;
                revived.push(message.id);
            }
        }
        assert!(
            revived.len() < usize::from(database::queries::outbox::REVIVED_MAX.get()),
            "revived {} reached sweep cap",
            revived.len()
        );
        revived
    }

    fn count(
        &self,
        addresses: &[database::queries::outbox::Address],
    ) -> database::queries::outbox::Counts {
        assert!(addresses.len() <= MODELLED.len(), "too many addresses: {}", addresses.len());
        let mut waiting =
            std::collections::BTreeMap::<database::queries::outbox::Address, u64>::new();
        let mut unhandled =
            std::collections::BTreeMap::<database::queries::outbox::Address, u64>::new();
        let mut dead = std::collections::BTreeMap::<database::queries::outbox::Address, u64>::new();
        let mut expired =
            std::collections::BTreeMap::<database::queries::outbox::Address, u64>::new();
        for message in self.messages.values() {
            let bucket = match message.state {
                MessageState::Waiting { .. } | MessageState::Claimed { .. } => {
                    if addresses.contains(&message.address) { &mut waiting } else { &mut unhandled }
                },
                MessageState::Dead { .. } => &mut dead,
                MessageState::Expired { .. } => &mut expired,
            };
            *bucket.entry(message.address).or_default() += 1;
        }
        database::queries::outbox::Counts {
            waiting: counts_of(waiting),
            unhandled: counts_of(unhandled),
            dead: counts_of(dead),
            expired: counts_of(expired),
            more: false,
        }
    }
}

fn counts_of(
    by_address: std::collections::BTreeMap<database::queries::outbox::Address, u64>,
) -> Vec<database::queries::outbox::AddressCount> {
    let mut counts: Vec<database::queries::outbox::AddressCount> = by_address
        .into_iter()
        .map(|(address, messages)| database::queries::outbox::AddressCount {
            address: address.get().to_owned(),
            messages,
        })
        .collect();
    counts.sort_by(|left, right| {
        right.messages.cmp(&left.messages).then_with(|| left.address.cmp(&right.address))
    });
    counts
}

fn claim_index(
    tokens: &mut std::collections::BTreeMap<database::types::Uuidv7, u64>,
    token: database::types::Uuidv7,
    fresh: Option<u64>,
) -> Result<u64, Failed> {
    if let Some(&claim) = tokens.get(&token) {
        return Ok(claim);
    }
    match fresh {
        Some(claim) if !tokens.values().any(|&known| known == claim) => {
            let replaced = tokens.insert(token, claim);
            assert!(replaced.is_none(), "claim token {} already recorded", *token);
            Ok(claim)
        },
        Some(claim) => Err(format!("a second distinct token {} for claim {claim}", *token).into()),
        None => Err(format!("an unexpected fresh claim token {} outside a claim", *token).into()),
    }
}

async fn modelled_rows(
    client: &tokio_postgres::Client,
    tokens: &mut std::collections::BTreeMap<database::types::Uuidv7, u64>,
    fresh: Option<u64>,
) -> Result<Vec<Message>, Failed> {
    let rows_limit = i64::try_from(ACTIONS_MAX + 1).unwrap_or_else(|_| unreachable!());
    let rows = client.query(MODELLED_COLUMNS, &[&micros_of(at(0)), &rows_limit]).await?;
    assert!(rows.len() <= ACTIONS_MAX, "{} rows, past {ACTIONS_MAX}", rows.len());
    let mut messages = Vec::with_capacity(rows.len());
    for row in &rows {
        messages.push(Message::from_columns(row, tokens, fresh)?);
    }
    Ok(messages)
}

async fn send_modelled(
    setup: &Setup,
    spec: SendSpec,
    payload: serde_json::Value,
) -> Result<database::queries::outbox::MessageId, Failed> {
    let payload = database::queries::outbox::Payload::new(payload)?;
    let sent = setup.database.write(async |connection| {
        database::queries::outbox::send(
            connection,
            spec.address,
            &payload,
            spec.kind,
            spec.policy,
            spec.concurrency,
        )
        .await
    });
    Ok(sent.await?)
}

#[test]
fn sends_claims_finishes_fails_and_revives_in_any_order_leave_the_table_the_model_s() {
    let config = proptest::test_runner::Config {
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let setup = runtime.block_on(Setup::new()).unwrap();
    let handled = database::queries::outbox::HandledAddresses::new(&MODELLED)
        .unwrap_or_else(|error| unreachable!("{error}"));
    let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
    let fail = |error: &dyn std::error::Error| {
        proptest::test_runner::TestCaseError::fail(error.to_string())
    };
    runner
        .run(&actions(), |actions| {
            proptest::prop_assert!(actions.len() <= ACTIONS_MAX);
            runtime
                .block_on(setup.client.batch_execute("TRUNCATE outbox RESTART IDENTITY"))
                .map_err(|error| fail(&error))?;
            setup.at(0);
            let mut model = Model::default();
            let mut tokens = std::collections::BTreeMap::new();
            let mut holds: Vec<Held> = Vec::new();
            let mut sent: Vec<database::queries::outbox::MessageId> = Vec::new();
            for action in &actions {
                let mut fresh = None;
                match action {
                    Action::Wait(wait_microseconds) => {
                        let delta =
                            i64::try_from(*wait_microseconds).unwrap_or_else(|_| unreachable!());
                        model.now = model.now.checked_add(delta).unwrap_or_else(|| unreachable!());
                        setup.at(model.now);
                    },
                    Action::Send(spec) => {
                        let payload = serde_json::json!({ "message": sent.len() });
                        let id = runtime
                            .block_on(send_modelled(&setup, *spec, payload.clone()))
                            .map_err(|error| fail(&*error))?;
                        proptest::prop_assert!(sent.iter().all(|before| *before < id));
                        model.send(id, payload, *spec);
                        sent.push(id);
                        let kind = match spec.kind {
                            database::queries::outbox::Kind::Expiring(_) => Observed::SentExpiring,
                            database::queries::outbox::Kind::Lasting => Observed::SentLasting,
                        };
                        seen.borrow_mut().insert(kind);
                    },
                    Action::Claim(choices) => {
                        let entries =
                            MODELLED.into_iter().zip(choices).filter_map(|(address, room)| {
                                room.map(|room| database::queries::outbox::AddressRoom {
                                    address,
                                    room,
                                })
                            });
                        let rooms = database::queries::outbox::Rooms::new(entries.collect());
                        let any_room = choices.iter().any(|choice| {
                            !matches!(choice, None | Some(database::queries::outbox::Room::Full))
                        });
                        proptest::prop_assert_eq!(rooms.is_ok(), any_room, "{:?}", action);
                        let Ok(rooms) = rooms else {
                            continue;
                        };
                        let claim = runtime
                            .block_on(setup.database.write(async |connection| {
                                database::queries::outbox::claim(connection, &rooms).await
                            }))
                            .map_err(|error| fail(&error))?;
                        let this_claim = model.claims;
                        fresh = Some(this_claim);
                        let outcome = model.claim(&rooms);
                        proptest::prop_assert_eq!(claim.now, at(model.now));
                        let mut expired: Vec<(
                            database::queries::outbox::MessageId,
                            database::queries::outbox::Address,
                        )> = claim
                            .expired
                            .iter()
                            .map(|expired| (expired.id, expired.address))
                            .collect();
                        expired.sort_unstable();
                        proptest::prop_assert_eq!(&expired, &outcome.expired, "{:?}", action);
                        proptest::prop_assert_eq!(claim.buried, outcome.buried, "{:?}", action);
                        proptest::prop_assert_eq!(claim.released, outcome.released, "{:?}", action);
                        proptest::prop_assert_eq!(claim.purged, outcome.purged, "{:?}", action);
                        proptest::prop_assert_eq!(
                            claim.next_due.map(since_start),
                            outcome.next_due,
                            "{:?}",
                            action
                        );
                        let mut taken: Vec<Taken> = claim.messages.iter().map(taken_of).collect();
                        taken.sort_by_key(|taken| taken.id);
                        let mut expected_taken: Vec<Taken> = outcome
                            .taken
                            .iter()
                            .map(|(id, _)| {
                                let message = model.messages.get(id).unwrap_or_else(|| {
                                    unreachable!("taken message {id:?} missing from model")
                                });
                                let MessageState::Claimed { tries, .. } = message.state else {
                                    unreachable!("taken message {id:?} is not claimed");
                                };
                                Taken {
                                    id: message.id,
                                    address: message.address,
                                    payload: message.payload.clone(),
                                    tries,
                                }
                            })
                            .collect();
                        expected_taken.sort_by_key(|taken| taken.id);
                        proptest::prop_assert_eq!(&taken, &expected_taken, "{:?}", action);
                        let mut claimed = claim.messages;
                        claimed.sort_by_key(database::queries::outbox::Claimed::id);
                        for message in &claimed {
                            holds.push(model.held_of(message.hold(), this_claim));
                        }
                        let mut seen = seen.borrow_mut();
                        seen.extend(outcome.taken.iter().map(|&(_, how)| how));
                        seen.extend(outcome.held_back.iter().copied());
                        if !outcome.expired.is_empty() {
                            seen.insert(Observed::ExpiredByAClaim);
                        }
                        if outcome.buried > 0 {
                            seen.insert(Observed::Buried);
                        }
                        if outcome.released > 0 {
                            seen.insert(Observed::Released);
                        }
                        if outcome.purged > 0 {
                            seen.insert(Observed::Purged);
                        }
                    },
                    Action::Finish(pick) => {
                        let Some(held) = picked(&holds, |held| model.carries(held), *pick) else {
                            continue;
                        };
                        let finished = runtime
                            .block_on(setup.finish(held.hold))
                            .map_err(|error| fail(&error))?;
                        let expected = model.finish(&held);
                        seen.borrow_mut().insert(if expected {
                            Observed::Finished
                        } else {
                            Observed::FinishedLost
                        });
                        proptest::prop_assert_eq!(finished, expected, "{:?}", action);
                    },
                    Action::Fail(pick) => {
                        let Some(held) = picked(&holds, |held| model.carries(held), *pick) else {
                            continue;
                        };
                        let put = runtime
                            .block_on(setup.fail(held.hold, FAILED))
                            .map_err(|error| fail(&error))?;
                        let expected = model.fail(&held);
                        seen.borrow_mut().insert(match expected {
                            Put::Retry(_) => Observed::PutBackToRetry,
                            Put::Dead => Observed::PutBackDead,
                            Put::Expired => Observed::PutBackExpired,
                            Put::Lost => Observed::PutBackLost,
                        });
                        proptest::prop_assert_eq!(put_of(put), expected, "{:?}", action);
                    },
                    Action::Revive(pick, mask) => {
                        let Some(id) = picked(&sent, |id| model.dead(*id), *pick) else {
                            continue;
                        };
                        let addresses = masked(*mask);
                        let revival = runtime
                            .block_on(setup.revive(id, &addresses))
                            .map_err(|error| fail(&error))?;
                        let expected = model.revive(id, &addresses);
                        seen.borrow_mut().insert(match expected {
                            Revival::Revived => Observed::Revived,
                            Revival::PastItsExpiry(_) => Observed::RevivePastItsExpiry,
                            Revival::NoneDead => Observed::ReviveNoneDead,
                        });
                        proptest::prop_assert_eq!(revival_of(revival), expected, "{:?}", action);
                    },
                    Action::ReviveAll(address) => {
                        let resolved = handled
                            .resolve(*address)
                            .unwrap_or_else(|| unreachable!("{} is not handled", address.get()));
                        let revived = runtime
                            .block_on(setup.database.write(async |connection| {
                                database::queries::outbox::revive_all(connection, resolved).await
                            }))
                            .map_err(|error| fail(&error))?;
                        let expected = model.revive_all(*address);
                        if !expected.is_empty() {
                            seen.borrow_mut().insert(Observed::RevivedAll);
                        }
                        proptest::prop_assert_eq!(revived, expected, "{:?}", action);
                    },
                    Action::Count(mask) => {
                        let addresses = masked(*mask);
                        let counts = runtime
                            .block_on(setup.count(&addresses))
                            .map_err(|error| fail(&error))?;
                        proptest::prop_assert_eq!(counts, model.count(&addresses), "{:?}", action);
                    },
                }
                let rows = runtime
                    .block_on(modelled_rows(&setup.client, &mut tokens, fresh))
                    .map_err(|error| fail(&*error))?;
                let expected_rows: Vec<Message> = model.messages.values().cloned().collect();
                proptest::prop_assert_eq!(&rows, &expected_rows, "after {:?}", action);
            }
            Ok(())
        })
        .unwrap();

    assert_eq!(seen.into_inner(), ALL_OBSERVED.into_iter().collect());
}
