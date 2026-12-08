#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Topic(&'static str);

pub const TOPIC_SIZE_MAX: usize = 64;

impl Topic {
    #[must_use]
    pub const fn new(topic: &'static str) -> Self {
        assert!(is_topic(topic), "a watch's topic is lowercase words joined by '-'");
        Self(topic)
    }

    #[must_use]
    pub const fn get(self) -> &'static str {
        self.0
    }
}

const fn is_topic(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > TOPIC_SIZE_MAX {
        return false;
    }
    let mut word_starts = true;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'a'..=b'z' | b'0'..=b'9' => word_starts = false,
            b'-' if !word_starts => word_starts = true,
            _ => return false,
        }
        index += 1;
    }
    !word_starts
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(u64);

impl Version {
    #[must_use]
    pub const fn new(version: u64) -> Self {
        Self(version)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Versioned<V> {
    pub version: Version,
    pub value: V,
}

pub type Values<W> = Vec<(<W as Watch>::Key, Versioned<<W as Watch>::Value>)>;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Slot<V> {
    Unread,
    Present(Versioned<V>),
    Gone,
}

pub trait Watch: Send + Sync + 'static {
    const TOPIC: Topic;

    type Key: Clone + Eq + std::hash::Hash + std::fmt::Debug + Send + Sync + 'static;

    type Value: Clone + Send + Sync + 'static;

    fn key(text: &str) -> Option<Self::Key>;

    fn format_key(key: &Self::Key) -> String;

    fn read(
        connection: &mut database::ReadConnection<'_>,
        keys: &[Self::Key],
    ) -> impl Future<Output = Result<Values<Self>, database::Error>> + Send;

    fn is_last(value: &Self::Value) -> bool;
}

pub async fn changed<W: Watch>(
    connection: &mut database::WriteConnection<'_>,
    key: &W::Key,
) -> Result<(), database::Error> {
    let text = W::format_key(key);
    assert_eq!(W::key(&text).as_ref(), Some(key), "{text}: a key of {:?}", W::TOPIC);
    let payload = format!("{} {text}", W::TOPIC.get());
    database::listen::notify(connection, database::listen::Channel::Watch, &payload).await
}

pub const STREAMS_MAX: std::num::NonZeroUsize = std::num::NonZeroUsize::new(1024).unwrap();

pub const IDLE_MAX: std::time::Duration = std::time::Duration::from_mins(10);

pub const READ_KEYS_MAX: usize = 100;

struct Bounds {
    stop: stop::Stop,
    streams: std::sync::Arc<tokio::sync::Semaphore>,
    streams_max: std::num::NonZeroUsize,
    idle_max: std::time::Duration,
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadOutcome {
    Succeeded,
    Failed,
}

pub struct Builder {
    hubs: Vec<std::sync::Arc<dyn Fanout>>,
    bounds: std::sync::Arc<Bounds>,
    guard: stop::Guard,
}

impl Builder {
    #[expect(
        clippy::new_without_default,
        reason = "it holds the guard of its watches' stop, and is no value of nothing"
    )]
    #[must_use]
    pub fn new() -> Self {
        Self::bounded(STREAMS_MAX, IDLE_MAX)
    }

    #[must_use]
    pub fn bounded(streams_max: std::num::NonZeroUsize, idle_max: std::time::Duration) -> Self {
        assert!(!idle_max.is_zero(), "a watch idle for no time would end at once");
        let (stop, guard) = stop::new();
        let streams = std::sync::Arc::new(tokio::sync::Semaphore::new(streams_max.get()));
        let bounds = std::sync::Arc::new(Bounds { stop, streams, streams_max, idle_max });
        Self { hubs: Vec::new(), bounds, guard }
    }

    pub fn hub<W: Watch>(&mut self) -> Hub<W> {
        let topic = W::TOPIC;
        assert!(self.hubs.iter().all(|hub| hub.topic() != topic), "{topic:?}: a hub already");
        let held = std::sync::Mutex::new(crate::watch::held::Held::new());
        let hub = std::sync::Arc::new(HubState::<W> {
            held,
            bounds: std::sync::Arc::clone(&self.bounds),
        });
        let fanout: std::sync::Arc<dyn Fanout> = hub.clone();
        self.hubs.push(fanout);
        Hub(hub)
    }

    pub fn build(self) -> Watches {
        Watches { hubs: self.hubs, _guard: self.guard }
    }
}

#[must_use = "drive Watches with scaffold::watch::run so its hubs receive changes"]
pub struct Watches {
    hubs: Vec<std::sync::Arc<dyn Fanout>>,
    _guard: stop::Guard,
}

impl Watches {
    pub fn heard(&self, payload: &str) {
        let Some((topic, key)) = payload.split_once(' ') else {
            tracing::warn!(payload, "a watch's notification that names no key");
            return;
        };
        let Some(hub) = self.hubs.iter().find(|hub| hub.topic().get() == topic) else {
            tracing::warn!(topic, "a watch's notification of a topic that has no hub");
            return;
        };
        hub.changed(key);
    }

    pub fn mark_all(&self) {
        for hub in &self.hubs {
            hub.all_changed();
        }
    }

    #[must_use]
    pub fn has_changed(&self) -> bool {
        self.hubs.iter().any(|hub| hub.has_changed())
    }

    pub async fn read_changed(&self, database: &database::Pool) -> ReadOutcome {
        let mut read = ReadOutcome::Succeeded;
        for hub in &self.hubs {
            if let Err(error) = hub.read_changed(database).await {
                let topic = hub.topic().get();
                tracing::warn!(%error, topic, "a watch's read failed");
                read = ReadOutcome::Failed;
            }
        }
        read
    }
}

pub struct Hub<W: Watch>(std::sync::Arc<HubState<W>>);

impl<W: Watch> Clone for Hub<W> {
    fn clone(&self) -> Self {
        Self(std::sync::Arc::clone(&self.0))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Full,
    Stopping,
}

#[must_use]
pub enum Opened<W: Watch> {
    Watching { first: W::Value, watcher: Watcher<W> },
    NotFound,
    Refused(Refused),
}

impl<W: Watch> Hub<W> {
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn stopped() -> Self {
        let mut builder = Builder::new();
        builder.hub()
    }

    pub async fn open(
        &self,
        database: &database::Pool,
        key: W::Key,
    ) -> Result<Opened<W>, database::Error> {
        let bounds = &self.0.bounds;
        if bounds.stop.is_closed() {
            return Ok(Opened::Refused(Refused::Stopping));
        }
        let Ok(permit) = std::sync::Arc::clone(&bounds.streams).try_acquire_owned() else {
            return Ok(Opened::Refused(Refused::Full));
        };
        let mut subscription = self.subscribe(key.clone(), permit);
        let read_key = key.clone();
        let read = database.read(async move |connection| {
            W::read(connection, std::slice::from_ref(&read_key)).await
        });
        let mut read = read.await?;
        assert!(read.len() <= 1, "{} values of one key", read.len());
        let Some((read_key, versioned)) = read.pop() else {
            return Ok(Opened::NotFound);
        };
        assert_eq!(read_key, key, "a read of one key gave another");
        let held = self.0.lock();
        let Some(sender) = held.sender(&key) else {
            unreachable!("a key is held while it has a watcher: {key:?}");
        };
        offer(sender, Some(versioned));
        drop(held);
        let first = match &*subscription.receiver().borrow_and_update() {
            Slot::Present(first) => first.clone(),
            Slot::Gone => return Ok(Opened::NotFound),
            Slot::Unread => unreachable!("an offer of a value leaves one held"),
        };
        let sent = Sent::after_sending::<W>(&first, self.0.bounds.idle_max);
        Ok(Opened::Watching { first: first.value, watcher: Watcher { subscription, sent } })
    }

    fn subscribe(&self, key: W::Key, permit: tokio::sync::OwnedSemaphorePermit) -> Subscription<W> {
        let receiver = self.0.lock().subscribe(key.clone(), self.0.bounds.streams_max);
        Subscription {
            hub: std::sync::Arc::clone(&self.0),
            key,
            receiver: Some(receiver),
            _permit: permit,
        }
    }
}

fn offer<V>(sender: &tokio::sync::watch::Sender<Slot<V>>, found: Option<Versioned<V>>) {
    let version = found.as_ref().map(|found| found.version);
    sender.send_if_modified(|held| {
        let newer = match (&*held, &found) {
            (Slot::Gone, _) => false,
            (Slot::Unread, _) | (Slot::Present(_), None) => true,
            (Slot::Present(held), Some(found)) => found.version > held.version,
        };
        if newer {
            *held = found.map_or(Slot::Gone, Slot::Present);
        }
        newer
    });
    let held = match (&*sender.borrow(), version) {
        (Slot::Gone, _) => true,
        (Slot::Present(held), Some(version)) => held.version >= version,
        (Slot::Present(_), None) | (Slot::Unread, _) => false,
    };
    assert!(held, "an older value held, or none");
}

struct HubState<W: Watch> {
    held: std::sync::Mutex<crate::watch::held::Held<W>>,
    bounds: std::sync::Arc<Bounds>,
}

impl<W: Watch> HubState<W> {
    fn lock(&self) -> std::sync::MutexGuard<'_, crate::watch::held::Held<W>> {
        self.held.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

trait Fanout: Send + Sync {
    fn topic(&self) -> Topic;

    fn changed(&self, text: &str);

    fn all_changed(&self);

    fn has_changed(&self) -> bool;

    fn read_changed<'hub>(
        &'hub self,
        database: &'hub database::Pool,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), database::Error>> + Send + 'hub>>;
}

impl<W: Watch> Fanout for HubState<W> {
    fn topic(&self) -> Topic {
        W::TOPIC
    }

    fn changed(&self, text: &str) {
        let Some(key) = W::key(text) else {
            tracing::warn!(
                topic = W::TOPIC.get(),
                "a watch's notification of a key that isn't one"
            );
            return;
        };
        self.lock().mark(&key);
    }

    fn all_changed(&self) {
        self.lock().mark_all();
    }

    fn has_changed(&self) -> bool {
        self.lock().has_changed()
    }

    fn read_changed<'hub>(
        &'hub self,
        database: &'hub database::Pool,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), database::Error>> + Send + 'hub>> {
        Box::pin(async move {
            let changed = self.lock().take();
            if changed.is_empty() {
                return Ok(());
            }
            assert!(changed.len() <= READ_KEYS_MAX, "{} keys", changed.len());
            let keys = changed.clone();
            let read = database::within(
                database::Budget::of(1),
                database.read(async move |connection| W::read(connection, &keys).await),
            )
            .await;
            let mut values = match read {
                Ok(values) => values,
                Err(error) => {
                    let mut held = self.lock();
                    for key in &changed {
                        held.mark(key);
                    }
                    return Err(error);
                },
            };
            let held = self.lock();
            for key in &changed {
                let found = values.iter().position(|(found, _)| found == key);
                let found = found.map(|index| values.swap_remove(index).1);
                if let Some(sender) = held.sender(key) {
                    offer(sender, found);
                }
            }
            let asked = changed.len();
            assert!(values.is_empty(), "a read of {asked} keys gave one that it wasn't asked for");
            Ok(())
        })
    }
}

struct Subscription<W: Watch> {
    hub: std::sync::Arc<HubState<W>>,
    key: W::Key,
    receiver: Option<tokio::sync::watch::Receiver<Slot<W::Value>>>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl<W: Watch> Subscription<W> {
    fn receiver(&mut self) -> &mut tokio::sync::watch::Receiver<Slot<W::Value>> {
        self.receiver.as_mut().unwrap_or_else(|| unreachable!("held to drop"))
    }
}

impl<W: Watch> Drop for Subscription<W> {
    fn drop(&mut self) {
        let mut held = self.hub.lock();
        drop(self.receiver.take());
        held.release(&self.key);
    }
}

#[derive(Clone, Copy, Debug)]
enum Sent {
    Upto { version: Version, idle_until: tokio::time::Instant },
    Last,
}

impl Sent {
    fn after_sending<W: Watch>(
        versioned: &Versioned<W::Value>,
        idle_max: std::time::Duration,
    ) -> Self {
        if W::is_last(&versioned.value) {
            return Self::Last;
        }
        Self::Upto {
            version: versioned.version,
            idle_until: tokio::time::Instant::now() + idle_max,
        }
    }
}

pub struct Watcher<W: Watch> {
    subscription: Subscription<W>,
    sent: Sent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Last,
    Idle,
    Stopped,
    Gone,
}

impl<W: Watch> Watcher<W> {
    pub async fn next(&mut self) -> Result<W::Value, End> {
        let Sent::Upto { version: sent, idle_until } = self.sent else {
            return Err(End::Last);
        };
        let bounds = &self.subscription.hub.bounds;
        let (stop, idle_max) = (bounds.stop.clone(), bounds.idle_max);
        let mut woken = false;
        loop {
            if stop.is_closed() {
                return Err(End::Stopped);
            }
            let receiver = self.subscription.receiver();
            let newer = match &*receiver.borrow_and_update() {
                Slot::Present(held) if held.version > sent => Some(held.clone()),
                Slot::Present(_) => None,
                Slot::Gone => return Err(End::Gone),
                Slot::Unread => unreachable!("a watcher is given once its key holds a value"),
            };
            if let Some(newer) = newer {
                self.sent = Sent::after_sending::<W>(&newer, idle_max);
                return Ok(newer.value);
            }
            assert!(!woken, "a watcher woke with no newer value");
            tokio::select! {
                biased;
                () = stop.closed() => return Err(End::Stopped),
                () = tokio::time::sleep_until(idle_until) => return Err(End::Idle),
                changed = receiver.changed() => {
                    changed.unwrap_or_else(|_| unreachable!("a sender outlives its watchers"));
                    woken = true;
                },
            }
        }
    }
}

mod held;

#[cfg(test)]
mod tests {
    use database::Run as _;
    use diesel::expression::SelectableHelper as _;
    use diesel::expression_methods::ExpressionMethods as _;
    use diesel::query_dsl::QueryDsl as _;

    const CONNECTION_WAIT_MAX: database::WaitTimeout =
        database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

    const STREAMS: std::num::NonZeroUsize = std::num::NonZeroUsize::new(64).unwrap();

    diesel::table! {
        counters (id) {
            id -> Int4,
            value -> Int4,
            version -> Int8,
        }
    }

    #[derive(diesel::deserialize::Queryable, diesel::expression::Selectable)]
    #[diesel(table_name = counters, check_for_backend(diesel::pg::Pg))]
    struct Counter {
        id: i32,
        value: i32,
        version: i64,
    }

    struct Counted;

    impl crate::watch::Watch for Counted {
        const TOPIC: crate::watch::Topic = crate::watch::Topic::new("counter");

        type Key = i32;

        type Value = i32;

        fn key(text: &str) -> Option<i32> {
            text.parse().ok()
        }

        fn format_key(key: &i32) -> String {
            key.to_string()
        }

        async fn read(
            connection: &mut database::ReadConnection<'_>,
            ids: &[i32],
        ) -> Result<crate::watch::Values<Self>, database::Error> {
            let count = u16::try_from(ids.len()).unwrap();
            let find =
                counters::table.filter(counters::id.eq_any(ids)).select(Counter::as_select());
            let found: Vec<Counter> = find.load_at_most(connection, count).await?;
            let versioned = |Counter { id, value, version }| {
                let version = crate::watch::Version::new(u64::try_from(version).unwrap());
                (id, crate::watch::Versioned { version, value })
            };
            Ok(found.into_iter().map(versioned).collect())
        }

        fn is_last(value: &i32) -> bool {
            *value < 0
        }
    }

    struct AlsoCounted;

    impl crate::watch::Watch for AlsoCounted {
        const TOPIC: crate::watch::Topic = crate::watch::Topic::new("counter");

        type Key = i32;

        type Value = i32;

        fn key(text: &str) -> Option<i32> {
            text.parse().ok()
        }

        fn format_key(key: &i32) -> String {
            key.to_string()
        }

        fn read(
            _: &mut database::ReadConnection<'_>,
            _: &[i32],
        ) -> impl Future<Output = Result<crate::watch::Values<Self>, database::Error>> + Send
        {
            std::future::ready(Ok(Vec::new()))
        }

        fn is_last(_: &i32) -> bool {
            false
        }
    }

    async fn setup(count: i32) -> (database::testing::TestDatabase, database::Pool) {
        let test_database = database::testing::test_database().await;
        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        client
            .batch_execute(
                "SET default_transaction_isolation = 'read committed';
                 CREATE TABLE counters (
                   id INT PRIMARY KEY, value INT NOT NULL, version BIGINT NOT NULL
                 );",
            )
            .await
            .unwrap();
        let insert = "INSERT INTO counters SELECT id, 0, 1 FROM generate_series(1, $1) AS id";
        client.execute(insert, &[&count]).await.unwrap();
        let database = database::testing::pool(
            test_database.url(),
            std::num::NonZeroU16::new(4).unwrap(),
            CONNECTION_WAIT_MAX,
        )
        .unwrap();
        (test_database, database)
    }

    async fn open(
        hub: &crate::watch::Hub<Counted>,
        database: &database::Pool,
        id: i32,
    ) -> (i32, crate::watch::Watcher<Counted>) {
        match hub.open(database, id).await.unwrap() {
            crate::watch::Opened::Watching { first, watcher } => (first, watcher),
            crate::watch::Opened::NotFound => panic!("{id}: not found"),
            crate::watch::Opened::Refused(refused) => panic!("{id}: {refused:?}"),
        }
    }

    fn keys(hub: &crate::watch::Hub<Counted>) -> usize {
        let mut held = hub.0.lock();
        held.mark_all();
        held.take().len()
    }

    #[test]
    fn a_value_replaces_the_one_held_only_where_it_is_newer_and_nothing_once_the_row_is_gone() {
        let versioned = |version, value| crate::watch::Versioned {
            version: crate::watch::Version::new(version),
            value,
        };
        let present = |version, value| crate::watch::Slot::Present(versioned(version, value));
        let (sender, mut receiver) = tokio::sync::watch::channel(crate::watch::Slot::Unread);
        let mut offered = |found, woken: bool, held| {
            crate::watch::offer(&sender, found);
            assert_eq!(receiver.has_changed().unwrap(), woken);
            assert_eq!(*receiver.borrow_and_update(), held);
        };
        offered(Some(versioned(2, "second")), true, present(2, "second"));
        offered(Some(versioned(1, "first")), false, present(2, "second"));
        offered(Some(versioned(2, "second again")), false, present(2, "second"));
        offered(Some(versioned(3, "third")), true, present(3, "third"));
        offered(None, true, crate::watch::Slot::Gone);
        offered(Some(versioned(4, "fourth")), false, crate::watch::Slot::Gone);
        offered(None, false, crate::watch::Slot::Gone);

        let (sender, mut receiver) =
            tokio::sync::watch::channel(crate::watch::Slot::<&str>::Unread);
        crate::watch::offer(&sender, None);
        assert!(receiver.has_changed().unwrap());
        assert_eq!(*receiver.borrow_and_update(), crate::watch::Slot::Gone);
    }

    #[tokio::test]
    async fn a_key_is_marked_once_in_order_and_its_mark_goes_with_it() {
        let mut builder = crate::watch::Builder::bounded(STREAMS, crate::watch::IDLE_MAX);
        let hub = builder.hub::<Counted>();
        let watches = builder.build();
        let permit = || std::sync::Arc::clone(&hub.0.bounds.streams).try_acquire_owned().unwrap();
        let (one, two) = (hub.subscribe(1, permit()), hub.subscribe(2, permit()));
        for payload in ["counter 2", "counter 1", "counter 2"] {
            watches.heard(payload);
        }
        assert_eq!(hub.0.lock().take(), [2, 1]);

        for payload in ["counter 2", "counter 1"] {
            watches.heard(payload);
        }
        drop(two);
        assert_eq!(hub.0.lock().take(), [1]);
        assert!(!watches.has_changed());
        watches.mark_all();
        assert_eq!(hub.0.lock().take(), [1]);
        drop(one);
        assert_eq!(keys(&hub), 0);
    }

    #[tokio::test]
    async fn a_key_is_held_until_its_last_watcher_ends() {
        let (_test_database, database) = setup(2).await;
        let mut builder = crate::watch::Builder::bounded(STREAMS, crate::watch::IDLE_MAX);
        let hub = builder.hub::<Counted>();
        let watches = builder.build();
        assert!(matches!(hub.open(&database, 3).await, Ok(crate::watch::Opened::NotFound)));
        assert_eq!(keys(&hub), 0);

        let (_, first) = open(&hub, &database, 1).await;
        let (_, second) = open(&hub, &database, 1).await;
        let (_, other) = open(&hub, &database, 2).await;
        assert_eq!(keys(&hub), 2);
        drop(first);
        assert_eq!(keys(&hub), 2);
        drop(second);
        assert_eq!(keys(&hub), 1);
        drop(other);
        assert_eq!(keys(&hub), 0);
        drop(watches);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn watchers_of_a_key_that_end_at_once_let_it_go_once() {
        let (_test_database, database) = setup(1).await;
        let mut builder = crate::watch::Builder::bounded(STREAMS, crate::watch::IDLE_MAX);
        let hub = builder.hub::<Counted>();
        let watches = builder.build();
        let (tasks, rounds) = (8, 50);
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(tasks));
        let mut ending = tokio::task::JoinSet::new();
        for _ in 0..tasks {
            let (hub, database, barrier) = (hub.clone(), database.clone(), barrier.clone());
            ending.spawn(async move {
                for _ in 0..rounds {
                    let (_, opened) = open(&hub, &database, 1).await;
                    barrier.wait().await;
                    drop(opened);
                    barrier.wait().await;
                }
            });
        }
        while let Some(ended) = ending.join_next().await {
            ended.unwrap();
        }
        assert_eq!(keys(&hub), 0);
        drop(watches);
    }

    #[tokio::test]
    async fn a_notification_marks_only_a_key_that_a_watcher_watches() {
        let (_test_database, database) = setup(2).await;
        let mut builder = crate::watch::Builder::bounded(STREAMS, crate::watch::IDLE_MAX);
        let hub = builder.hub::<Counted>();
        let watches = builder.build();
        let (_, open_one) = open(&hub, &database, 1).await;
        for payload in ["counter 2", "counter", "counter one", "other 1", "counter1", ""] {
            watches.heard(payload);
            assert!(!watches.has_changed(), "{payload:?}");
        }
        watches.heard("counter 1");
        assert!(watches.has_changed());
        drop(open_one);
    }

    #[test]
    #[should_panic = "a hub already"]
    fn a_second_hub_of_a_topic_is_a_bug() {
        let mut watches = crate::watch::Builder::new();
        drop(watches.hub::<Counted>());
        drop(watches.hub::<AlsoCounted>());
    }

    #[test]
    fn a_topic_is_lowercase_words_joined_by_a_dash() {
        for topic in ["sample", "a", "sample-2", "a-b-c", &"a".repeat(64)] {
            assert!(crate::watch::is_topic(topic), "{topic:?}");
        }
        for topic in ["", "Sample", "-a", "a-", "a--b", "a b", "a_b", &"a".repeat(65)] {
            assert!(!crate::watch::is_topic(topic), "{topic:?}");
        }
        assert_eq!(crate::watch::TOPIC_SIZE_MAX, 64);
        assert_eq!(crate::watch::Topic::new("sample").get(), "sample");
    }

    #[test]
    #[should_panic = "a watch's topic is lowercase words joined by '-'"]
    fn a_topic_that_breaks_the_rule_is_refused() {
        let topic = crate::watch::Topic::new("Samples");
        unreachable!("{topic:?} was taken");
    }

    #[test]
    fn the_bounds_are_a_thousand_and_twenty_four_watches_ten_minutes_and_a_hundred_keys() {
        assert_eq!(crate::watch::STREAMS_MAX.get(), 1024);
        assert_eq!(crate::watch::IDLE_MAX, std::time::Duration::from_mins(10));
        assert_eq!(crate::watch::READ_KEYS_MAX, 100);
    }
}
