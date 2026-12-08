const PUBLIC: database_runtime::PoolOptions = database_runtime::PoolOptions::new(
    "public",
    std::num::NonZeroU16::new(10).unwrap(),
    database::WaitTimeout::new(std::time::Duration::from_secs(5)).unwrap(),
);

const ADMIN: database_runtime::PoolOptions = database_runtime::PoolOptions::new(
    "admin",
    std::num::NonZeroU16::new(2).unwrap(),
    database::WaitTimeout::new(std::time::Duration::from_secs(5)).unwrap(),
);

const OUTBOX: database_runtime::PoolOptions = database_runtime::PoolOptions::new(
    "outbox",
    std::num::NonZeroU16::new(10).unwrap(),
    database::WaitTimeout::new(std::time::Duration::from_secs(5)).unwrap(),
);

const CRONS: database_runtime::PoolOptions = database_runtime::PoolOptions::new(
    "crons",
    std::num::NonZeroU16::new(5).unwrap(),
    database::WaitTimeout::new(std::time::Duration::from_secs(5)).unwrap(),
);

pub(crate) const COMMAND: database_runtime::PoolOptions = database_runtime::PoolOptions::new(
    "command",
    std::num::NonZeroU16::MIN,
    database::WaitTimeout::new(std::time::Duration::from_secs(5)).unwrap(),
);

#[derive(Clone, Copy)]
enum ServedPool {
    Public,
    Admin,
    Outbox,
    Crons,
}

impl ServedPool {
    const COUNT: usize = 4;

    const ALL: [Self; Self::COUNT] = [Self::Public, Self::Admin, Self::Outbox, Self::Crons];

    const fn index(self) -> usize {
        match self {
            Self::Public => 0,
            Self::Admin => 1,
            Self::Outbox => 2,
            Self::Crons => 3,
        }
    }

    const fn options(self) -> database_runtime::PoolOptions {
        match self {
            Self::Public => PUBLIC,
            Self::Admin => ADMIN,
            Self::Outbox => OUTBOX,
            Self::Crons => CRONS,
        }
    }
}

const _: () = {
    assert!(matches!(ServedPool::ALL[ServedPool::Public.index()], ServedPool::Public));
    assert!(matches!(ServedPool::ALL[ServedPool::Admin.index()], ServedPool::Admin));
    assert!(matches!(ServedPool::ALL[ServedPool::Outbox.index()], ServedPool::Outbox));
    assert!(matches!(ServedPool::ALL[ServedPool::Crons.index()], ServedPool::Crons));
};

const SERVED: [database_runtime::PoolOptions; ServedPool::COUNT] = [
    ServedPool::Public.options(),
    ServedPool::Admin.options(),
    ServedPool::Outbox.options(),
    ServedPool::Crons.options(),
];

const ALL: [database_runtime::PoolOptions; ServedPool::COUNT + 1] = [
    ServedPool::Public.options(),
    ServedPool::Admin.options(),
    ServedPool::Outbox.options(),
    ServedPool::Crons.options(),
    COMMAND,
];

const LEADER_LOCK_SESSIONS: u16 = 1;

const SESSIONS_OUTSIDE_POOLS: u16 = database::listen::Channel::COUNT + LEADER_LOCK_SESSIONS;

const PODS_MAX: u16 = 2;

const SERVER_CONNECTIONS_MAX: u16 = 97;

const fn connections_total(pools: &[database_runtime::PoolOptions]) -> Option<u16> {
    let mut total: u16 = 0;
    let mut index = 0;
    while index < pools.len() {
        let Some(sum) = total.checked_add(pools[index].connections_max().get()) else {
            return None;
        };
        total = sum;
        index += 1;
    }
    Some(total)
}

const fn all_names_distinct(pools: &[database_runtime::PoolOptions]) -> bool {
    let mut right = 1;
    while right < pools.len() {
        let mut left = 0;
        while left < right {
            if pools[left].name().same(pools[right].name()) {
                return false;
            }
            left += 1;
        }
        right += 1;
    }
    true
}

const fn all_checkouts_under(
    pools: &[database_runtime::PoolOptions],
    limit: std::time::Duration,
) -> bool {
    let mut index = 0;
    while index < pools.len() {
        if pools[index].checkout_max().as_nanos() >= limit.as_nanos() {
            return false;
        }
        index += 1;
    }
    true
}

pub(crate) const CONNECTIONS_REQUIRED: u16 = {
    let pooled = connections_total(&SERVED);
    assert!(pooled.is_some(), "the pools' connections overflow a u16");
    let pooled = match pooled {
        Some(total) => total,
        None => 0,
    };
    (pooled + SESSIONS_OUTSIDE_POOLS) * PODS_MAX + COMMAND.connections_max().get()
};

const _: () = assert!(CONNECTIONS_REQUIRED <= SERVER_CONNECTIONS_MAX);

const _: () = assert!(all_names_distinct(&ALL));

const _: () = assert!(all_checkouts_under(&ALL, crate::shutdown::WAIT_MIN));

const _: () = assert!(scaffold::outbox::SLOTS_MAX * 2 <= OUTBOX.connections_max().get());

#[expect(clippy::as_conversions, reason = "a u16 to a usize, which widens, as `From` isn't const")]
const _: () = assert!(
    scaffold::crons::CRONS.len() + scaffold::cron::CONNECTIONS_EXTRA
        <= CRONS.connections_max().get() as usize
);

const CAPACITY_WAIT_MAX: std::time::Duration = PUBLIC.wait_max().get();

pub(crate) async fn check_capacity(sessions: &database_runtime::Sessions) -> Result<(), String> {
    let usable = tokio::time::timeout(CAPACITY_WAIT_MAX, sessions.usable_connections()).await;
    let Ok(usable) = usable else {
        return Err(format!(
            "the database's connection limit: no answer within {CAPACITY_WAIT_MAX:?}"
        ));
    };
    let usable = usable.map_err(|error| format!("the database's connection limit: {error}"))?;
    if usable < u32::from(CONNECTIONS_REQUIRED) {
        return Err(format!(
            "the database allows {usable} connections, under the {CONNECTIONS_REQUIRED} that \
             {PODS_MAX} pods and a command need"
        ));
    }
    Ok(())
}

pub(crate) struct Databases {
    pub(crate) public: database_runtime::Database,
    pub(crate) admin: database_runtime::Database,
    pub(crate) outbox: database_runtime::Database,
    pub(crate) crons: database_runtime::Database,
    pub(crate) sessions: database_runtime::Sessions,
    closers: [database_runtime::Closer; ServedPool::COUNT + 1],
}

impl Databases {
    pub(crate) fn build(url: &database_runtime::Url) -> Self {
        let (public, close_public) =
            database_runtime::Database::build(url, ServedPool::Public.options());
        let (admin, close_admin) =
            database_runtime::Database::build(url, ServedPool::Admin.options());
        let (outbox, close_outbox) =
            database_runtime::Database::build(url, ServedPool::Outbox.options());
        let (crons, close_crons) =
            database_runtime::Database::build(url, ServedPool::Crons.options());
        let (sessions, close_sessions) = database_runtime::Sessions::new(url);
        Self {
            public,
            admin,
            outbox,
            crons,
            sessions,
            closers: [close_public, close_admin, close_outbox, close_crons, close_sessions],
        }
    }

    pub(crate) fn close(self) {
        let Self { public: _, admin: _, outbox: _, crons: _, sessions: _, closers } = self;
        for closer in closers {
            closer.close();
        }
    }
}

#[cfg(test)]
mod tests {
    fn pool(name: &'static str, size: u16, wait_seconds: u64) -> database_runtime::PoolOptions {
        let size = std::num::NonZeroU16::new(size).unwrap();
        let wait =
            database::WaitTimeout::new(std::time::Duration::from_secs(wait_seconds)).unwrap();
        database_runtime::PoolOptions::new(name, size, wait)
    }

    #[test]
    fn connections_total_sums_every_pool_size() {
        assert_eq!(crate::databases::connections_total(&[]), Some(0));
        assert_eq!(crate::databases::connections_total(&[pool("a", 3, 1)]), Some(3));
        assert_eq!(
            crate::databases::connections_total(&[
                pool("a", 3, 1),
                pool("b", 7, 1),
                pool("c", 2, 1)
            ]),
            Some(12)
        );
        assert_eq!(crate::databases::connections_total(&crate::databases::SERVED), Some(27));
        let overflow = [pool("a", database_runtime::CONNECTIONS_MAX, 1); 65];
        assert_eq!(crate::databases::connections_total(&overflow), None);
        assert_eq!(crate::databases::CONNECTIONS_REQUIRED, 61);
    }

    #[test]
    fn all_names_distinct_refuses_any_repeated_pool_name() {
        assert!(crate::databases::all_names_distinct(&[]));
        assert!(crate::databases::all_names_distinct(&[pool("a", 1, 1)]));
        assert!(crate::databases::all_names_distinct(&[
            pool("a", 1, 1),
            pool("b", 1, 1),
            pool("c", 1, 1),
        ]));
        assert!(!crate::databases::all_names_distinct(&[pool("a", 1, 1), pool("a", 2, 1)]));
        assert!(!crate::databases::all_names_distinct(&[
            pool("a", 1, 1),
            pool("b", 1, 1),
            pool("a", 1, 1),
        ]));
        assert!(!crate::databases::all_names_distinct(&[
            pool("a", 1, 1),
            pool("b", 1, 1),
            pool("b", 1, 1),
        ]));
    }

    #[test]
    fn all_checkouts_under_refuses_a_checkout_at_or_past_the_limit() {
        let limit = std::time::Duration::from_secs(15);
        assert!(crate::databases::all_checkouts_under(&[], limit));
        assert!(crate::databases::all_checkouts_under(&[pool("a", 1, 4)], limit));
        assert!(!crate::databases::all_checkouts_under(&[pool("a", 1, 5)], limit));
        assert!(!crate::databases::all_checkouts_under(&[pool("a", 1, 4), pool("b", 1, 5)], limit));
        assert!(!crate::databases::all_checkouts_under(&[pool("a", 1, 6), pool("b", 1, 4)], limit));
        assert!(crate::databases::all_checkouts_under(&[pool("a", 1, 4), pool("b", 1, 4)], limit));
    }

    #[tokio::test]
    async fn check_capacity_passes_when_the_database_fits_and_refuses_when_it_doesnt() {
        let test_database = database::testing::test_database().await;
        let (sessions, closer) = database_runtime::Sessions::new(test_database.database_url());
        crate::databases::check_capacity(&sessions).await.unwrap();

        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        client
            .batch_execute(
                "DO $$ BEGIN
                   EXECUTE format('ALTER DATABASE %I CONNECTION LIMIT 10', current_database());
                 END $$",
            )
            .await
            .unwrap();
        let error = crate::databases::check_capacity(&sessions).await.unwrap_err();
        assert!(error.contains("10 connections"), "{error}");
        assert!(error.contains(&crate::databases::CONNECTIONS_REQUIRED.to_string()), "{error}");

        client
            .batch_execute(&format!(
                "DO $$ BEGIN
                   EXECUTE format('ALTER DATABASE %I CONNECTION LIMIT {}', current_database());
                 END $$",
                crate::databases::CONNECTIONS_REQUIRED,
            ))
            .await
            .unwrap();
        crate::databases::check_capacity(&sessions).await.unwrap();
        closer.close();
    }

    #[tokio::test]
    async fn check_capacity_gives_up_when_a_server_never_answers() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let url: database_runtime::Url =
            format!("postgres://postgres@127.0.0.1:{port}/scaffold").parse().unwrap();
        let (sessions, closer) = database_runtime::Sessions::new(&url);
        let began = tokio::time::Instant::now();

        let error = crate::databases::check_capacity(&sessions).await.unwrap_err();
        let took = began.elapsed();

        let expected = format!(
            "the database's connection limit: no answer within {:?}",
            crate::databases::CAPACITY_WAIT_MAX
        );
        assert_eq!(error, expected);
        assert!(
            took < crate::databases::CAPACITY_WAIT_MAX + std::time::Duration::from_secs(2),
            "{took:?}"
        );
        closer.close();
        drop(listener);
    }

    #[tokio::test]
    async fn a_full_public_pool_leaves_the_admin_the_outbox_and_the_crons_their_own() {
        let test_database = database::testing::test_database().await;
        let databases = crate::databases::Databases::build(test_database.database_url());
        let holders = usize::from(crate::databases::PUBLIC.connections_max().get());
        let held = std::sync::Arc::new(tokio::sync::Barrier::new(holders + 1));
        let gate = std::sync::Arc::new(tokio::sync::RwLock::new(()));
        let closed = std::sync::Arc::clone(&gate).write_owned().await;
        let mut holding = tokio::task::JoinSet::new();
        let one = database::Budget::of(1);
        for _ in 0..holders {
            let (public, held, gate) = (databases.public.clone(), held.clone(), gate.clone());
            holding.spawn(async move {
                database::within(
                    one,
                    public.read(async move |_connection| {
                        held.wait().await;
                        drop(gate.read().await);
                        Ok(())
                    }),
                )
                .await
            });
        }
        held.wait().await;

        let began = tokio::time::Instant::now();
        let admin =
            database::within(one, databases.admin.write(async |connection| Ok(connection.now())))
                .await;
        let admin_took = began.elapsed();
        let rooms: Vec<_> = scaffold::outbox::Outbox::new(scaffold::messages::HANDLERS)
            .unwrap()
            .addresses()
            .into_iter()
            .map(|address| database::queries::outbox::AddressRoom {
                address,
                room: database::queries::outbox::Room::Open(
                    database::queries::outbox::OpenRoom::Concurrent(std::num::NonZeroU16::MIN),
                ),
            })
            .collect();
        let rooms = database::queries::outbox::Rooms::new(rooms).unwrap();
        let began = tokio::time::Instant::now();
        let claimed = database::within(
            one,
            databases.outbox.write(async |connection| {
                database::queries::outbox::claim(connection, &rooms).await
            }),
        )
        .await;
        let outbox_took = began.elapsed();
        let cron = &scaffold::crons::CRONS[0];
        let (key, interval, timeout) = (cron.key(), cron.interval(), cron.timeout());
        let began = tokio::time::Instant::now();
        let slot = database::within(
            one,
            databases.crons.write(async move |connection| {
                database::queries::cron_runs::claim(connection, key, interval, timeout).await
            }),
        )
        .await;
        let crons_took = began.elapsed();
        let public =
            database::within(one, databases.public.read(async |connection| Ok(connection.now())))
                .await;
        drop(closed);
        for _ in 0..holders {
            let outcome = holding.join_next().await.unwrap().unwrap();
            assert!(matches!(outcome, Err(database::Error::CommitUnknown(_))), "{outcome:?}");
        }
        assert!(holding.join_next().await.is_none());

        admin.unwrap();
        assert!(admin_took < crate::databases::ADMIN.wait_max().get(), "{admin_took:?}");
        claimed.unwrap();
        assert!(outbox_took < crate::databases::OUTBOX.wait_max().get(), "{outbox_took:?}");
        slot.unwrap();
        assert!(crons_took < crate::databases::CRONS.wait_max().get(), "{crons_took:?}");
        assert!(
            matches!(
                public,
                Err(database::Error::Pool(database::PoolError::Timeout(
                    deadpool::managed::TimeoutType::Wait
                )))
            ),
            "{public:?}"
        );
        databases.close();
    }
}
