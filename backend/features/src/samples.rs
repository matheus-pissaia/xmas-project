#[derive(Debug, Clone, PartialEq)]
pub struct Sample<Archival = Option<time::OffsetDateTime>> {
    pub public_id: database::types::Uuidv7,
    pub created_at: time::OffsetDateTime,
    pub archived_at: Archival,
    pub secret: database::types::NonEmptyText,
    pub note: Option<database::types::NonEmptyText>,
    pub values: database::queries::samples::NewSample,
}

impl From<Sample<()>> for Sample {
    fn from(live: Sample<()>) -> Self {
        let Sample { public_id, created_at, archived_at: (), secret, note, values } = live;
        Self { public_id, created_at, archived_at: None, secret, note, values }
    }
}

impl From<Sample<time::OffsetDateTime>> for Sample {
    fn from(archived: Sample<time::OffsetDateTime>) -> Self {
        let Sample { public_id, created_at, archived_at, secret, note, values } = archived;
        Self { public_id, created_at, archived_at: Some(archived_at), secret, note, values }
    }
}

impl Sample {
    fn read(
        cipher: &impl seal::Open,
        indexes: &blind_index::Indexes,
        stored: database::queries::samples::Sample,
    ) -> Result<Self, Error> {
        let archived_at = stored.archived_at;
        Self::opened(cipher, indexes, stored, archived_at)
    }
}

impl<Archival> Sample<Archival> {
    fn from_stored(
        stored: database::queries::samples::Sample,
        archived_at: Archival,
        secret: database::types::NonEmptyText,
        note: Option<database::types::NonEmptyText>,
    ) -> Self {
        let database::queries::samples::Sample {
            public_id,
            created_at,
            archived_at: _,
            secret: _,
            secret_blind_index: _,
            note: _,
            values,
        } = stored;
        Self { public_id, created_at, archived_at, secret, note, values }
    }

    fn opened(
        cipher: &impl seal::Open,
        indexes: &blind_index::Indexes,
        stored: database::queries::samples::Sample,
        archived_at: Archival,
    ) -> Result<Self, Error> {
        if !stored.public_id.holds_millisecond_of(stored.created_at) {
            return Err(Error::PublicIdNotCreatedAt);
        }
        if stored.archived_at.is_some_and(|archived| archived < stored.created_at) {
            return Err(Error::ArchivedBeforeCreated);
        }
        let (secret, note): (String, Option<String>) =
            cipher.open(&(&stored.secret, &stored.note)).map_err(Error::Open)?;
        let secret = database::types::NonEmptyText::try_from(secret).map_err(Error::NotText)?;
        let note = note
            .map(database::types::NonEmptyText::try_from)
            .transpose()
            .map_err(Error::NotText)?;
        if database::types::BlindIndex::from(
            &database::queries::samples::SecretBlindIndex::generate(indexes, &secret),
        ) != stored.secret_blind_index
        {
            return Err(Error::TagNotSecret);
        }
        Ok(Self::from_stored(stored, archived_at, secret, note))
    }
}

#[derive(Debug)]
pub enum Error {
    Database(database::Error),
    Seal(seal::SealError),
    Open(seal::OpenError),
    NotText(database::types::NonEmptyTextError),
    TagNotSecret,
    PublicIdNotCreatedAt,
    ArchivedBeforeCreated,
}

impl From<database::Error> for Error {
    fn from(error: database::Error) -> Self {
        Self::Database(error)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(error) => error.fmt(formatter),
            Self::Seal(error) => {
                write!(formatter, "a sample's secret or note didn't seal: {error}")
            },
            Self::Open(error) => {
                write!(formatter, "a sample's secret or note didn't open: {error}")
            },
            Self::NotText(error) => {
                write!(formatter, "a sample's secret or note opened to text that {error}")
            },
            Self::TagNotSecret => {
                formatter.write_str("a sample's secret_blind_index isn't the tag of its secret")
            },
            Self::PublicIdNotCreatedAt => {
                formatter.write_str("a sample's public_id isn't of its created_at's millisecond")
            },
            Self::ArchivedBeforeCreated => {
                formatter.write_str("a sample's archived_at is before its created_at")
            },
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, PartialEq)]
#[must_use]
pub enum CreateOutcome<S = Sample<()>> {
    Created(S),
    SecretTaken,
}

pub async fn create(
    database: &database::Pool,
    cipher: &impl seal::Seal,
    indexes: &blind_index::Indexes,
    sample: database::queries::samples::NewSample,
    secret: database::types::NonEmptyText,
    note: Option<database::types::NonEmptyText>,
) -> Result<CreateOutcome, Error> {
    let sealed = database::queries::samples::SealedSecret::seal(cipher, indexes, &secret)
        .map_err(Error::Seal)?;
    let sealed_note: Option<seal::Ciphertext<database::queries::samples::NoteClass>> =
        cipher.seal(&note.as_deref()).map_err(Error::Seal)?;
    let outcome = database.write(async move |connection| {
        let taken = database::queries::samples::exists_by_secret_blind_index(
            connection,
            sealed.blind_index(),
        )
        .await?;

        if taken {
            return Ok(CreateOutcome::SecretTaken);
        }

        let stored =
            database::queries::samples::create(connection, &sample, &sealed, sealed_note.as_ref())
                .await?;
        let created = crate::outbox::Outgoing::new(&Created { public_id: *stored.public_id });
        let created = created.unwrap_or_else(|error| unreachable!("a uuid is JSON: {error}"));
        crate::outbox::send(connection, &created).await?;

        Ok(CreateOutcome::Created(stored))
    });
    match outcome.await? {
        CreateOutcome::Created(stored) => {
            Ok(CreateOutcome::Created(Sample::from_stored(stored, (), secret, note)))
        },
        CreateOutcome::SecretTaken => Ok(CreateOutcome::SecretTaken),
    }
}

#[derive(Debug, PartialEq)]
#[must_use]
pub enum FindOutcome {
    Found(Sample),
    NotFound,
}

pub async fn get(
    database: &database::Pool,
    cipher: &impl seal::Open,
    indexes: &blind_index::Indexes,
    public_id: database::types::Uuidv7,
) -> Result<FindOutcome, Error> {
    let stored = database
        .read(async move |connection| {
            database::queries::samples::find_by_public_id(connection, public_id).await
        })
        .await?;
    let Some(stored) = stored else {
        return Ok(FindOutcome::NotFound);
    };
    let sample = Sample::read(cipher, indexes, stored)?;
    assert_eq!(sample.public_id, public_id);
    Ok(FindOutcome::Found(sample))
}

pub async fn find_by_secret(
    database: &database::Pool,
    cipher: &impl seal::Open,
    indexes: &blind_index::Indexes,
    secret: &database::types::NonEmptyText,
) -> Result<FindOutcome, Error> {
    let tag = database::queries::samples::SecretBlindIndex::generate(indexes, secret);
    let expected_tag = database::types::BlindIndex::from(&tag);
    let stored = database
        .read(async move |connection| {
            database::queries::samples::find_by_secret_blind_index(connection, &tag).await
        })
        .await?;
    let Some(stored) = stored else {
        return Ok(FindOutcome::NotFound);
    };
    assert!(
        stored.secret_blind_index == expected_tag,
        "a found sample has the secret's blind index"
    );
    Sample::read(cipher, indexes, stored).map(FindOutcome::Found)
}

#[derive(Debug, PartialEq)]
pub struct PageSize(std::num::NonZeroU8);

impl PageSize {
    pub const MAX: Self = Self(std::num::NonZeroU8::new(100).expect("100 isn't zero"));

    #[must_use]
    pub const fn get(self) -> u8 {
        self.0.get()
    }
}

#[derive(Debug, PartialEq)]
pub enum PageSizeError {
    Zero,
    AboveMax,
}

impl std::fmt::Display for PageSizeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Zero => formatter.write_str("is zero"),
            Self::AboveMax => write!(formatter, "is more than {}", PageSize::MAX.get()),
        }
    }
}

impl std::error::Error for PageSizeError {}

impl TryFrom<u32> for PageSize {
    type Error = PageSizeError;

    fn try_from(size: u32) -> Result<Self, Self::Error> {
        let size = std::num::NonZeroU32::new(size).ok_or(PageSizeError::Zero)?;
        match std::num::NonZeroU8::try_from(size) {
            Ok(size) if size <= Self::MAX.0 => Ok(Self(size)),
            _ => Err(PageSizeError::AboveMax),
        }
    }
}

pub async fn list(
    database: &database::Pool,
    cipher: &impl seal::Open,
    indexes: &blind_index::Indexes,
    after: Option<database::types::Uuidv7>,
    size: PageSize,
) -> Result<database::Page<Sample>, Error> {
    let size = std::num::NonZeroU16::from(size.0);
    let page = database.read(async move |connection| {
        database::queries::samples::list_after_public_id(connection, after, size).await
    });
    page.await?.try_map(|stored| Sample::read(cipher, indexes, stored))
}

#[derive(Debug, PartialEq)]
#[must_use]
pub enum ArchiveOutcome<S = Sample<time::OffsetDateTime>> {
    Archived(S),
    NotFound,
    AlreadyArchived,
}

pub async fn archive(
    database: &database::Pool,
    cipher: &impl seal::Open,
    indexes: &blind_index::Indexes,
    public_id: database::types::Uuidv7,
) -> Result<ArchiveOutcome, Error> {
    let outcome = database.write(async move |connection| {
        let target =
            database::queries::samples::find_archive_target_by_public_id(connection, public_id)
                .await?;

        let Some(target) = target else {
            return Ok(ArchiveOutcome::NotFound);
        };
        if target.archived {
            return Ok(ArchiveOutcome::AlreadyArchived);
        }

        let sample = database::queries::samples::archive_by_id(connection, target.id).await?;
        assert_eq!(sample.public_id, public_id);
        crate::watch::changed::<Archival>(connection, &public_id).await?;

        Ok(ArchiveOutcome::Archived((sample, connection.now().get())))
    });
    match outcome.await? {
        ArchiveOutcome::Archived((stored, archived_at)) => {
            Sample::opened(cipher, indexes, stored, archived_at).map(ArchiveOutcome::Archived)
        },
        ArchiveOutcome::NotFound => Ok(ArchiveOutcome::NotFound),
        ArchiveOutcome::AlreadyArchived => Ok(ArchiveOutcome::AlreadyArchived),
    }
}

pub struct Archival;

impl crate::watch::Watch for Archival {
    const TOPIC: crate::watch::Topic = crate::watch::Topic::new("sample");

    type Key = database::types::Uuidv7;

    type Value = Option<time::OffsetDateTime>;

    fn key(text: &str) -> Option<database::types::Uuidv7> {
        text.parse().ok()
    }

    fn format_key(key: &database::types::Uuidv7) -> String {
        key.to_string()
    }

    async fn read(
        connection: &mut database::ReadConnection<'_>,
        public_ids: &[database::types::Uuidv7],
    ) -> Result<crate::watch::Values<Self>, database::Error> {
        assert!(public_ids.len() <= crate::watch::READ_KEYS_MAX, "{} public ids", public_ids.len());
        let found =
            database::queries::samples::find_archived_by_public_ids(connection, public_ids).await?;
        let versioned = |database::queries::samples::Archived { public_id, archived_at }| {
            let version = crate::watch::Version::new(if archived_at.is_some() { 2 } else { 1 });
            (public_id, crate::watch::Versioned { version, value: archived_at })
        };
        Ok(found.into_iter().map(versioned).collect())
    }

    fn is_last(archived_at: &Self::Value) -> bool {
        archived_at.is_some()
    }
}

pub async fn watch(
    database: &database::Pool,
    hub: &crate::watch::Hub<Archival>,
    public_id: database::types::Uuidv7,
) -> Result<crate::watch::Opened<Archival>, database::Error> {
    hub.open(database, public_id).await
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Created {
    pub public_id: uuid::Uuid,
}

impl crate::outbox::Message for Created {
    const ADDRESS: crate::outbox::Address = crate::outbox::Address::new("sample-created");
    const KIND: crate::outbox::Kind = crate::outbox::Kind::Lasting;
    const CONCURRENCY: crate::outbox::Concurrency = crate::outbox::Concurrency::concurrent(4);
}

#[cfg(test)]
mod tests {
    use seal::Open as _;
    const SECRET: &str = "123.456.789-09";

    fn secret(text: &str) -> database::types::NonEmptyText {
        database::types::NonEmptyText::try_from(text.to_owned()).unwrap()
    }

    async fn create(
        database: &database::Pool,
        sample: database::queries::samples::NewSample,
    ) -> Result<crate::samples::Sample, crate::samples::Error> {
        let secret = sample.non_empty_text.clone();
        create_with_secret(database, sample, &secret).await.map(created)
    }

    async fn create_with_secret(
        database: &database::Pool,
        sample: database::queries::samples::NewSample,
        secret: &str,
    ) -> Result<crate::samples::CreateOutcome, crate::samples::Error> {
        create_with_note(database, sample, secret, None).await
    }

    async fn create_with_note(
        database: &database::Pool,
        sample: database::queries::samples::NewSample,
        secret: &str,
        note: Option<&str>,
    ) -> Result<crate::samples::CreateOutcome, crate::samples::Error> {
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        let note = note.map(crate::samples::tests::secret);
        crate::samples::create(
            database,
            &cipher,
            &indexes,
            sample,
            crate::samples::tests::secret(secret),
            note,
        )
        .await
    }

    fn created(outcome: crate::samples::CreateOutcome) -> crate::samples::Sample {
        let crate::samples::CreateOutcome::Created(sample) = outcome else {
            panic!("{outcome:?}");
        };
        sample.into()
    }

    async fn find_by_secret(
        database: &database::Pool,
        secret: &str,
    ) -> Result<crate::samples::FindOutcome, crate::samples::Error> {
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        crate::samples::find_by_secret(
            database,
            &cipher,
            &indexes,
            &crate::samples::tests::secret(secret),
        )
        .await
    }

    async fn get(
        database: &database::Pool,
        public_id: database::types::Uuidv7,
    ) -> Result<crate::samples::FindOutcome, crate::samples::Error> {
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        crate::samples::get(database, &cipher, &indexes, public_id).await
    }

    async fn list(
        database: &database::Pool,
        after: Option<database::types::Uuidv7>,
        size: crate::samples::PageSize,
    ) -> Result<database::Page<crate::samples::Sample>, crate::samples::Error> {
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        crate::samples::list(database, &cipher, &indexes, after, size).await
    }

    async fn archive(
        database: &database::Pool,
        public_id: database::types::Uuidv7,
    ) -> Result<crate::samples::ArchiveOutcome, crate::samples::Error> {
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        crate::samples::archive(database, &cipher, &indexes, public_id).await
    }

    const CONNECTION_WAIT_MAX: database::WaitTimeout =
        database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

    const START_MICROSECONDS: i64 = 1_762_600_000_123_456;

    fn at(read: i64) -> time::OffsetDateTime {
        let microseconds = i128::from(START_MICROSECONDS + read * 1_000_000);
        time::OffsetDateTime::from_unix_timestamp_nanos(microseconds * 1_000).unwrap()
    }

    async fn setup(connections: u16) -> (database::testing::TestDatabase, database::Pool) {
        let test_database = database::testing::test_database().await;
        let reads = std::sync::atomic::AtomicI64::new(0);
        let clock =
            std::sync::Arc::new(
                move || at(reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst)),
            );
        let connections = std::num::NonZeroU16::new(connections).unwrap();
        let database = database::testing::pool_with_clock(
            test_database.url(),
            connections,
            CONNECTION_WAIT_MAX,
            clock,
        )
        .unwrap();
        (test_database, database)
    }

    fn sample(text: &str) -> database::queries::samples::NewSample {
        let v7 = uuid::Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0000);
        database::queries::samples::NewSample {
            non_empty_text: database::types::NonEmptyText::try_from(text.to_owned()).unwrap(),
            non_empty_bytea: database::types::NonEmptyBytea::try_from(vec![0]).unwrap(),
            positive_smallint: database::types::PositiveSmallint::try_from(1).unwrap(),
            positive_integer: database::types::PositiveInteger::try_from(1).unwrap(),
            positive_bigint: database::types::PositiveBigint::try_from(1).unwrap(),
            non_negative_smallint: database::types::NonNegativeSmallint::try_from(0).unwrap(),
            non_negative_integer: database::types::NonNegativeInteger::try_from(0).unwrap(),
            non_negative_bigint: database::types::NonNegativeBigint::try_from(0).unwrap(),
            tautology: database::types::Tautology,
            uuidv7: database::types::Uuidv7::try_from(v7).unwrap(),
        }
    }

    #[tokio::test]
    async fn creates_a_sample_at_the_transaction_s_time_and_gets_it_by_its_public_id() {
        let (_test_database, database) = setup(1).await;

        let created = create(&database, sample("a sample")).await.unwrap();

        assert_eq!(
            (created.values.clone(), created.secret.clone(), created.note.clone()),
            (sample("a sample"), secret("a sample"), None)
        );
        assert_eq!((created.created_at, created.archived_at), (at(0), None));
        let (seconds, nanoseconds) = created.public_id.get_timestamp().unwrap().to_unix();
        let milliseconds =
            i64::try_from(seconds).unwrap() * 1_000 + i64::from(nanoseconds / 1_000_000);
        assert_eq!(milliseconds, START_MICROSECONDS / 1_000);
        assert_eq!(
            get(&database, created.public_id).await.unwrap(),
            crate::samples::FindOutcome::Found(created)
        );
    }

    #[tokio::test]
    async fn a_public_id_of_no_sample_is_found_by_neither_get_nor_archive() {
        let (test_database, database) = setup(1).await;
        let other = create(&database, sample("another")).await.unwrap();
        let none = uuid::Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0001);
        let none = database::types::Uuidv7::try_from(none).unwrap();

        assert_eq!(get(&database, none).await.unwrap(), crate::samples::FindOutcome::NotFound);
        assert_eq!(
            archive(&database, none).await.unwrap(),
            crate::samples::ArchiveOutcome::NotFound
        );
        assert_eq!(
            get(&database, other.public_id).await.unwrap(),
            crate::samples::FindOutcome::Found(other)
        );
        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        let rows: i64 = client.query_one("SELECT count(*) FROM samples", &[]).await.unwrap().get(0);
        assert_eq!(rows, 1);
    }

    #[tokio::test]
    async fn archives_a_sample_once_and_refuses_the_second_writing_nothing() {
        let (test_database, database) = setup(1).await;
        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        let written = async || {
            let select = "SELECT xmin::text FROM samples";
            client.query_one(select, &[]).await.unwrap().get::<_, String>(0)
        };
        let created = create(&database, sample("a sample")).await.unwrap();

        let archived = archive(&database, created.public_id).await.unwrap();
        let crate::samples::ArchiveOutcome::Archived(archived) = archived else {
            panic!("{archived:?}");
        };
        let expected = crate::samples::Sample { archived_at: Some(at(1)), ..created };
        assert_eq!(crate::samples::Sample::from(archived), expected);
        let written_by_archive = written().await;

        assert_eq!(
            archive(&database, created.public_id).await.unwrap(),
            crate::samples::ArchiveOutcome::AlreadyArchived
        );
        assert_eq!(written().await, written_by_archive);
        assert_eq!(
            get(&database, created.public_id).await.unwrap(),
            crate::samples::FindOutcome::Found(expected)
        );
    }

    #[tokio::test]
    async fn two_archives_at_once_archive_the_sample_once() {
        let (_test_database, database) = setup(2).await;
        let created = create(&database, sample("a sample")).await.unwrap();

        let (first, second) = tokio::join!(
            archive(&database, created.public_id),
            archive(&database, created.public_id)
        );

        let mut outcomes = [first.unwrap(), second.unwrap()];
        outcomes.sort_by_key(|outcome| {
            matches!(outcome, crate::samples::ArchiveOutcome::AlreadyArchived)
        });
        let [
            crate::samples::ArchiveOutcome::Archived(archived),
            crate::samples::ArchiveOutcome::AlreadyArchived,
        ] = &outcomes
        else {
            panic!("{outcomes:?}");
        };
        let archived = crate::samples::Sample::from(archived.clone());
        assert_eq!(
            get(&database, created.public_id).await.unwrap(),
            crate::samples::FindOutcome::Found(archived)
        );
    }

    #[test]
    fn a_page_size_is_from_1_to_100() {
        for size in [1, 2, 99, 100] {
            let taken = crate::samples::PageSize::try_from(size).map(crate::samples::PageSize::get);
            assert_eq!(taken, Ok(u8::try_from(size).unwrap()));
        }
        assert_eq!(crate::samples::PageSize::try_from(0), Err(crate::samples::PageSizeError::Zero));
        for size in [101, 255, 256, 257, 356, u32::MAX] {
            assert_eq!(
                crate::samples::PageSize::try_from(size),
                Err(crate::samples::PageSizeError::AboveMax),
                "{size}"
            );
        }
        assert_eq!(crate::samples::PageSize::MAX.get(), 100);
    }

    #[tokio::test]
    async fn lists_every_sample_once_in_pages_in_the_order_of_their_public_ids() {
        let (_test_database, database) = setup(1).await;
        let mut created = Vec::new();
        for text in ["a", "b", "c", "d", "e"] {
            created.push(create(&database, sample(text)).await.unwrap());
        }
        let crate::samples::ArchiveOutcome::Archived(archived) =
            archive(&database, created[2].public_id).await.unwrap()
        else {
            panic!("not archived");
        };
        created[2] = archived.into();
        let mut by_public_id = created.clone();
        by_public_id.sort_by_key(|sample| sample.public_id);
        assert_eq!(by_public_id, created);
        let page = |samples: &[crate::samples::Sample],
                    next_after: Option<&crate::samples::Sample>| {
            (samples.to_vec(), next_after.map(|sample| sample.public_id))
        };
        let list = async |after, size| {
            let page = list(&database, after, crate::samples::PageSize::try_from(size).unwrap())
                .await
                .unwrap();
            let next_after = page.more_after().map(|last| last.public_id);
            (page.into_rows(), next_after)
        };

        let first = list(None, 2).await;
        let second = list(first.1, 2).await;
        let third = list(second.1, 2).await;
        let expected = [
            page(&created[0..2], Some(&created[1])),
            page(&created[2..4], Some(&created[3])),
            page(&created[4..], None),
        ];
        assert_eq!([first, second, third], expected);

        assert_eq!(list(None, 5).await, page(&created, None));
        assert_eq!(list(None, 4).await, page(&created[..4], Some(&created[3])));
        assert_eq!(list(Some(created[4].public_id), 2).await, page(&[], None));
    }

    #[tokio::test]
    async fn a_secret_reads_back_as_written_and_is_stored_sealed() {
        let (test_database, database) = setup(1).await;
        let created =
            created(create_with_secret(&database, sample("a"), "São Paulo, 1").await.unwrap());
        assert_eq!(&*created.secret, "São Paulo, 1");
        let crate::samples::FindOutcome::Found(got) =
            get(&database, created.public_id).await.unwrap()
        else {
            panic!("not found");
        };
        let listed =
            list(&database, None, crate::samples::PageSize::MAX).await.unwrap().into_rows();
        assert_eq!((&got, listed.as_slice()), (&created, std::slice::from_ref(&created)));

        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        let select = "SELECT secret::bytea, to_jsonb(samples)::text FROM samples";
        let row = client.query_one(select, &[]).await.unwrap();
        let (sealed, row): (Vec<u8>, String) = (row.get(0), row.get(1));
        let plaintext = "São Paulo, 1".as_bytes();
        assert!(!sealed.windows(plaintext.len()).any(|window| window == plaintext), "{sealed:?}");
        assert!(!row.contains("São Paulo"), "{row}");
        assert_eq!(sealed[..2], [0x00, 0x01]);
        let opened = seal::testing::cipher()
            .open::<database::queries::samples::SecretClass, String, _>(sealed.as_slice());
        let opened = opened.unwrap();
        assert_eq!(opened, "São Paulo, 1");

        let crate::samples::ArchiveOutcome::Archived(archived) =
            archive(&database, created.public_id).await.unwrap()
        else {
            panic!("not archived");
        };
        assert_eq!(archived.secret, created.secret);
    }

    #[tokio::test]
    async fn finds_a_sample_by_its_secret_in_any_case() {
        let (_test_database, database) = setup(1).await;
        let created =
            created(create_with_secret(&database, sample("a"), "São Paulo, 1").await.unwrap());
        let other = create(&database, sample("Recife")).await.unwrap();

        for spelling in ["São Paulo, 1", "SÃO PAULO, 1", "são paulo, 1"] {
            let found = find_by_secret(&database, spelling).await.unwrap();
            assert_eq!(found, crate::samples::FindOutcome::Found(created.clone()), "{spelling}");
        }
        assert_eq!(
            find_by_secret(&database, "RECIFE").await.unwrap(),
            crate::samples::FindOutcome::Found(other)
        );
        for none in ["São Paulo", "Sao Paulo, 1", "Rio"] {
            assert_eq!(
                find_by_secret(&database, none).await.unwrap(),
                crate::samples::FindOutcome::NotFound,
                "{none}"
            );
        }
        let crate::samples::ArchiveOutcome::Archived(archived) =
            archive(&database, created.public_id).await.unwrap()
        else {
            panic!("not archived");
        };
        let found = find_by_secret(&database, "são paulo, 1").await.unwrap();
        assert_eq!(found, crate::samples::FindOutcome::Found(archived.into()));
    }

    #[tokio::test]
    async fn refuses_a_second_sample_with_the_first_s_secret_writing_nothing() {
        let (test_database, database) = setup(1).await;
        let first =
            created(create_with_secret(&database, sample("first"), "São Paulo, 1").await.unwrap());

        for spelling in ["São Paulo, 1", "SÃO PAULO, 1"] {
            let outcome = create_with_secret(&database, sample("second"), spelling).await.unwrap();
            assert_eq!(outcome, crate::samples::CreateOutcome::SecretTaken, "{spelling}");
        }
        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        let count = "SELECT count(*) FROM samples";
        assert_eq!(client.query_one(count, &[]).await.unwrap().get::<_, i64>(0), 1);
        let listed =
            list(&database, None, crate::samples::PageSize::MAX).await.unwrap().into_rows();
        assert_eq!(listed, std::slice::from_ref(&first));

        let other = create_with_secret(&database, sample("other"), "São Paulo, 2").await.unwrap();
        let other = created(other);
        assert_eq!(&*other.secret, "São Paulo, 2");
        let archived = archive(&database, first.public_id).await.unwrap();
        assert!(matches!(archived, crate::samples::ArchiveOutcome::Archived(_)));
        let outcome = create_with_secret(&database, sample("third"), "são paulo, 1").await.unwrap();
        assert_eq!(outcome, crate::samples::CreateOutcome::SecretTaken);
    }

    #[tokio::test]
    async fn two_creates_of_one_secret_at_once_store_one_sample() {
        let (_test_database, database) = setup(2).await;

        let (first, second) = tokio::join!(
            create_with_secret(&database, sample("first"), "São Paulo, 1"),
            create_with_secret(&database, sample("second"), "SÃO PAULO, 1"),
        );

        let mut outcomes = [first.unwrap(), second.unwrap()];
        outcomes
            .sort_by_key(|outcome| matches!(outcome, crate::samples::CreateOutcome::SecretTaken));
        let [
            crate::samples::CreateOutcome::Created(stored),
            crate::samples::CreateOutcome::SecretTaken,
        ] = &outcomes
        else {
            panic!("{outcomes:?}");
        };
        let listed =
            list(&database, None, crate::samples::PageSize::MAX).await.unwrap().into_rows();
        assert_eq!(listed, [stored.clone().into()]);
    }

    fn tag_not_secret<T: std::fmt::Debug>(read: &str, result: Result<T, crate::samples::Error>) {
        match result {
            Err(crate::samples::Error::TagNotSecret) => {},
            other => panic!("{read}: {other:?}"),
        }
    }

    async fn assert_tag_not_secret(
        database: &database::Pool,
        public_id: database::types::Uuidv7,
        secret: &str,
    ) {
        tag_not_secret("get", get(database, public_id).await);
        tag_not_secret("find", find_by_secret(database, secret).await);
        tag_not_secret("list", list(database, None, crate::samples::PageSize::MAX).await);
        tag_not_secret("archive", archive(database, public_id).await);
        assert_eq!(
            archive(database, public_id).await.unwrap(),
            crate::samples::ArchiveOutcome::AlreadyArchived
        );
    }

    #[tokio::test]
    async fn a_row_whose_tag_isnt_its_secret_s_fails_each_read_naming_neither() {
        let (test_database, database) = setup(1).await;
        let first = create_with_secret(&database, sample("first"), "São Paulo, 1").await.unwrap();
        let second = create_with_secret(&database, sample("second"), "Recife, 2").await.unwrap();
        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        let swap = "UPDATE samples SET secret = (
                      SELECT secret FROM samples AS other WHERE other.id <> samples.id
                    )";
        client.batch_execute(swap).await.unwrap();

        assert_tag_not_secret(&database, created(first).public_id, "São Paulo, 1").await;
        assert_tag_not_secret(&database, created(second).public_id, "Recife, 2").await;
        let message = crate::samples::Error::TagNotSecret.to_string();
        assert_eq!(message, "a sample's secret_blind_index isn't the tag of its secret");
    }

    #[tokio::test]
    async fn a_sample_tagged_under_another_key_fails_each_read_that_opens_it() {
        let (_test_database, database) = setup(1).await;
        let theirs = format!("{}==", "A".repeat(86)).parse::<blind_index::Key>().unwrap();
        let theirs = blind_index::Indexes::new(&theirs);
        let cipher = seal::testing::cipher();
        let stored = crate::samples::create(
            &database,
            &cipher,
            &theirs,
            sample("theirs"),
            secret(SECRET),
            None,
        )
        .await;
        let stored = created(stored.unwrap());

        assert_eq!(
            find_by_secret(&database, SECRET).await.unwrap(),
            crate::samples::FindOutcome::NotFound
        );
        let ours = create_with_secret(&database, sample("ours"), SECRET).await.unwrap();
        let ours = created(ours);
        assert_eq!(
            find_by_secret(&database, SECRET).await.unwrap(),
            crate::samples::FindOutcome::Found(ours)
        );
        tag_not_secret("get", get(&database, stored.public_id).await);
        tag_not_secret("list", list(&database, None, crate::samples::PageSize::MAX).await);
        tag_not_secret("archive", archive(&database, stored.public_id).await);
    }

    fn opened<T: std::fmt::Debug>(result: Result<T, crate::samples::Error>) -> seal::OpenError {
        match result {
            Err(crate::samples::Error::Open(error)) => error,
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_secret_that_doesnt_open_fails_each_read() {
        let (test_database, database) = setup(1).await;
        let flipped = create(&database, sample("flipped")).await.unwrap();
        let key = |text: &str| text.parse::<seal::Key>().unwrap();
        let theirs = seal::Cipher::new(seal::Keys {
            sensitive: key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            regular: key("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="),
            totp: key("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="),
            admin_log: key("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="),
        })
        .unwrap();
        let indexes = blind_index::testing::indexes();
        let other = crate::samples::create(
            &database,
            &theirs,
            &indexes,
            sample("other"),
            secret(SECRET),
            None,
        )
        .await;
        let other = created(other.unwrap());
        assert_eq!(&*other.secret, SECRET);
        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        let flip = "UPDATE samples
                      SET secret = set_byte(secret::bytea, 20, get_byte(secret::bytea, 20) # 1)
                      WHERE non_empty_text = 'flipped'";
        client.batch_execute(flip).await.unwrap();

        for sample in [&flipped, &other] {
            let error = seal::OpenError::TagMismatch;
            assert_eq!(opened(get(&database, sample.public_id).await), error);
            assert_eq!(opened(find_by_secret(&database, &sample.secret).await), error);
            assert_eq!(opened(archive(&database, sample.public_id).await), error);
            assert_eq!(
                archive(&database, sample.public_id).await.unwrap(),
                crate::samples::ArchiveOutcome::AlreadyArchived
            );
        }
        assert_eq!(
            opened(list(&database, None, crate::samples::PageSize::MAX).await),
            seal::OpenError::TagMismatch
        );
    }

    #[tokio::test]
    async fn a_note_reads_back_as_written_is_stored_sealed_and_none_is_null() {
        let (test_database, database) = setup(1).await;
        let noted =
            create_with_note(&database, sample("a"), "São Paulo, 1", Some("São Paulo, 1")).await;
        let noted = created(noted.unwrap());
        let unnoted = create(&database, sample("b")).await.unwrap();
        assert_eq!((noted.note.as_deref(), unnoted.note.as_deref()), (Some("São Paulo, 1"), None));
        for sample in [&noted, &unnoted] {
            let found = crate::samples::FindOutcome::Found(sample.clone());
            assert_eq!(get(&database, sample.public_id).await.unwrap(), found);
            assert_eq!(find_by_secret(&database, &sample.secret).await.unwrap(), found);
        }
        let listed =
            list(&database, None, crate::samples::PageSize::MAX).await.unwrap().into_rows();
        assert_eq!(listed, [noted.clone(), unnoted.clone()]);

        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        let select = "SELECT secret::bytea, note::bytea, to_jsonb(samples)::text FROM samples
                      ORDER BY id";
        let rows = client.query(select, &[]).await.unwrap();
        let (secret, note, row): (Vec<u8>, Option<Vec<u8>>, String) =
            (rows[0].get(0), rows[0].get(1), rows[0].get(2));
        let note = note.unwrap();
        let plaintext = "São Paulo, 1".as_bytes();
        assert!(!note.windows(plaintext.len()).any(|window| window == plaintext), "{note:?}");
        assert!(!row.contains("São Paulo"), "{row}");
        assert_eq!(note[..2], [0x00, 0x02]);
        assert_eq!(note.len(), seal::OVERHEAD_BYTES + plaintext.len());
        assert_ne!(secret[2..14], note[2..14]);
        let opened = seal::testing::cipher()
            .open::<database::queries::samples::NoteClass, String, _>(note.as_slice());
        assert_eq!(opened.unwrap(), "São Paulo, 1");
        let unnoted_stored: Option<Vec<u8>> = rows[1].get(1);
        assert_eq!(unnoted_stored, None);

        for sample in [noted, unnoted] {
            let crate::samples::ArchiveOutcome::Archived(archived) =
                archive(&database, sample.public_id).await.unwrap()
            else {
                panic!("not archived");
            };
            assert_eq!(archived.note, sample.note);
        }
    }

    #[tokio::test]
    async fn a_note_that_doesnt_open_fails_each_read() {
        let (test_database, database) = setup(1).await;
        let flipped =
            create_with_note(&database, sample("flipped"), "flipped", Some("a note")).await;
        let flipped = created(flipped.unwrap());
        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        let flip = "UPDATE samples
                      SET note = set_byte(note::bytea, 20, get_byte(note::bytea, 20) # 1)
                      WHERE non_empty_text = 'flipped'";
        client.batch_execute(flip).await.unwrap();

        let error = seal::OpenError::TagMismatch;
        assert_eq!(opened(get(&database, flipped.public_id).await), error);
        assert_eq!(opened(find_by_secret(&database, &flipped.secret).await), error);
        assert_eq!(opened(archive(&database, flipped.public_id).await), error);
        assert_eq!(
            archive(&database, flipped.public_id).await.unwrap(),
            crate::samples::ArchiveOutcome::AlreadyArchived
        );
        assert_eq!(opened(list(&database, None, crate::samples::PageSize::MAX).await), error);
    }

    #[test]
    fn a_created_decodes_each_payload_that_a_release_sent() {
        let public_id = uuid::Uuid::parse_str("01a1bb07-9a00-7e5f-8a6b-000000000001").unwrap();
        let sent = [r#"{"public_id": "01a1bb07-9a00-7e5f-8a6b-000000000001"}"#];
        for payload in sent {
            let created: crate::samples::Created = serde_json::from_str(payload).unwrap();
            assert_eq!(created, crate::samples::Created { public_id }, "{payload}");
        }
    }

    #[tokio::test]
    async fn a_sample_whose_times_break_its_rules_fails_each_read() {
        let (test_database, database) = setup(1).await;
        let shifted = create(&database, sample("shifted")).await.unwrap();
        let earlier = create(&database, sample("earlier")).await.unwrap();
        let at_creation = create(&database, sample("at_creation")).await.unwrap();
        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        let archive_at_creation =
            "UPDATE samples SET archived_at = created_at WHERE non_empty_text = 'at_creation'";
        client.batch_execute(archive_at_creation).await.unwrap();
        let expected =
            crate::samples::Sample { archived_at: Some(at_creation.created_at), ..at_creation };
        assert_eq!(
            get(&database, expected.public_id).await.unwrap(),
            crate::samples::FindOutcome::Found(expected)
        );
        let corrupt = "ALTER TABLE samples
                         DROP CONSTRAINT samples_public_id_of_created_at,
                         DROP CONSTRAINT samples_archived_after_created;
                       UPDATE samples SET created_at = created_at + INTERVAL '1 millisecond'
                         WHERE non_empty_text = 'shifted';
                       UPDATE samples SET archived_at = created_at - INTERVAL '1 microsecond'
                         WHERE non_empty_text = 'earlier'";
        client.batch_execute(corrupt).await.unwrap();

        assert!(matches!(
            get(&database, shifted.public_id).await,
            Err(crate::samples::Error::PublicIdNotCreatedAt)
        ));
        assert!(matches!(
            find_by_secret(&database, &shifted.secret).await,
            Err(crate::samples::Error::PublicIdNotCreatedAt)
        ));
        assert!(matches!(
            get(&database, earlier.public_id).await,
            Err(crate::samples::Error::ArchivedBeforeCreated)
        ));
        assert!(matches!(
            find_by_secret(&database, &earlier.secret).await,
            Err(crate::samples::Error::ArchivedBeforeCreated)
        ));
        assert!(matches!(
            list(&database, None, crate::samples::PageSize::MAX).await,
            Err(crate::samples::Error::PublicIdNotCreatedAt)
        ));
        assert_eq!(
            crate::samples::Error::PublicIdNotCreatedAt.to_string(),
            "a sample's public_id isn't of its created_at's millisecond"
        );
        assert_eq!(
            crate::samples::Error::ArchivedBeforeCreated.to_string(),
            "a sample's archived_at is before its created_at"
        );
    }
}
