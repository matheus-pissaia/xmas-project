use proptest::strategy::Strategy as _;
use seal::Open as _;
const V7: &str = "0190a1b2-c3d4-7e5f-8a6b-7c8d9e0f1a2b";

const SECRET: &str = "123.456.789-09";

const NOTE: &str = "a note on the sample";

fn is_printed_v7(text: &str) -> bool {
    uuid::Uuid::try_parse(text).is_ok_and(|uuid| {
        database::types::Uuidv7::try_from(uuid).is_ok() && uuid.hyphenated().to_string() == text
    })
}

fn taken() -> crate::proto::CreateSampleRequest {
    crate::proto::CreateSampleRequest {
        non_empty_text: "a".to_owned(),
        non_empty_bytea: vec![0],
        positive_smallint: 32767,
        positive_integer: i32::MAX,
        positive_bigint: 1,
        non_negative_smallint: 0,
        non_negative_integer: 0,
        non_negative_bigint: i64::MAX,
        tautology: true,
        uuidv7: V7.to_owned(),
        secret: SECRET.to_owned(),
        note: Some(NOTE.to_owned()),
    }
}

fn with_text(text: &str) -> crate::proto::CreateSampleRequest {
    crate::proto::CreateSampleRequest {
        non_empty_text: text.to_owned(),
        secret: format!("the secret of {text}"),
        ..taken()
    }
}

async fn stored(
    client: &tokio_postgres::Client,
) -> Result<Vec<crate::proto::Sample>, tokio_postgres::Error> {
    let select = "SELECT public_id::text, non_empty_text::text, non_empty_bytea::bytea,
                         positive_smallint::smallint, positive_integer::integer,
                         positive_bigint::bigint, non_negative_smallint::smallint,
                         non_negative_integer::integer, non_negative_bigint::bigint,
                         tautology::boolean,
                         uuidv7::text, (extract(epoch FROM created_at) * 1000000)::bigint,
                         (extract(epoch FROM archived_at) * 1000000)::bigint,
                         secret::bytea, note::bytea
                  FROM samples ORDER BY id";
    let rows = client.query(select, &[]).await?;
    rows.iter()
        .map(|row| {
            let (secret, note): (Vec<u8>, Option<Vec<u8>>) = (row.try_get(13)?, row.try_get(14)?);
            let sealed = (secret.as_slice(), note.as_deref());
            let cipher = seal::testing::cipher();
            let opened =
                cipher.open::<(
                    database::queries::samples::SecretClass,
                    database::queries::samples::NoteClass,
                ), _, _>(&sealed);
            let (secret, note) = opened.unwrap();
            sample(row, secret, note)
        })
        .collect()
}

fn sample(
    row: &tokio_postgres::Row,
    secret: String,
    note: Option<String>,
) -> Result<crate::proto::Sample, tokio_postgres::Error> {
    let archival = Some(match row.try_get::<_, Option<i64>>(12)?.map(timestamp) {
        None => crate::proto::sample::Archival::Active(()),
        Some(at) => crate::proto::sample::Archival::Archived(at),
    });
    Ok(crate::proto::Sample {
        public_id: row.try_get(0)?,
        non_empty_text: row.try_get(1)?,
        non_empty_bytea: row.try_get(2)?,
        positive_smallint: row.try_get::<_, i16>(3)?.into(),
        positive_integer: row.try_get(4)?,
        positive_bigint: row.try_get(5)?,
        non_negative_smallint: row.try_get::<_, i16>(6)?.into(),
        non_negative_integer: row.try_get(7)?,
        non_negative_bigint: row.try_get(8)?,
        tautology: row.try_get(9)?,
        uuidv7: row.try_get(10)?,
        created_at: row.try_get::<_, Option<i64>>(11)?.map(timestamp),
        secret,
        note,
        archival,
    })
}

fn timestamp(microseconds: i64) -> prost_types::Timestamp {
    let nanoseconds = i32::try_from(microseconds.rem_euclid(1_000_000) * 1_000).unwrap();
    prost_types::Timestamp { seconds: microseconds.div_euclid(1_000_000), nanos: nanoseconds }
}

trait IntoSample {
    fn into_sample(self) -> crate::proto::Sample;
}

impl IntoSample for tonic::Response<crate::proto::CreateSampleResponse> {
    fn into_sample(self) -> crate::proto::Sample {
        self.into_inner().sample.unwrap()
    }
}

impl IntoSample for tonic::Response<crate::proto::GetSampleResponse> {
    fn into_sample(self) -> crate::proto::Sample {
        self.into_inner().sample.unwrap()
    }
}

impl IntoSample for tonic::Response<crate::proto::ArchiveSampleResponse> {
    fn into_sample(self) -> crate::proto::Sample {
        self.into_inner().sample.unwrap()
    }
}

async fn client(
    served: &crate::testing::Served,
) -> Result<
    crate::proto::samples_service_client::SamplesServiceClient<tonic::transport::Channel>,
    tonic::transport::Error,
> {
    crate::proto::samples_service_client::SamplesServiceClient::connect(served.grpc_url.clone())
        .await
}

#[tokio::test]
async fn creates_a_sample_and_gives_it_back_as_stored() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();

    let sample = client.create_sample(taken()).await.unwrap().into_sample();

    let stored = stored(&served.look().await.unwrap()).await.unwrap();
    let [row] = stored.as_slice() else { panic!("{stored:?}") };
    assert!(is_printed_v7(&row.public_id), "{row:?}");
    assert!(row.created_at.is_some(), "{row:?}");
    let expected = crate::proto::Sample {
        public_id: row.public_id.clone(),
        non_empty_text: "a".to_owned(),
        non_empty_bytea: vec![0],
        positive_smallint: 32767,
        positive_integer: i32::MAX,
        positive_bigint: 1,
        non_negative_smallint: 0,
        non_negative_integer: 0,
        non_negative_bigint: i64::MAX,
        tautology: true,
        uuidv7: V7.to_owned(),
        created_at: row.created_at,
        secret: SECRET.to_owned(),
        note: Some(NOTE.to_owned()),
        archival: Some(crate::proto::sample::Archival::Active(())),
    };
    assert_eq!(sample, expected);
    assert_eq!(stored, [expected]);
}

#[tokio::test]
async fn a_sample_with_no_note_gives_none_back_and_stores_null() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();

    let request = crate::proto::CreateSampleRequest { note: None, ..taken() };
    let created = client.create_sample(request).await.unwrap().into_sample();
    let got = client.get_sample(get(&created.public_id)).await.unwrap().into_sample();

    assert_eq!((created.note.as_ref(), got.note.as_ref()), (None, None));
    let look = served.look().await.unwrap();
    let row = look.query_one("SELECT note IS NULL FROM samples", &[]).await.unwrap();
    assert!(row.get::<_, bool>(0));
    assert_eq!(stored(&look).await.unwrap(), [got]);
}

#[tokio::test]
async fn stores_the_secret_sealed_and_gives_it_back_opened() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();

    let created = client.create_sample(taken()).await.unwrap().into_sample();
    let got = client.get_sample(get(&created.public_id)).await.unwrap().into_sample();

    assert_eq!((created.secret.as_str(), got.secret.as_str()), (SECRET, SECRET));
    assert_eq!((created.note.as_deref(), got.note.as_deref()), (Some(NOTE), Some(NOTE)));
    let look = served.look().await.unwrap();
    let select = "SELECT secret::bytea, note::bytea, to_jsonb(samples)::text FROM samples";
    let row = look.query_one(select, &[]).await.unwrap();
    let (sealed, note, row): (Vec<u8>, Vec<u8>, String) = (row.get(0), row.get(1), row.get(2));
    for (sealed, plaintext) in [(sealed, SECRET.as_bytes()), (note, NOTE.as_bytes())] {
        let window = sealed.windows(plaintext.len()).any(|window| window == plaintext);
        assert!(!window, "{sealed:?}");
        assert_eq!(sealed.len(), seal::OVERHEAD_BYTES + plaintext.len());
    }
    assert!(!row.contains(SECRET) && !row.contains(NOTE), "{row}");
}

#[tokio::test]
async fn gives_each_sample_the_public_id_of_its_own_row() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();

    let first = client.create_sample(taken()).await.unwrap().into_sample();
    let second = client.create_sample(with_text("b")).await.unwrap().into_sample();

    assert_ne!(first.public_id, second.public_id);
    assert_eq!(stored(&served.look().await.unwrap()).await.unwrap(), [first, second]);
}

#[tokio::test]
async fn gives_a_uuid_back_hyphenated_in_lowercase() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();
    let braced = format!("{{{}}}", V7.to_uppercase());

    let request = crate::proto::CreateSampleRequest { uuidv7: braced, ..taken() };
    let sample = client.create_sample(request).await.unwrap().into_sample();

    assert_eq!(sample.uuidv7, V7);
    let stored = stored(&served.look().await.unwrap()).await.unwrap();
    assert_eq!(stored.iter().map(|sample| sample.uuidv7.as_str()).collect::<Vec<_>>(), [V7]);
}

type Breaks = fn(&mut crate::proto::CreateSampleRequest);

#[tokio::test]
async fn refuses_each_field_that_breaks_its_rule_and_writes_nothing() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();

    let refusals: &[(Breaks, &str)] = &[
        (|request| request.non_empty_text = String::new(), "non_empty_text is empty"),
        (
            |request| request.non_empty_text = "a\0b".to_owned(),
            "non_empty_text holds a NUL character",
        ),
        (|request| request.non_empty_bytea = Vec::new(), "non_empty_bytea is empty"),
        (|request| request.positive_smallint = 0, "positive_smallint is not positive"),
        (|request| request.positive_smallint = -1, "positive_smallint is not positive"),
        (
            |request| request.positive_smallint = 32768,
            "positive_smallint is out of a smallint's range",
        ),
        (
            |request| request.positive_smallint = -32769,
            "positive_smallint is out of a smallint's range",
        ),
        (|request| request.positive_integer = 0, "positive_integer is not positive"),
        (|request| request.positive_integer = i32::MIN, "positive_integer is not positive"),
        (|request| request.positive_bigint = 0, "positive_bigint is not positive"),
        (|request| request.positive_bigint = i64::MIN, "positive_bigint is not positive"),
        (|request| request.non_negative_smallint = -1, "non_negative_smallint is negative"),
        (
            |request| request.non_negative_smallint = 32768,
            "non_negative_smallint is out of a smallint's range",
        ),
        (|request| request.non_negative_integer = -1, "non_negative_integer is negative"),
        (|request| request.non_negative_bigint = -1, "non_negative_bigint is negative"),
        (|request| request.tautology = false, "tautology is not true"),
        (|request| request.secret = String::new(), "secret is empty"),
        (|request| request.secret = "a\0b".to_owned(), "secret holds a NUL character"),
        (|request| request.note = Some(String::new()), "note is empty"),
        (|request| request.note = Some("a\0b".to_owned()), "note holds a NUL character"),
        (|request| request.uuidv7 = String::new(), "uuidv7 is not a uuid"),
        (|request| request.uuidv7 = "0190a1b2-c3d4-7e5f-8a6b".to_owned(), "uuidv7 is not a uuid"),
        (
            |request| request.uuidv7 = "0190a1b2-c3d4-4e5f-8a6b-7c8d9e0f1a2b".to_owned(),
            "uuidv7 is not a version 7 uuid",
        ),
        (
            |request| request.uuidv7 = "0190a1b2-c3d4-7e5f-ca6b-7c8d9e0f1a2b".to_owned(),
            "uuidv7 is not a version 7 uuid",
        ),
    ];

    let mut wrong = Vec::new();
    for (index, (breaks, expected)) in refusals.iter().enumerate() {
        let mut request = taken();
        breaks(&mut request);
        match client.create_sample(request).await {
            Err(status) if status.code() == tonic::Code::InvalidArgument => {
                if status.message() != *expected {
                    wrong.push(format!("{index}: {:?}, not {expected:?}", status.message()));
                }
            },
            other => wrong.push(format!("{index}: {other:?}, where {expected:?}")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(stored(&served.look().await.unwrap()).await.unwrap(), Vec::new());
}

#[tokio::test]
async fn names_the_first_field_that_breaks_its_rule() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();

    let request =
        crate::proto::CreateSampleRequest { positive_integer: 0, tautology: false, ..taken() };
    let status = client.create_sample(request).await.unwrap_err();

    assert_eq!(
        (status.code(), status.message()),
        (tonic::Code::InvalidArgument, "positive_integer is not positive")
    );
}

const STORE_TAKES: &str = "SELECT ''::text, $1::text::non_empty_text::text,
                                  $2::bytea::non_empty_bytea::bytea,
                                  $3::integer::smallint::positive_smallint::smallint,
                                  $4::integer::positive_integer::integer,
                                  $5::bigint::positive_bigint::bigint,
                                  $6::integer::smallint::non_negative_smallint::smallint,
                                  $7::integer::non_negative_integer::integer,
                                  $8::bigint::non_negative_bigint::bigint,
                                  $9::boolean::tautology::boolean,
                                  $10::text::uuid::uuidv7::text,
                                  NULL::bigint, NULL::bigint,
                                  $11::text::non_empty_text::text,
                                  $12::text::non_empty_text::text";

fn smallint(least: i32) -> impl proptest::strategy::Strategy<Value = i32> {
    let (smallint_min, smallint_max) = (i32::from(i16::MIN), i32::from(i16::MAX));
    proptest::prop_oneof![
        8 => least..=smallint_max,
        1 => proptest::prop_oneof![
            proptest::strategy::Just(least - 1),
            proptest::strategy::Just(smallint_max + 1),
            proptest::strategy::Just(smallint_min - 1),
            proptest::strategy::Just(smallint_min),
        ],
        1 => proptest::arbitrary::any::<i32>(),
    ]
}

fn integer(least: i32) -> impl proptest::strategy::Strategy<Value = i32> {
    proptest::prop_oneof![
        8 => least..=i32::MAX,
        1 => proptest::strategy::Just(least - 1),
        1 => i32::MIN..least,
    ]
}

fn bigint(least: i64) -> impl proptest::strategy::Strategy<Value = i64> {
    proptest::prop_oneof![
        8 => least..=i64::MAX,
        1 => proptest::strategy::Just(least - 1),
        1 => i64::MIN..least,
    ]
}

#[test]
fn takes_a_request_exactly_when_postgres_takes_its_values() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let served = runtime.block_on(crate::testing::Served::start()).unwrap();
    let client = runtime.block_on(client(&served)).unwrap();
    let look = runtime.block_on(served.look()).unwrap();
    let isolation = "SET default_transaction_isolation = 'read committed'";
    runtime.block_on(look.batch_execute(isolation)).unwrap();

    let config = proptest::test_runner::Config {
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let (created, refused) = (std::cell::Cell::new(0_u32), std::cell::Cell::new(0_u32));
    let cases = std::cell::Cell::new(0_u32);
    let bytes = proptest::prop_oneof![
        9 => proptest::collection::vec(proptest::arbitrary::any::<u8>(), 1..4),
        1 => proptest::strategy::Just(Vec::new()),
    ];
    let tautology = proptest::prop_oneof![
        9 => proptest::strategy::Just(true),
        1 => proptest::strategy::Just(false),
    ];
    let uuid = proptest::prop_oneof![
        8 => (crate::serve::samples_strategies::v7(), crate::serve::samples_strategies::form())
            .prop_map(|(uuid, form)| form.format(uuid)),
        1 => proptest::arbitrary::any::<u128>()
            .prop_map(|bits| uuid::Uuid::from_u128(bits).to_string()),
        1 => proptest::prop_oneof![
            proptest::strategy::Just(String::new()),
            proptest::strategy::Just("not a uuid".to_owned()),
        ],
    ];
    let note = proptest::prop_oneof![
        1 => proptest::strategy::Just(None),
        3 => crate::serve::samples_strategies::text().prop_map(Some),
    ];
    let first =
        (crate::serve::samples_strategies::text(), bytes, smallint(1), integer(1), bigint(1));
    let second = (
        smallint(0),
        integer(0),
        bigint(0),
        tautology,
        uuid,
        crate::serve::samples_strategies::text(),
        note,
    );
    let requests = (first, second).prop_map(|(first, second)| crate::proto::CreateSampleRequest {
        non_empty_text: first.0,
        non_empty_bytea: first.1,
        positive_smallint: first.2,
        positive_integer: first.3,
        positive_bigint: first.4,
        non_negative_smallint: second.0,
        non_negative_integer: second.1,
        non_negative_bigint: second.2,
        tautology: second.3,
        uuidv7: second.4,
        secret: second.5,
        note: second.6,
    });
    runner
        .run(&requests, |mut request| {
            cases.set(cases.get() + 1);
            if !request.secret.is_empty() {
                request.secret = format!("{} #{}", request.secret, cases.get());
            }
            let fail = |error: &dyn std::error::Error| {
                proptest::test_runner::TestCaseError::fail(error.to_string())
            };
            let row = runtime.block_on(look.query_one(
                STORE_TAKES,
                &[
                    &request.non_empty_text,
                    &request.non_empty_bytea,
                    &request.positive_smallint,
                    &request.positive_integer,
                    &request.positive_bigint,
                    &request.non_negative_smallint,
                    &request.non_negative_integer,
                    &request.non_negative_bigint,
                    &request.tautology,
                    &request.uuidv7,
                    &request.secret,
                    &request.note,
                ],
            ));
            let expected = match row {
                Ok(row) => {
                    let secret = row.try_get(13).map_err(|error| fail(&error))?;
                    let note = row.try_get(14).map_err(|error| fail(&error))?;
                    Some(sample(&row, secret, note).map_err(|error| fail(&error))?)
                },
                Err(error) => match error.code() {
                    Some(
                        &tokio_postgres::error::SqlState::CHECK_VIOLATION
                        | &tokio_postgres::error::SqlState::CHARACTER_NOT_IN_REPERTOIRE
                        | &tokio_postgres::error::SqlState::NUMERIC_VALUE_OUT_OF_RANGE
                        | &tokio_postgres::error::SqlState::INVALID_TEXT_REPRESENTATION,
                    ) => None,
                    _ => return Err(fail(&error)),
                },
            };
            let before = runtime.block_on(stored(&look)).map_err(|error| fail(&error))?;

            let response = runtime.block_on(client.clone().create_sample(request));

            let after = runtime.block_on(stored(&look)).map_err(|error| fail(&error))?;
            match (expected, response) {
                (Some(expected), Ok(response)) => {
                    created.set(created.get() + 1);
                    let response = response.into_sample();
                    proptest::prop_assert_eq!(after.len(), before.len() + 1);
                    proptest::prop_assert_eq!(after.last(), Some(&response));
                    proptest::prop_assert!(is_printed_v7(&response.public_id), "{:?}", response);
                    proptest::prop_assert!(response.created_at.is_some(), "{:?}", response);
                    let values = crate::proto::Sample {
                        public_id: String::new(),
                        created_at: None,
                        ..response
                    };
                    proptest::prop_assert_eq!(&values, &expected);
                },
                (None, Err(status)) => {
                    refused.set(refused.get() + 1);
                    proptest::prop_assert_eq!(
                        status.code(),
                        tonic::Code::InvalidArgument,
                        "{:?}",
                        status
                    );
                    proptest::prop_assert_eq!(after.len(), before.len());
                },
                (expected, response) => {
                    proptest::prop_assert!(
                        false,
                        "Postgres made {:?}, the server {:?}",
                        expected,
                        response
                    );
                },
            }
            Ok(())
        })
        .unwrap();

    let (created, refused) = (created.get(), refused.get());
    assert!(created > 0, "{created} created, {refused} refused");
    assert!(refused > 0, "{created} created, {refused} refused");
}

fn get(public_id: &str) -> crate::proto::GetSampleRequest {
    crate::proto::GetSampleRequest { public_id: public_id.to_owned() }
}

fn archive(public_id: &str) -> crate::proto::ArchiveSampleRequest {
    crate::proto::ArchiveSampleRequest { public_id: public_id.to_owned() }
}

fn code_and_message<T: std::fmt::Debug>(result: Result<T, tonic::Status>) -> (tonic::Code, String) {
    let status = result.unwrap_err();
    (status.code(), status.message().to_owned())
}

#[tokio::test]
async fn creates_gets_lists_and_archives_a_sample_once() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();
    let look = served.look().await.unwrap();

    let created = client.create_sample(taken()).await.unwrap().into_sample();
    assert_eq!(stored(&look).await.unwrap(), std::slice::from_ref(&created));
    assert_eq!(created.archival, Some(crate::proto::sample::Archival::Active(())));

    let got = client.get_sample(get(&created.public_id)).await.unwrap().into_sample();
    assert_eq!(got, created);
    let listed = client
        .list_samples(crate::proto::ListSamplesRequest::default())
        .await
        .unwrap()
        .into_inner();
    let expected =
        crate::proto::ListSamplesResponse { samples: vec![created.clone()], next_after: None };
    assert_eq!(listed, expected);

    let archived = client.archive_sample(archive(&created.public_id)).await.unwrap().into_sample();
    assert_eq!(
        crate::proto::Sample {
            archival: Some(crate::proto::sample::Archival::Active(())),
            ..archived.clone()
        },
        created
    );
    assert!(
        matches!(archived.archival, Some(crate::proto::sample::Archival::Archived(_))),
        "{archived:?}"
    );
    assert_eq!(stored(&look).await.unwrap(), std::slice::from_ref(&archived));

    let again = client.archive_sample(archive(&created.public_id)).await;
    let refusal = (tonic::Code::FailedPrecondition, "the sample is archived already".to_owned());
    assert_eq!(code_and_message(again), refusal);
    assert_eq!(stored(&look).await.unwrap(), std::slice::from_ref(&archived));
    let got = client.get_sample(get(&created.public_id)).await.unwrap().into_sample();
    assert_eq!(got, archived);
}

#[tokio::test]
async fn a_public_id_of_no_sample_is_not_found() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();

    let not_found = (tonic::Code::NotFound, "no sample has that public_id".to_owned());
    assert_eq!(code_and_message(client.get_sample(get(V7)).await), not_found);
    assert_eq!(code_and_message(client.archive_sample(archive(V7)).await), not_found);
    assert_eq!(stored(&served.look().await.unwrap()).await.unwrap(), []);
}

fn watch(public_id: &str) -> crate::proto::WatchSampleRequest {
    crate::proto::WatchSampleRequest { public_id: public_id.to_owned() }
}

async fn next_message(
    watch: &mut tonic::Streaming<crate::proto::WatchSampleResponse>,
) -> Result<Option<crate::proto::WatchSampleResponse>, tonic::Status> {
    tokio::time::timeout(std::time::Duration::from_secs(10), watch.message()).await.unwrap()
}

#[tokio::test]
async fn a_watch_of_a_sample_sends_it_then_its_archive_and_ends() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();
    let created = client.create_sample(taken()).await.unwrap().into_sample();

    let mut watching = client.watch_sample(watch(&created.public_id)).await.unwrap();
    let watching = watching.get_mut();
    let active = Some(crate::proto::watch_sample_response::Archival::Active(()));
    let first = next_message(watching).await.unwrap();
    assert_eq!(first, Some(crate::proto::WatchSampleResponse { archival: active }));
    let archived = client.archive_sample(archive(&created.public_id)).await.unwrap().into_sample();
    let Some(crate::proto::sample::Archival::Archived(at)) = archived.archival else {
        panic!("{archived:?}");
    };
    let archived_watch = Some(crate::proto::watch_sample_response::Archival::Archived(at));
    let last = next_message(watching).await.unwrap();
    assert_eq!(last, Some(crate::proto::WatchSampleResponse { archival: archived_watch }));
    assert_eq!(next_message(watching).await.unwrap(), None);

    let mut again = client.watch_sample(watch(&created.public_id)).await.unwrap();
    let again = again.get_mut();
    let only = next_message(again).await.unwrap();
    assert_eq!(only, Some(crate::proto::WatchSampleResponse { archival: archived_watch }));
    assert_eq!(next_message(again).await.unwrap(), None);
}

#[tokio::test]
async fn a_watch_of_a_sample_deleted_before_its_archive_ends_not_found() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();
    let created = client.create_sample(taken()).await.unwrap().into_sample();
    let mut watching = client.watch_sample(watch(&created.public_id)).await.unwrap();
    let watching = watching.get_mut();
    let active = Some(crate::proto::watch_sample_response::Archival::Active(()));
    let first = next_message(watching).await.unwrap();
    assert_eq!(first, Some(crate::proto::WatchSampleResponse { archival: active }));

    let delete = "WITH deleted AS (
                    DELETE FROM samples WHERE public_id = $1::text::uuid RETURNING public_id
                  )
                  SELECT pg_notify('watch', 'sample ' || public_id) FROM deleted";
    let look = served.look().await.unwrap();
    let deleted = tokio::time::Instant::now();
    assert_eq!(look.execute(delete, &[&created.public_id]).await.unwrap(), 1);
    let gone = (tonic::Code::NotFound, "what the watch watched is gone".to_owned());
    assert_eq!(code_and_message(next_message(watching).await), gone);
    assert!(deleted.elapsed() < crate::testing::IDLE_MAX / 2, "{:?}", deleted.elapsed());
}

#[tokio::test]
async fn a_watch_of_no_sample_is_not_found_and_of_no_public_id_refused() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();

    let not_found = (tonic::Code::NotFound, "no sample has that public_id".to_owned());
    assert_eq!(code_and_message(client.watch_sample(watch(V7)).await), not_found);
    let v4 = "0190a1b2-c3d4-4e5f-8a6b-7c8d9e0f1a2b";
    let refused = (tonic::Code::InvalidArgument, "public_id is not a version 7 uuid".to_owned());
    assert_eq!(code_and_message(client.watch_sample(watch(v4)).await), refused);
}

#[tokio::test]
async fn a_watch_past_the_most_is_refused_as_resource_exhausted_until_one_ends() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();
    let created = client.create_sample(taken()).await.unwrap().into_sample();
    let mut open = Vec::new();
    for _ in 0..crate::testing::STREAMS_MAX.get() {
        let mut watching = client.watch_sample(watch(&created.public_id)).await.unwrap();
        assert!(next_message(watching.get_mut()).await.unwrap().is_some());
        open.push(watching);
    }

    let full =
        (tonic::Code::ResourceExhausted, "the server holds as many watches as it can".to_owned());
    assert_eq!(code_and_message(client.watch_sample(watch(&created.public_id)).await), full);
    drop(open.pop());
    let reopened = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if let Ok(watching) = client.watch_sample(watch(&created.public_id)).await {
                return watching;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
    let mut reopened = reopened.await.unwrap();
    assert!(next_message(reopened.get_mut()).await.unwrap().is_some());
}

#[tokio::test]
async fn a_watch_that_goes_idle_ends_unavailable() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();
    let created = client.create_sample(taken()).await.unwrap().into_sample();

    let mut watching = client.watch_sample(watch(&created.public_id)).await.unwrap();
    let watching = watching.get_mut();
    assert!(next_message(watching).await.unwrap().is_some());
    let opened = tokio::time::Instant::now();
    let idle = (
        tonic::Code::Unavailable,
        "the watch went too long without a change: open it again".to_owned(),
    );
    assert_eq!(code_and_message(next_message(watching).await), idle);
    assert!(opened.elapsed() >= crate::testing::IDLE_MAX * 9 / 10, "{:?}", opened.elapsed());
}

#[tokio::test]
async fn a_secret_that_another_sample_has_already_exists() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();
    let look = served.look().await.unwrap();
    let request = crate::proto::CreateSampleRequest { secret: "São Paulo".to_owned(), ..taken() };
    let first = client.create_sample(request).await.unwrap().into_sample();

    let request =
        crate::proto::CreateSampleRequest { secret: "SÃO PAULO".to_owned(), ..with_text("b") };
    let refusal = (tonic::Code::AlreadyExists, "another sample has that secret".to_owned());
    assert_eq!(code_and_message(client.create_sample(request).await), refusal);
    assert_eq!(stored(&look).await.unwrap(), [first]);
}

#[tokio::test]
async fn lists_in_pages_that_each_start_where_the_last_left_off() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();
    let mut created = Vec::new();
    for text in ["a", "b", "c"] {
        created.push(client.create_sample(with_text(text)).await.unwrap().into_sample());
    }
    created.sort_by(|left, right| left.public_id.cmp(&right.public_id));

    let first = crate::proto::ListSamplesRequest { page_size: Some(2), after: None };
    let first = client.list_samples(first).await.unwrap().into_inner();
    assert_eq!(first.samples, created[..2]);
    assert_eq!(first.next_after.as_ref(), Some(&created[1].public_id));
    let second = crate::proto::ListSamplesRequest { page_size: Some(2), after: first.next_after };
    let second = client.list_samples(second).await.unwrap().into_inner();
    let last =
        crate::proto::ListSamplesResponse { samples: created[2..].to_vec(), next_after: None };
    assert_eq!(second, last);

    for page_size in [None, Some(100)] {
        let all = crate::proto::ListSamplesRequest { page_size, after: None };
        let all = client.list_samples(all).await.unwrap().into_inner();
        let expected =
            crate::proto::ListSamplesResponse { samples: created.clone(), next_after: None };
        assert_eq!(all, expected, "{page_size:?}");
    }
}

#[tokio::test]
async fn refuses_each_public_id_and_page_field_that_breaks_its_rule() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served).await.unwrap();
    let v4 = "0190a1b2-c3d4-4e5f-8a6b-7c8d9e0f1a2b";

    let refusals = [
        (code_and_message(client.get_sample(get("nope")).await), "public_id is not a uuid"),
        (code_and_message(client.get_sample(get(v4)).await), "public_id is not a version 7 uuid"),
        (
            code_and_message(client.archive_sample(archive(v4)).await),
            "public_id is not a version 7 uuid",
        ),
        (
            code_and_message(
                client
                    .list_samples(crate::proto::ListSamplesRequest {
                        page_size: Some(101),
                        after: None,
                    })
                    .await,
            ),
            "page_size is more than 100",
        ),
        (
            code_and_message(
                client
                    .list_samples(crate::proto::ListSamplesRequest {
                        page_size: Some(0),
                        after: None,
                    })
                    .await,
            ),
            "page_size is zero",
        ),
        (
            code_and_message(
                client
                    .list_samples(crate::proto::ListSamplesRequest {
                        page_size: Some(1),
                        after: Some(v4.to_owned()),
                    })
                    .await,
            ),
            "after is not a version 7 uuid",
        ),
    ];

    for (refused, expected) in refusals {
        assert_eq!(refused, (tonic::Code::InvalidArgument, expected.to_owned()));
    }
    assert_eq!(stored(&served.look().await.unwrap()).await.unwrap(), []);
}

const SAMPLES: usize = 3;

#[derive(Debug, Clone, Copy)]
enum Refusal {
    NoUuid,
    NotV7,
}

#[test]
fn get_sample_finds_a_public_id_in_each_form_exactly_where_postgres_does() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let served = runtime.block_on(crate::testing::Served::start()).unwrap();
    let client = runtime.block_on(client(&served)).unwrap();
    let look = runtime.block_on(served.look()).unwrap();
    let isolation = "SET default_transaction_isolation = 'read committed'";
    runtime.block_on(look.batch_execute(isolation)).unwrap();
    let created: Vec<crate::proto::Sample> = (0..SAMPLES)
        .map(|sample| {
            let request = with_text(&format!("sample {sample}"));
            runtime.block_on(client.clone().create_sample(request)).unwrap().into_sample()
        })
        .collect();

    let config = proptest::test_runner::Config {
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let (matched, unmatched) = (std::cell::Cell::new(0_u32), std::cell::Cell::new(0_u32));
    let (no_uuid, not_v7) = (std::cell::Cell::new(0_u32), std::cell::Cell::new(0_u32));
    let count = |kind: &std::cell::Cell<u32>| kind.set(kind.get() + 1);
    let no_uuids = vec!["", "nope", "0190a1b2-c3d4-7e5f-8a6b-7c8d9e0f1a2"];
    let sent = crate::serve::samples_strategies::sent(SAMPLES, no_uuids);
    runner
        .run(&sent, |sent| {
            let text = match &sent {
                crate::serve::samples_strategies::Sent::Created(sample, form) => {
                    form.format(uuid::Uuid::try_parse(&created[*sample].public_id).unwrap())
                },
                crate::serve::samples_strategies::Sent::Drawn(uuid, form) => form.format(*uuid),
                crate::serve::samples_strategies::Sent::NoUuid(text) => (*text).to_owned(),
            };
            let fail = |error: &tokio_postgres::Error| {
                proptest::test_runner::TestCaseError::fail(error.to_string())
            };
            let select = "SELECT $1::text::uuid::uuidv7::text";
            let read = match runtime.block_on(look.query_one(select, &[&text])) {
                Ok(row) => Ok(row.try_get::<_, String>(0).map_err(|error| fail(&error))?),
                Err(error) => match error.code() {
                    Some(&tokio_postgres::error::SqlState::INVALID_TEXT_REPRESENTATION) => {
                        Err(Refusal::NoUuid)
                    },
                    Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION) => Err(Refusal::NotV7),
                    _ => return Err(fail(&error)),
                },
            };
            let found = runtime.block_on(client.clone().get_sample(get(&text)));

            match (read, found) {
                (Ok(printed), Ok(found)) => {
                    let found = found.into_sample();
                    let sample = created.iter().find(|sample| sample.public_id == printed);
                    proptest::prop_assert_eq!(Some(&found), sample, "{:?}", sent);
                    count(&matched);
                },
                (Ok(printed), Err(status)) => {
                    proptest::prop_assert_eq!(status.code(), tonic::Code::NotFound, "{:?}", status);
                    let sample = created.iter().find(|sample| sample.public_id == printed);
                    proptest::prop_assert!(sample.is_none(), "{:?} found no {:?}", sent, sample);
                    count(&unmatched);
                },
                (Err(refusal), Err(status)) => {
                    proptest::prop_assert_eq!(
                        status.code(),
                        tonic::Code::InvalidArgument,
                        "{:?}",
                        status
                    );
                    let message = match refusal {
                        Refusal::NoUuid => "public_id is not a uuid",
                        Refusal::NotV7 => "public_id is not a version 7 uuid",
                    };
                    proptest::prop_assert_eq!(status.message(), message);
                    count(match refusal {
                        Refusal::NoUuid => &no_uuid,
                        Refusal::NotV7 => &not_v7,
                    });
                },
                (Err(refusal), Ok(found)) => {
                    proptest::prop_assert!(
                        false,
                        "Postgres refused {:?} ({:?}), the server found {:?}",
                        text,
                        refusal,
                        found
                    );
                },
            }
            Ok(())
        })
        .unwrap();

    let kinds = [matched, unmatched, no_uuid, not_v7].map(std::cell::Cell::into_inner);
    assert!(kinds.iter().all(|count| *count > 0), "matched, unmatched, no uuid, not v7: {kinds:?}");
}
