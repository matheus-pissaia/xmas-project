#![expect(clippy::disallowed_types, reason = "integration tests use database_runtime")]

use seal::Open as _;
use seal::Seal as _;

const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

type Failed = Box<dyn std::error::Error>;

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

const SESSION_TOKEN: u8 = 3;

const SESSION: &str = "
    INSERT INTO admin_users (
      public_id, created_at, email, email_blind_index, created_on_host
    ) VALUES (
      '01a1bb07-9a00-7e5f-8a6b-000000000001', '2026-11-08 12:00:00+00',
      decode(rpad('0001', 66, '0'), 'hex'), decode('0003' || repeat('01', 32), 'hex'),
      'scaffold-7d9f8b6c4-x2k8q'
    );
    INSERT INTO admin_user_passwords (admin_user_id, source, password_hash, set_at)
    SELECT id, 'issued',
      '$argon2id$v=19$m=65536,t=3,p=4$BwcHBwcHBwcHBwcHBwcHBw$'
        || 'IxQ8XQNLJVfIQnKB3y93POS66vFs3QMdfISZvazHzuo',
      created_at
    FROM admin_users;
    INSERT INTO admin_user_auth_attempts (
      admin_user_id, kind, method, outcome, client_address, at
    )
    SELECT id, 'sign_in', 'password', 'succeeded', '203.0.113.7', created_at FROM admin_users;
    INSERT INTO admin_sessions (
      admin_user_id, token_sha256, created_at, last_seen_at, sign_in_attempt_id
    )
    SELECT id, sha256(decode(repeat('03', 32), 'hex')), created_at, created_at,
      (SELECT max(id) FROM admin_user_auth_attempts)
    FROM admin_users";

struct Setup {
    test_database: database::testing::TestDatabase,
    database: database_runtime::Database,
}

async fn setup() -> Result<Setup, Failed> {
    let test_database = database::testing::test_database().await;
    let (database, _close) = database_runtime::Database::build_with_budgeting(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", std::num::NonZeroU16::MIN, CONNECTION_WAIT_MAX),
        database::Budgeting::WhenScoped,
    );
    Ok(Setup { test_database, database })
}

impl Setup {
    async fn session(&self) -> Result<database::types::AdminSessionId, Failed> {
        self.client().await?.batch_execute(SESSION).await?;
        let token = [SESSION_TOKEN; database::queries::admin_sessions::TOKEN_BYTES];
        let digest = database::queries::admin_sessions::TokenDigest::digest(&token);
        let found = self.database.read(async move |connection| {
            database::queries::admin_sessions::find_by_token(connection, &digest).await
        });
        Ok(found.await?.ok_or("no session of the token just made")?.id())
    }

    async fn log(
        &self,
        admin_session_id: Option<database::types::AdminSessionId>,
        name: &'static str,
        body: &[u8],
        commit: Option<database::queries::admin_logs::Commit>,
        trace_id: Option<database::queries::admin_logs::TraceId>,
    ) -> Result<database::types::AdminLogId, Failed> {
        let method = database::queries::admin_logs::Method::new(
            database::queries::admin_logs::SERVICE,
            name,
        )?;
        let body: Option<seal::Ciphertext<seal::AdminLog>> =
            if body.is_empty() { None } else { Some(seal::testing::cipher().seal(body)?) };
        let created = self.database.write(async move |connection| {
            let log = database::queries::admin_logs::NewLog {
                admin_session_id,
                method,
                body: body.as_ref(),
                commit,
                trace_id,
            };
            database::queries::admin_logs::create(connection, log).await
        });
        Ok(created.await?)
    }

    async fn answer(
        &self,
        id: database::types::AdminLogId,
        code: database::queries::admin_logs::Code,
    ) -> Result<(), database::Error> {
        self.database
            .write(async move |connection| {
                database::queries::admin_logs::answer(connection, id, code).await
            })
            .await
    }

    async fn client(&self) -> Result<tokio_postgres::Client, Failed> {
        let (client, connection) =
            tokio_postgres::connect(self.test_database.url(), tokio_postgres::NoTls).await?;
        tokio::spawn(connection);
        Ok(client)
    }
}

#[tokio::test]
async fn a_log_holds_what_it_was_given_and_its_body_sealed_or_none_where_empty() {
    let setup = setup().await.unwrap();
    let session = setup.session().await.unwrap();
    let commit = database::queries::admin_logs::Commit::new(COMMIT).unwrap();
    let trace_id = database::queries::admin_logs::TraceId::new([0xab; 16]).unwrap();

    let first =
        setup.log(Some(session), "WhoAmI", b"a body", Some(commit), Some(trace_id)).await.unwrap();
    let second = setup.log(None, "SignIn", b"", None, None).await.unwrap();

    assert!(*second > *first, "{first:?} then {second:?}");
    let client = setup.client().await.unwrap();
    let rows = client
        .query(
            "SELECT id, admin_session_id, method, body, commit, trace_id
             FROM admin_logs ORDER BY id",
            &[],
        )
        .await
        .unwrap();
    let held: Vec<_> = rows
        .iter()
        .map(|row| {
            let body: Option<Vec<u8>> = row.get(3);
            let opened = body.map(|body| {
                seal::testing::cipher().open::<seal::AdminLog, Vec<u8>, _>(body.as_slice()).unwrap()
            });
            (
                row.get::<_, i64>(0),
                row.get::<_, Option<i64>>(1),
                row.get::<_, String>(2),
                opened,
                row.get::<_, Option<String>>(4),
                row.get::<_, Option<Vec<u8>>>(5),
            )
        })
        .collect();
    assert_eq!(
        held,
        [
            (
                *first,
                Some(*session),
                "/scaffold.admin.v1.AdminService/WhoAmI".to_owned(),
                Some(b"a body".to_vec()),
                Some(COMMIT.to_owned()),
                Some(vec![0xab; 16]),
            ),
            (*second, None, "/scaffold.admin.v1.AdminService/SignIn".to_owned(), None, None, None,),
        ]
    );
}

#[tokio::test]
async fn a_log_is_answered_once() {
    let setup = setup().await.unwrap();
    let first = setup.log(None, "SignIn", b"", None, None).await.unwrap();
    let second = setup.log(None, "SignIn", b"", None, None).await.unwrap();

    setup.answer(first, database::queries::admin_logs::Code::Unauthenticated).await.unwrap();
    setup.answer(second, database::queries::admin_logs::Code::Ok).await.unwrap();
    let again = setup.answer(first, database::queries::admin_logs::Code::Ok).await.unwrap_err();

    let database::Error::Query(diesel::result::Error::DatabaseError(kind, info)) = again else {
        panic!("{again:?}");
    };
    assert!(matches!(kind, diesel::result::DatabaseErrorKind::UniqueViolation), "{kind:?}");
    assert_eq!(info.constraint_name(), Some("admin_log_answers_pkey"));
    let client = setup.client().await.unwrap();
    let rows = client
        .query("SELECT admin_log_id, code FROM admin_log_answers ORDER BY admin_log_id", &[])
        .await
        .unwrap();
    let held: Vec<(i64, i16)> = rows.iter().map(|row| (row.get(0), row.get(1))).collect();
    assert_eq!(held, [(*first, 16), (*second, 0)]);
}

#[test]
fn a_commit_s_text_is_its_digits() {
    let commit = database::queries::admin_logs::Commit::new(COMMIT).unwrap();

    assert_eq!(commit.as_str(), COMMIT);
    assert_eq!(
        database::queries::admin_logs::Commit::new(""),
        Err(database::queries::admin_logs::NotACommit)
    );
}

#[test]
fn a_method_s_name_is_at_most_64_bytes() {
    let check = |name: &str| {
        database::queries::admin_logs::Method::check(database::queries::admin_logs::SERVICE, name)
    };
    let max = database::queries::admin_logs::METHOD_NAME_BYTES_MAX;

    assert_eq!(check(&"A".repeat(max)), Ok(()));
    for bytes in [max + 1, max + 2] {
        assert_eq!(check(&"A".repeat(bytes)), Err(database::queries::admin_logs::NotAMethod::Name));
    }
}

#[test]
fn each_refusal_says_what_a_value_has_to_be() {
    assert_eq!(
        database::queries::admin_logs::NotAMethod::OtherService.to_string(),
        "a method of a service other than scaffold.admin.v1.AdminService"
    );
    assert_eq!(
        database::queries::admin_logs::NotAMethod::Name.to_string(),
        "a method's name is an ASCII capital and up to 63 more ASCII letters and digits"
    );
    assert_eq!(
        database::queries::admin_logs::NotACommit.to_string(),
        "a commit is 40 lowercase hex digits"
    );
}
