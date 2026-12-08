use base64::Engine as _;
use proptest::strategy::Strategy as _;
use seal::Open as _;
const V7: &str = "0190a1b2-c3d4-7e5f-8a6b-7c8d9e0f1a2b";

const V4: &str = "0190a1b2-c3d4-4e5f-8a6b-7c8d9e0f1a2b";

const SECRET: &str = "123.456.789-09";

const NOTE: &str = "a note on the sample";

fn taken() -> serde_json::Value {
    serde_json::json!({
        "non_empty_text": "a",
        "non_empty_bytea": "AA==",
        "positive_smallint": 32767,
        "positive_integer": i32::MAX,
        "positive_bigint": "1",
        "non_negative_smallint": 0,
        "non_negative_integer": 0,
        "non_negative_bigint": i64::MAX.to_string(),
        "tautology": true,
        "uuidv7": V7,
        "secret": SECRET,
        "note": NOTE,
    })
}

fn with(key: &str, value: serde_json::Value) -> serde_json::Value {
    let mut body = taken();
    body[key] = value;
    body
}

fn with_text(text: &str) -> serde_json::Value {
    let mut body = with("non_empty_text", serde_json::json!(text));
    body["secret"] = serde_json::json!(format!("the secret of {text}"));
    body
}

struct Answer {
    status: axum::http::StatusCode,
    location: Option<String>,
    body: serde_json::Value,
}

async fn send(
    served: &crate::testing::Served,
    request: axum::http::Request<axum::body::Body>,
) -> Answer {
    let response = served.rest(request).await;
    let status = response.status();
    let location = response.headers().get(axum::http::header::LOCATION);
    let location = location.map(|location| location.to_str().unwrap().to_owned());
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body = if body.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    Answer { status, location, body }
}

fn post_json(
    uri: &str,
    body: impl Into<axum::body::Body>,
) -> axum::http::Request<axum::body::Body> {
    let request =
        axum::http::Request::post(uri).header(axum::http::header::CONTENT_TYPE, "application/json");
    request.body(body.into()).unwrap()
}

async fn create(served: &crate::testing::Served, body: &serde_json::Value) -> Answer {
    send(served, post_json("/samples", serde_json::to_vec(body).unwrap())).await
}

async fn get(served: &crate::testing::Served, uri: &str) -> Answer {
    send(served, axum::http::Request::get(uri).body(axum::body::Body::empty()).unwrap()).await
}

async fn archive(served: &crate::testing::Served, public_id: &str) -> Answer {
    let uri = format!("/samples/{public_id}/archive");
    send(served, axum::http::Request::post(uri).body(axum::body::Body::empty()).unwrap()).await
}

fn message(text: &str) -> serde_json::Value {
    serde_json::json!({ "message": text })
}

async fn stored(
    client: &tokio_postgres::Client,
) -> Result<Vec<serde_json::Value>, tokio_postgres::Error> {
    let select = r#"
        SELECT jsonb_build_object(
            'public_id', public_id::text,
            'non_empty_text', non_empty_text::text,
            'non_empty_bytea', encode(non_empty_bytea::bytea, 'base64'),
            'positive_smallint', positive_smallint::smallint,
            'positive_integer', positive_integer::integer,
            'positive_bigint', positive_bigint::text,
            'non_negative_smallint', non_negative_smallint::smallint,
            'non_negative_integer', non_negative_integer::integer,
            'non_negative_bigint', non_negative_bigint::text,
            'tautology', tautology::boolean,
            'uuidv7', uuidv7::text,
            'created_at', regexp_replace(
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                '\.?0+Z$', 'Z'),
            'archived_at', regexp_replace(
                to_char(archived_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                '\.?0+Z$', 'Z')
        )::text, secret::bytea, note::bytea
        FROM samples ORDER BY id"#;
    let rows = client.query(select, &[]).await?;
    let cipher = seal::testing::cipher();
    rows.iter()
        .map(|row| {
            let mut sample: serde_json::Value =
                serde_json::from_str(row.try_get::<_, &str>(0)?).unwrap();
            let (secret, note): (Vec<u8>, Option<Vec<u8>>) = (row.try_get(1)?, row.try_get(2)?);
            let sealed = (secret.as_slice(), note.as_deref());
            let opened =
                cipher.open::<(
                    database::queries::samples::SecretClass,
                    database::queries::samples::NoteClass,
                ), _, _>(&sealed);
            let (secret, note): (String, Option<String>) = opened.unwrap();
            sample["secret"] = serde_json::json!(secret);
            sample["note"] = serde_json::json!(note);
            Ok(sample)
        })
        .collect()
}

#[tokio::test]
async fn creates_gets_lists_and_archives_a_sample_once() {
    let served = crate::testing::Served::start().await.unwrap();
    let look = served.look().await.unwrap();

    let created = create(&served, &taken()).await;
    assert_eq!(created.status, axum::http::StatusCode::CREATED);
    let stored_once = stored(&look).await.unwrap();
    assert_eq!(stored_once, std::slice::from_ref(&created.body));
    let public_id = created.body["public_id"].as_str().unwrap();
    assert_eq!(created.location, Some(format!("/samples/{public_id}")));
    let mut values = created.body.clone();
    for made_by_the_server in ["public_id", "created_at", "archived_at"] {
        values.as_object_mut().unwrap().remove(made_by_the_server);
    }
    assert_eq!(values, taken());
    assert_eq!(created.body["archived_at"], serde_json::Value::Null);

    let got = get(&served, &format!("/samples/{public_id}")).await;
    assert_eq!((got.status, got.body), (axum::http::StatusCode::OK, created.body.clone()));
    let listed = get(&served, "/samples").await;
    let page = serde_json::json!({ "samples": [created.body], "next_after": null });
    assert_eq!((listed.status, listed.body), (axum::http::StatusCode::OK, page));

    let archived = archive(&served, public_id).await;
    assert_eq!(archived.status, axum::http::StatusCode::OK);
    assert_eq!(stored(&look).await.unwrap(), std::slice::from_ref(&archived.body));
    assert!(archived.body["archived_at"].is_string(), "{}", archived.body);
    let unarchived = with_key(&archived.body, "archived_at", serde_json::Value::Null);
    assert_eq!(unarchived, created.body);

    let again = archive(&served, public_id).await;
    let refusal = (axum::http::StatusCode::CONFLICT, message("the sample is archived already"));
    assert_eq!((again.status, again.body), refusal);
    assert_eq!(stored(&look).await.unwrap(), std::slice::from_ref(&archived.body));
    let got = get(&served, &format!("/samples/{public_id}")).await;
    assert_eq!(got.body, archived.body);
}

fn with_key(body: &serde_json::Value, key: &str, value: serde_json::Value) -> serde_json::Value {
    let mut body = body.clone();
    body[key] = value;
    body
}

#[tokio::test]
async fn refuses_each_field_that_breaks_its_rule_and_writes_nothing() {
    let served = crate::testing::Served::start().await.unwrap();

    let refusals = [
        (with("non_empty_text", serde_json::json!("")), "non_empty_text is empty"),
        (with("non_empty_text", serde_json::json!("a\0b")), "non_empty_text holds a NUL character"),
        (with("non_empty_bytea", serde_json::json!("")), "non_empty_bytea is empty"),
        (with("non_empty_bytea", serde_json::json!("AA")), "non_empty_bytea is not base64"),
        (with("non_empty_bytea", serde_json::json!("AA=")), "non_empty_bytea is not base64"),
        (with("non_empty_bytea", serde_json::json!("AA-_")), "non_empty_bytea is not base64"),
        (with("non_empty_bytea", serde_json::json!("not base64")), "non_empty_bytea is not base64"),
        (with("positive_smallint", serde_json::json!(0)), "positive_smallint is not positive"),
        (with("positive_smallint", serde_json::json!(-1)), "positive_smallint is not positive"),
        (
            with("positive_smallint", serde_json::json!(32768)),
            "positive_smallint is out of a smallint's range",
        ),
        (
            with("positive_smallint", serde_json::json!(-32769)),
            "positive_smallint is out of a smallint's range",
        ),
        (with("positive_integer", serde_json::json!(0)), "positive_integer is not positive"),
        (with("positive_integer", serde_json::json!(i32::MIN)), "positive_integer is not positive"),
        (with("positive_bigint", serde_json::json!("0")), "positive_bigint is not positive"),
        (
            with("positive_bigint", serde_json::json!(i64::MIN.to_string())),
            "positive_bigint is not positive",
        ),
        (
            with("positive_bigint", serde_json::json!("not a bigint")),
            "positive_bigint is not a bigint",
        ),
        (
            with("positive_bigint", serde_json::json!("9223372036854775808")),
            "positive_bigint is not a bigint",
        ),
        (with("non_negative_smallint", serde_json::json!(-1)), "non_negative_smallint is negative"),
        (
            with("non_negative_smallint", serde_json::json!(32768)),
            "non_negative_smallint is out of a smallint's range",
        ),
        (with("non_negative_integer", serde_json::json!(-1)), "non_negative_integer is negative"),
        (with("non_negative_bigint", serde_json::json!("-1")), "non_negative_bigint is negative"),
        (
            with("non_negative_bigint", serde_json::json!("not a bigint")),
            "non_negative_bigint is not a bigint",
        ),
        (with("tautology", serde_json::json!(false)), "tautology is not true"),
        (with("secret", serde_json::json!("")), "secret is empty"),
        (with("secret", serde_json::json!("a\0b")), "secret holds a NUL character"),
        (with("note", serde_json::json!("")), "note is empty"),
        (with("note", serde_json::json!("a\0b")), "note holds a NUL character"),
        (with("uuidv7", serde_json::json!("")), "uuidv7 is not a uuid"),
        (with("uuidv7", serde_json::json!("0190a1b2-c3d4-7e5f-8a6b")), "uuidv7 is not a uuid"),
        (with("uuidv7", serde_json::json!(V4)), "uuidv7 is not a version 7 uuid"),
        (
            with("uuidv7", serde_json::json!("0190a1b2-c3d4-7e5f-ca6b-7c8d9e0f1a2b")),
            "uuidv7 is not a version 7 uuid",
        ),
    ];

    let mut wrong = Vec::new();
    for (index, (body, expected)) in refusals.iter().enumerate() {
        let answer = create(&served, body).await;
        let expected = (axum::http::StatusCode::UNPROCESSABLE_ENTITY, message(expected));
        if (answer.status, &answer.body) != (expected.0, &expected.1) {
            wrong.push(format!("{index}: {} {}, not {expected:?}", answer.status, answer.body));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(
        stored(&served.look().await.unwrap()).await.unwrap(),
        Vec::<serde_json::Value>::new()
    );
}

#[tokio::test]
async fn names_the_first_field_that_breaks_its_rule() {
    let served = crate::testing::Served::start().await.unwrap();

    let body = with_key(
        &with("positive_integer", serde_json::json!(0)),
        "tautology",
        serde_json::json!(false),
    );
    let answer = create(&served, &body).await;

    let refusal =
        (axum::http::StatusCode::UNPROCESSABLE_ENTITY, message("positive_integer is not positive"));
    assert_eq!((answer.status, answer.body), refusal);
}

#[tokio::test]
async fn refuses_a_body_of_the_wrong_shape_naming_the_key_and_writes_nothing() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut left_out = taken();
    left_out.as_object_mut().unwrap().remove("positive_integer");

    let shapes = [
        (left_out, "missing field `positive_integer`"),
        (with("positive_integer2", serde_json::json!(1)), "unknown field `positive_integer2`"),
        (
            with("positive_integer", serde_json::json!("1")),
            "positive_integer: invalid type: string",
        ),
        (with("positive_bigint", serde_json::json!(1)), "positive_bigint: invalid type: integer"),
        (
            with("non_negative_bigint", serde_json::json!(0)),
            "non_negative_bigint: invalid type: integer",
        ),
        (
            with("positive_integer", serde_json::json!(2_147_483_648_i64)),
            "positive_integer: invalid value: integer",
        ),
        (
            with("positive_integer", serde_json::json!(1.5)),
            "positive_integer: invalid type: floating point",
        ),
        (
            with("non_empty_bytea", serde_json::json!([0])),
            "non_empty_bytea: invalid type: sequence",
        ),
        (with("tautology", serde_json::Value::Null), "tautology: invalid type: null"),
        (with("note", serde_json::json!(1)), "note: invalid type: integer"),
        (with("notes", serde_json::json!("a")), "unknown field `notes`"),
    ];
    for (body, expected) in shapes {
        let answer = create(&served, &body).await;
        assert_eq!(answer.status, axum::http::StatusCode::UNPROCESSABLE_ENTITY, "{expected}");
        let text = answer.body["message"].as_str().unwrap();
        assert!(text.contains(expected), "{text:?} says nothing of {expected:?}");
    }

    for text in ["{", "", "nope", "{\"positive_integer\": 1"] {
        let answer = send(&served, post_json("/samples", text)).await;
        assert_eq!(answer.status, axum::http::StatusCode::BAD_REQUEST, "{text:?}");
        assert!(answer.body["message"].is_string(), "{text:?}: {}", answer.body);
    }

    let untyped = serde_json::to_vec(&taken()).unwrap();
    let untyped =
        axum::http::Request::post("/samples").body(axum::body::Body::from(untyped)).unwrap();
    let answer = send(&served, untyped).await;
    assert_eq!(answer.status, axum::http::StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert!(answer.body["message"].is_string(), "{}", answer.body);

    assert_eq!(
        stored(&served.look().await.unwrap()).await.unwrap(),
        Vec::<serde_json::Value>::new()
    );
}

const BODY_MAX: usize = 64 * 1024;

#[tokio::test]
async fn takes_a_body_up_to_the_limit_and_refuses_one_past_it() {
    let served = crate::testing::Served::start().await.unwrap();
    let length = serde_json::to_vec(&taken()).unwrap().len();
    let text = "a".repeat(BODY_MAX - length + 1);
    let at_limit = serde_json::to_vec(&with("non_empty_text", serde_json::json!(text))).unwrap();
    assert_eq!(at_limit.len(), BODY_MAX);
    let past =
        serde_json::to_vec(&with("non_empty_text", serde_json::json!(format!("{text}a")))).unwrap();
    assert_eq!(past.len(), BODY_MAX + 1);

    let sized = send(&served, post_json("/samples", past.clone())).await;
    let chunks = past
        .chunks(1024)
        .map(|chunk| Ok::<_, std::io::Error>(axum::body::Bytes::from(chunk.to_vec())));
    let streamed = axum::body::Body::from_stream(tokio_stream::iter(chunks.collect::<Vec<_>>()));
    let streamed = send(&served, post_json("/samples", streamed)).await;
    for answer in [sized, streamed] {
        assert_eq!(answer.status, axum::http::StatusCode::PAYLOAD_TOO_LARGE);
        assert!(answer.body["message"].is_string(), "{}", answer.body);
    }
    let look = served.look().await.unwrap();
    assert_eq!(stored(&look).await.unwrap(), Vec::<serde_json::Value>::new());

    let taken = send(&served, post_json("/samples", at_limit)).await;
    assert_eq!(taken.status, axum::http::StatusCode::CREATED);
    assert_eq!(stored(&look).await.unwrap(), [taken.body]);
}

#[tokio::test]
async fn a_note_left_out_or_null_is_none() {
    let served = crate::testing::Served::start().await.unwrap();
    let look = served.look().await.unwrap();
    let mut left_out = with_text("left out");
    left_out.as_object_mut().unwrap().remove("note");
    let null = with_key(&with_text("null"), "note", serde_json::Value::Null);

    let mut created = Vec::new();
    for body in [left_out, null] {
        let answer = create(&served, &body).await;
        assert_eq!(
            (answer.status, &answer.body["note"]),
            (axum::http::StatusCode::CREATED, &serde_json::Value::Null)
        );
        created.push(answer.body);
    }
    assert_eq!(stored(&look).await.unwrap(), created);
    let nulls = "SELECT count(*) FROM samples WHERE note IS NULL";
    assert_eq!(look.query_one(nulls, &[]).await.unwrap().get::<_, i64>(0), 2);
}

#[tokio::test]
async fn a_public_id_of_no_sample_is_not_found() {
    let served = crate::testing::Served::start().await.unwrap();

    let not_found = (axum::http::StatusCode::NOT_FOUND, message("no sample has that public_id"));
    let got = get(&served, &format!("/samples/{V7}")).await;
    assert_eq!((got.status, got.body), not_found);
    let archived = archive(&served, V7).await;
    assert_eq!((archived.status, archived.body), not_found);
    assert_eq!(
        stored(&served.look().await.unwrap()).await.unwrap(),
        Vec::<serde_json::Value>::new()
    );
}

#[tokio::test]
async fn a_secret_that_another_sample_has_is_a_conflict() {
    let served = crate::testing::Served::start().await.unwrap();
    let look = served.look().await.unwrap();
    let first = create(&served, &with("secret", serde_json::json!("São Paulo"))).await;
    assert_eq!(first.status, axum::http::StatusCode::CREATED);

    let mut second = with("non_empty_text", serde_json::json!("b"));
    second["secret"] = serde_json::json!("SÃO PAULO");
    let refused = create(&served, &second).await;
    let refusal = (axum::http::StatusCode::CONFLICT, message("another sample has that secret"));
    assert_eq!((refused.status, refused.body), refusal);
    assert_eq!(stored(&look).await.unwrap(), [first.body]);
}

#[tokio::test]
async fn lists_in_pages_that_each_start_where_the_last_left_off() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut created = Vec::new();
    for text in ["a", "b", "c"] {
        created.push(create(&served, &with_text(text)).await.body);
    }
    created.sort_by(|left, right| left["public_id"].as_str().cmp(&right["public_id"].as_str()));

    let first = get(&served, "/samples?page_size=2").await;
    let expected =
        serde_json::json!({ "samples": created[..2], "next_after": created[1]["public_id"] });
    assert_eq!((first.status, &first.body), (axum::http::StatusCode::OK, &expected));
    let after = first.body["next_after"].as_str().unwrap();
    let second = get(&served, &format!("/samples?page_size=2&after={after}")).await;
    let expected = serde_json::json!({ "samples": created[2..], "next_after": null });
    assert_eq!((second.status, second.body), (axum::http::StatusCode::OK, expected));

    let all = serde_json::json!({ "samples": created, "next_after": null });
    for uri in ["/samples", "/samples?page_size=100", "/samples?page_size=3"] {
        let listed = get(&served, uri).await;
        assert_eq!((listed.status, &listed.body), (axum::http::StatusCode::OK, &all), "{uri}");
    }
}

#[tokio::test]
async fn refuses_each_public_id_and_query_parameter_that_breaks_its_rule() {
    let served = crate::testing::Served::start().await.unwrap();
    let unprocessable = axum::http::StatusCode::UNPROCESSABLE_ENTITY;

    let refusals = [
        (get(&served, "/samples/nope").await, "public_id is not a uuid"),
        (get(&served, &format!("/samples/{V4}")).await, "public_id is not a version 7 uuid"),
        (archive(&served, "nope").await, "public_id is not a uuid"),
        (archive(&served, V4).await, "public_id is not a version 7 uuid"),
        (get(&served, "/samples?page_size=0").await, "page_size is zero"),
        (get(&served, "/samples?page_size=101").await, "page_size is more than 100"),
        (get(&served, "/samples?after=").await, "after is not a uuid"),
        (get(&served, &format!("/samples?after={V4}")).await, "after is not a version 7 uuid"),
    ];
    for (answer, expected) in refusals {
        assert_eq!((answer.status, answer.body), (unprocessable, message(expected)));
    }

    let malformed = [
        ("/samples?page_size=a", "page_size"),
        ("/samples?page_size=-1", "page_size"),
        ("/samples?page_size=4294967296", "page_size"),
        ("/samples?pagesize=1", "pagesize"),
    ];
    for (uri, named) in malformed {
        let answer = get(&served, uri).await;
        assert_eq!(answer.status, unprocessable, "{uri}");
        let text = answer.body["message"].as_str().unwrap();
        assert!(text.contains(named), "{uri}: {text:?} names no {named}");
    }
    assert_eq!(
        stored(&served.look().await.unwrap()).await.unwrap(),
        Vec::<serde_json::Value>::new()
    );
}

#[tokio::test]
async fn gives_each_time_in_utc_as_rfc_3339() {
    let served = crate::testing::Served::start().await.unwrap();
    let look = served.look().await.unwrap();
    let cases = [
        ("2099-11-08 10:02:56.123456-03", "2099-11-08T13:02:56.123456Z"),
        ("2099-11-08 13:02:56.1+00", "2099-11-08T13:02:56.1Z"),
        ("2099-11-08 13:02:56.000010+00", "2099-11-08T13:02:56.00001Z"),
        ("2099-11-08 13:02:56+00", "2099-11-08T13:02:56Z"),
    ];

    for (index, (archived_at, expected)) in cases.into_iter().enumerate() {
        let created = create(&served, &with_text(&format!("sample {index}"))).await.body;
        let public_id = created["public_id"].as_str().unwrap();
        let update = "UPDATE samples SET archived_at = $1::text::timestamptz \
                      WHERE public_id = $2::text::uuidv7";
        let updated = look.execute(update, &[&archived_at, &public_id]).await.unwrap();
        assert_eq!(updated, 1);

        let got = get(&served, &format!("/samples/{public_id}")).await;
        let expected = (
            axum::http::StatusCode::OK,
            with_key(&created, "archived_at", serde_json::json!(expected)),
        );
        assert_eq!((got.status, got.body), expected, "{archived_at}");
    }
}

#[tokio::test]
async fn a_secret_that_doesnt_open_is_the_servers_failure() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut grpc = crate::proto::samples_service_client::SamplesServiceClient::connect(
        served.grpc_url.clone(),
    )
    .await
    .unwrap();
    let created = create(&served, &taken()).await.body;
    let public_id = created["public_id"].as_str().unwrap();
    let flip = "UPDATE samples
                  SET secret = set_byte(secret::bytea, 20, get_byte(secret::bytea, 20) # 1)";
    served.look().await.unwrap().batch_execute(flip).await.unwrap();

    let got = get(&served, &format!("/samples/{public_id}")).await;
    assert_eq!(
        (got.status, got.body),
        (axum::http::StatusCode::INTERNAL_SERVER_ERROR, message("internal error"))
    );
    let request = crate::proto::GetSampleRequest { public_id: public_id.to_owned() };
    let status = grpc.get_sample(request).await.unwrap_err();
    assert_eq!((status.code(), status.message()), (tonic::Code::Internal, "internal error"));
}

#[tokio::test]
async fn a_sample_made_over_either_transport_reads_back_over_the_other() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut grpc = crate::proto::samples_service_client::SamplesServiceClient::connect(
        served.grpc_url.clone(),
    )
    .await
    .unwrap();
    let look = served.look().await.unwrap();

    let over_rest = create(&served, &taken()).await.body;
    let public_id = over_rest["public_id"].as_str().unwrap().to_owned();
    let request = crate::proto::GetSampleRequest { public_id };
    let read_over_grpc = grpc.get_sample(request).await.unwrap().into_inner().sample.unwrap();

    let request = crate::proto::CreateSampleRequest {
        non_empty_text: "b".to_owned(),
        non_empty_bytea: vec![0, 255],
        positive_smallint: 1,
        positive_integer: 2,
        positive_bigint: 3,
        non_negative_smallint: 4,
        non_negative_integer: 5,
        non_negative_bigint: 6,
        tautology: true,
        uuidv7: V7.to_owned(),
        secret: "São Paulo".to_owned(),
        note: None,
    };
    let over_grpc = grpc.create_sample(request).await.unwrap().into_inner().sample.unwrap();
    let read_over_rest = get(&served, &format!("/samples/{}", over_grpc.public_id)).await;

    let [first, second] = stored(&look).await.unwrap().try_into().unwrap();
    assert_eq!(over_rest, first);
    assert_eq!(
        (read_over_rest.status, read_over_rest.body),
        (axum::http::StatusCode::OK, second.clone())
    );
    assert_eq!(grpc_as_json(&read_over_grpc), first);
    assert_eq!(grpc_as_json(&over_grpc), second);
    assert_eq!(second["non_empty_bytea"], "AP8=");
    assert_eq!(
        (&first["secret"], &second["secret"]),
        (&serde_json::json!(SECRET), &serde_json::json!("São Paulo"))
    );
    assert_eq!(
        (&first["note"], &second["note"]),
        (&serde_json::json!(NOTE), &serde_json::Value::Null)
    );

    let request = || crate::proto::ArchiveSampleRequest { public_id: over_grpc.public_id.clone() };
    grpc.archive_sample(request()).await.unwrap();
    let refused = grpc.archive_sample(request()).await.unwrap_err();
    let over_rest = archive(&served, &over_grpc.public_id).await;
    assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
    assert_eq!(
        (over_rest.status, over_rest.body),
        (axum::http::StatusCode::CONFLICT, message(refused.message()))
    );
}

fn grpc_as_json(sample: &crate::proto::Sample) -> serde_json::Value {
    let time = |at: Option<prost_types::Timestamp>| {
        at.map(|at| {
            let microseconds = i128::from(at.seconds) * 1_000_000 + i128::from(at.nanos / 1_000);
            let at = time::OffsetDateTime::from_unix_timestamp_nanos(microseconds * 1_000).unwrap();
            at.format(&time::format_description::well_known::Rfc3339).unwrap()
        })
    };
    let archived_at = match sample.archival {
        Some(crate::proto::sample::Archival::Active(())) => None,
        Some(crate::proto::sample::Archival::Archived(at)) => Some(at),
        None => panic!("sample archival unset: {sample:?}"),
    };
    serde_json::json!({
        "public_id": sample.public_id,
        "non_empty_text": sample.non_empty_text,
        "non_empty_bytea":
            base64::engine::general_purpose::STANDARD.encode(&sample.non_empty_bytea),
        "positive_smallint": sample.positive_smallint,
        "positive_integer": sample.positive_integer,
        "positive_bigint": sample.positive_bigint.to_string(),
        "non_negative_smallint": sample.non_negative_smallint,
        "non_negative_integer": sample.non_negative_integer,
        "non_negative_bigint": sample.non_negative_bigint.to_string(),
        "tautology": sample.tautology,
        "uuidv7": sample.uuidv7,
        "created_at": time(sample.created_at),
        "archived_at": time(archived_at),
        "secret": sample.secret,
        "note": sample.note,
    })
}

const STORE_TAKES: &str = "SELECT jsonb_build_object(
        'non_empty_text', $1::text::non_empty_text::text,
        'non_empty_bytea', encode($2::bytea::non_empty_bytea::bytea, 'base64'),
        'positive_smallint', $3::integer::smallint::positive_smallint::smallint,
        'positive_integer', $4::integer::positive_integer::integer,
        'positive_bigint', $5::bigint::positive_bigint::bigint::text,
        'non_negative_smallint', $6::integer::smallint::non_negative_smallint::smallint,
        'non_negative_integer', $7::integer::non_negative_integer::integer,
        'non_negative_bigint', $8::bigint::non_negative_bigint::bigint::text,
        'tautology', $9::boolean::tautology::boolean,
        'uuidv7', $10::text::uuid::uuidv7::text,
        'secret', $11::text::non_empty_text::text,
        'note', $12::text::non_empty_text::text
    )::text";

#[derive(Debug, Clone, Copy)]
enum Draw {
    Taken,
    Any,
}

#[derive(Debug, Clone)]
enum Bytea {
    Base64(Vec<u8>),
    Unpadded(Vec<u8>),
    UrlSafe(Vec<u8>),
    Other(&'static str),
}

const URL_SAFE_DIGITS_FIRST: [u8; 3] = [0xfb, 0xff, 0xbf];

impl Bytea {
    fn wire(&self) -> serde_json::Value {
        let text = match self {
            Self::Base64(bytes) => base64::engine::general_purpose::STANDARD.encode(bytes),
            Self::Unpadded(bytes) => {
                assert_ne!(bytes.len() % 3, 0, "{bytes:?}");
                base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes)
            },
            Self::UrlSafe(bytes) => {
                let marked = [&URL_SAFE_DIGITS_FIRST[..], bytes].concat();
                let text = base64::engine::general_purpose::URL_SAFE.encode(marked);
                assert!(text.starts_with("-_-_"), "{text}");
                text
            },
            Self::Other(text) => (*text).to_owned(),
        };
        serde_json::json!(text)
    }

    fn decoded(&self) -> Option<Vec<u8>> {
        match self {
            Self::Base64(bytes) => Some(bytes.clone()),
            Self::Unpadded(_) | Self::UrlSafe(_) | Self::Other(_) => None,
        }
    }
}

fn bytea(draw: Draw) -> proptest::strategy::BoxedStrategy<Bytea> {
    let bytes = |lengths: std::ops::Range<usize>| {
        proptest::collection::vec(proptest::arbitrary::any::<u8>(), lengths)
    };
    let taken = bytes(1..4).prop_map(Bytea::Base64);
    match draw {
        Draw::Taken => taken.boxed(),
        Draw::Any => {
            let unpadded = (
                bytes(0..3),
                proptest::prop_oneof![
                    proptest::strategy::Just(1_usize),
                    proptest::strategy::Just(2)
                ],
            )
                .prop_map(|(bytes, more)| [bytes.repeat(3), vec![0; more]].concat());
            proptest::prop_oneof![
                12 => taken,
                1 => proptest::strategy::Just(Bytea::Base64(Vec::new())),
                1 => unpadded.prop_map(Bytea::Unpadded),
                1 => bytes(0..4).prop_map(Bytea::UrlSafe),
                1 => proptest::sample::select(vec!["not base64", "AA=", "A", "AA AA", "AA==AA=="])
                    .prop_map(Bytea::Other),
            ]
            .boxed()
        },
    }
}

#[derive(Debug, Clone)]
enum Number {
    Integer(i64),
    Other(serde_json::Value),
}

impl Number {
    fn wire(&self) -> serde_json::Value {
        match self {
            Self::Integer(value) => serde_json::json!(value),
            Self::Other(value) => value.clone(),
        }
    }

    fn decoded(&self) -> Option<i32> {
        match self {
            Self::Integer(value) => i32::try_from(*value).ok(),
            Self::Other(_) => None,
        }
    }
}

fn number(draw: Draw, least: i64, most: i64) -> proptest::strategy::BoxedStrategy<Number> {
    assert!(least <= most, "{least} > {most}");
    let taken = (least..=most).prop_map(Number::Integer);
    match draw {
        Draw::Taken => taken.boxed(),
        Draw::Any => {
            let (smallint_min, smallint_max) = (i64::from(i16::MIN), i64::from(i16::MAX));
            let (integer_min, integer_max) = (i64::from(i32::MIN), i64::from(i32::MAX));
            proptest::prop_oneof![
                12 => taken,
                2 => proptest::sample::select(vec![
                    least - 1,
                    smallint_min - 1,
                    smallint_max + 1,
                    integer_min - 1,
                    integer_max + 1,
                    i64::MIN,
                    i64::MAX,
                ])
                .prop_map(Number::Integer),
                1 => proptest::arbitrary::any::<i32>()
                    .prop_map(|value| Number::Integer(value.into())),
                1 => proptest::sample::select(vec![
                    serde_json::json!(1.5),
                    serde_json::json!("1"),
                    serde_json::Value::Null,
                ])
                .prop_map(Number::Other),
            ]
            .boxed()
        },
    }
}

#[derive(Debug, Clone)]
enum Bigint {
    Decimal(i64, usize),
    JsonNumber(i64),
    Other(&'static str),
}

impl Bigint {
    fn wire(&self) -> serde_json::Value {
        match self {
            Self::Decimal(value, zeros) => {
                let sign = if *value < 0 { "-" } else { "" };
                let zeros = "0".repeat(*zeros);
                serde_json::json!(format!("{sign}{zeros}{}", value.unsigned_abs()))
            },
            Self::JsonNumber(value) => serde_json::json!(value),
            Self::Other(text) => serde_json::json!(text),
        }
    }

    const fn decoded(&self) -> Option<i64> {
        match self {
            Self::Decimal(value, _) => Some(*value),
            Self::JsonNumber(_) | Self::Other(_) => None,
        }
    }
}

fn bigint(draw: Draw, least: i64) -> proptest::strategy::BoxedStrategy<Bigint> {
    assert!(least > i64::MIN, "{least}");
    let zeros = proptest::prop_oneof![8 => proptest::strategy::Just(0_usize), 1 => 1_usize..3];
    match draw {
        Draw::Taken => (least..=i64::MAX, zeros)
            .prop_map(|(value, zeros)| Bigint::Decimal(value, zeros))
            .boxed(),
        Draw::Any => {
            let values = proptest::prop_oneof![
                8 => least..=i64::MAX,
                1 => proptest::strategy::Just(least - 1),
                1 => i64::MIN..least,
            ];
            proptest::prop_oneof![
                12 => (values, zeros).prop_map(|(value, zeros)| Bigint::Decimal(value, zeros)),
                1 => proptest::arbitrary::any::<i64>().prop_map(Bigint::JsonNumber),
                1 => proptest::sample::select(vec![
                    "",
                    " 1",
                    "1 ",
                    "1.0",
                    "1e3",
                    "0x1",
                    "1_000",
                    "\u{ff11}",
                    "9223372036854775808",
                    "-9223372036854775809",
                ])
                .prop_map(Bigint::Other),
            ]
            .boxed()
        },
    }
}

fn text(draw: Draw) -> proptest::strategy::BoxedStrategy<String> {
    match draw {
        Draw::Taken => crate::serve::samples_strategies::taken_text().boxed(),
        Draw::Any => crate::serve::samples_strategies::text().boxed(),
    }
}

fn uuid(draw: Draw) -> proptest::strategy::BoxedStrategy<String> {
    let v7 = crate::serve::samples_strategies::v7();
    match draw {
        Draw::Taken => (v7, crate::serve::samples_strategies::taken_form())
            .prop_map(|(uuid, form)| form.format(uuid))
            .boxed(),
        Draw::Any => proptest::prop_oneof![
            8 => (v7, crate::serve::samples_strategies::form())
                .prop_map(|(uuid, form)| form.format(uuid)),
            1 => proptest::arbitrary::any::<u128>()
                .prop_map(|bits| uuid::Uuid::from_u128(bits).to_string()),
            1 => proptest::sample::select(vec![String::new(), "not a uuid".to_owned()]),
        ]
        .boxed(),
    }
}

#[derive(Debug, Clone)]
enum Note {
    LeftOut,
    Null,
    Text(String),
}

#[derive(Debug, Clone)]
struct Body {
    non_empty_text: String,
    non_empty_bytea: Bytea,
    positive_smallint: Number,
    positive_integer: Number,
    positive_bigint: Bigint,
    non_negative_smallint: Number,
    non_negative_integer: Number,
    non_negative_bigint: Bigint,
    tautology: bool,
    uuidv7: String,
    secret: String,
    note: Note,
}

impl Body {
    fn wire(&self) -> serde_json::Value {
        let mut body = serde_json::json!({
            "non_empty_text": self.non_empty_text,
            "non_empty_bytea": self.non_empty_bytea.wire(),
            "positive_smallint": self.positive_smallint.wire(),
            "positive_integer": self.positive_integer.wire(),
            "positive_bigint": self.positive_bigint.wire(),
            "non_negative_smallint": self.non_negative_smallint.wire(),
            "non_negative_integer": self.non_negative_integer.wire(),
            "non_negative_bigint": self.non_negative_bigint.wire(),
            "tautology": self.tautology,
            "uuidv7": self.uuidv7,
            "secret": self.secret,
        });
        match &self.note {
            Note::LeftOut => {},
            Note::Null => body["note"] = serde_json::Value::Null,
            Note::Text(text) => body["note"] = serde_json::json!(text),
        }
        body
    }
}

fn body(draw: Draw) -> impl proptest::strategy::Strategy<Value = Body> {
    let (smallint_max, integer_max) = (i64::from(i16::MAX), i64::from(i32::MAX));
    let tautology = match draw {
        Draw::Taken => proptest::strategy::Just(true).boxed(),
        Draw::Any => proptest::prop_oneof![
            9 => proptest::strategy::Just(true),
            1 => proptest::strategy::Just(false),
        ]
        .boxed(),
    };
    let note = proptest::prop_oneof![
        1 => proptest::strategy::Just(Note::LeftOut),
        1 => proptest::strategy::Just(Note::Null),
        4 => text(draw).prop_map(Note::Text),
    ];
    let first = (
        text(draw),
        bytea(draw),
        number(draw, 1, smallint_max),
        number(draw, 1, integer_max),
        bigint(draw, 1),
    );
    let second =
        (number(draw, 0, smallint_max), number(draw, 0, integer_max), bigint(draw, 0), tautology);
    let third = (uuid(draw), text(draw), note);
    (first, second, third).prop_map(|(first, second, third)| Body {
        non_empty_text: first.0,
        non_empty_bytea: first.1,
        positive_smallint: first.2,
        positive_integer: first.3,
        positive_bigint: first.4,
        non_negative_smallint: second.0,
        non_negative_integer: second.1,
        non_negative_bigint: second.2,
        tautology: second.3,
        uuidv7: third.0,
        secret: third.1,
        note: third.2,
    })
}

fn bodies() -> impl proptest::strategy::Strategy<Value = (Draw, Body)> {
    proptest::prop_oneof![
        body(Draw::Taken).prop_map(|body| (Draw::Taken, body)),
        body(Draw::Any).prop_map(|body| (Draw::Any, body)),
    ]
}

#[test]
fn takes_a_body_exactly_when_its_wire_forms_read_and_postgres_takes_its_values() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let served = runtime.block_on(crate::testing::Served::start()).unwrap();
    let look = runtime.block_on(served.look()).unwrap();
    let isolation = "SET default_transaction_isolation = 'read committed'";
    runtime.block_on(look.batch_execute(isolation)).unwrap();

    let config = proptest::test_runner::Config {
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
    let cases = std::cell::Cell::new(0_u32);
    runner
        .run(&bodies(), |(draw, mut body)| {
            cases.set(cases.get() + 1);
            if !body.secret.is_empty() {
                body.secret = format!("{} #{}", body.secret, cases.get());
            }
            let fail = |error: &dyn std::error::Error| {
                proptest::test_runner::TestCaseError::fail(error.to_string())
            };
            let read = (
                body.non_empty_bytea.decoded(),
                (body.positive_smallint.decoded(), body.positive_integer.decoded()),
                body.positive_bigint.decoded(),
                (body.non_negative_smallint.decoded(), body.non_negative_integer.decoded()),
                body.non_negative_bigint.decoded(),
            );
            let expected = if let (
                Some(bytea),
                (Some(positive_smallint), Some(positive_integer)),
                Some(positive_bigint),
                (Some(non_negative_smallint), Some(non_negative_integer)),
                Some(non_negative_bigint),
            ) = read
            {
                let note = match &body.note {
                    Note::LeftOut | Note::Null => None,
                    Note::Text(text) => Some(text.as_str()),
                };
                let row = runtime.block_on(look.query_one(
                    STORE_TAKES,
                    &[
                        &body.non_empty_text,
                        &bytea,
                        &positive_smallint,
                        &positive_integer,
                        &positive_bigint,
                        &non_negative_smallint,
                        &non_negative_integer,
                        &non_negative_bigint,
                        &body.tautology,
                        &body.uuidv7,
                        &body.secret,
                        &note,
                    ],
                ));
                match row {
                    Ok(row) => {
                        let values: &str = row.try_get(0).map_err(|error| fail(&error))?;
                        Some(serde_json::from_str::<serde_json::Value>(values).unwrap())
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
                }
            } else {
                seen.borrow_mut().insert("refused on the wire");
                None
            };
            if let Draw::Taken = draw {
                proptest::prop_assert!(expected.is_some(), "a body drawn taken: {:?}", body);
            }
            let before = runtime.block_on(stored(&look)).map_err(|error| fail(&error))?;

            let answer = runtime.block_on(create(&served, &body.wire()));

            let after = runtime.block_on(stored(&look)).map_err(|error| fail(&error))?;
            if let Some(expected) = expected {
                seen.borrow_mut().insert("created");
                proptest::prop_assert_eq!(answer.status, axum::http::StatusCode::CREATED);
                proptest::prop_assert_eq!(after.len(), before.len() + 1);
                proptest::prop_assert_eq!(&after[..before.len()], before.as_slice());
                proptest::prop_assert_eq!(after.last(), Some(&answer.body));
                let public_id = answer.body["public_id"].as_str().unwrap();
                let location = format!("/samples/{public_id}");
                proptest::prop_assert_eq!(answer.location.as_deref(), Some(location.as_str()));
                proptest::prop_assert!(answer.body["created_at"].is_string(), "{}", answer.body);
                proptest::prop_assert!(answer.body["archived_at"].is_null(), "{}", answer.body);
                let mut values = answer.body.clone();
                let fields = values.as_object_mut().unwrap();
                for stamped in ["public_id", "created_at", "archived_at"] {
                    fields.remove(stamped);
                }
                proptest::prop_assert_eq!(&values, &expected);
            } else {
                seen.borrow_mut().insert("refused");
                proptest::prop_assert_eq!(
                    answer.status,
                    axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                    "{} {:?}",
                    answer.body,
                    body
                );
                proptest::prop_assert!(answer.body["message"].is_string(), "{}", answer.body);
                proptest::prop_assert_eq!(&after, &before);
            }
            Ok(())
        })
        .unwrap();

    let kinds = ["created", "refused", "refused on the wire"];
    assert_eq!(seen.into_inner(), kinds.into_iter().collect());
}

fn path_segment(text: &str) -> String {
    let segment: String = text
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || byte == b'-' {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect();
    assert!(segment.is_ascii(), "{segment}");
    segment
}

#[test]
fn get_finds_a_public_id_in_each_form_exactly_where_postgres_does() {
    const SAMPLES: usize = 3;
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let served = runtime.block_on(crate::testing::Served::start()).unwrap();
    let look = runtime.block_on(served.look()).unwrap();
    let isolation = "SET default_transaction_isolation = 'read committed'";
    runtime.block_on(look.batch_execute(isolation)).unwrap();
    let created: Vec<serde_json::Value> = (0..SAMPLES)
        .map(|sample| {
            runtime.block_on(create(&served, &with_text(&format!("sample {sample}")))).body
        })
        .collect();

    let config = proptest::test_runner::Config {
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
    let no_uuids =
        vec!["nope", "0190a1b2-c3d4-7e5f-8a6b-7c8d9e0f1a2", "0190a1b2 c3d4 7e5f 8a6b 7c8d9e0f1a2b"];
    let sent = crate::serve::samples_strategies::sent(SAMPLES, no_uuids);
    runner
        .run(&sent, |sent| {
            let text = match &sent {
                crate::serve::samples_strategies::Sent::Created(sample, form) => {
                    let public_id = created[*sample]["public_id"].as_str().unwrap();
                    form.format(uuid::Uuid::try_parse(public_id).unwrap())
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
                        Err("public_id is not a uuid")
                    },
                    Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION) => {
                        Err("public_id is not a version 7 uuid")
                    },
                    _ => return Err(fail(&error)),
                },
            };

            let found =
                runtime.block_on(get(&served, &format!("/samples/{}", path_segment(&text))));

            match read {
                Ok(printed) => {
                    let sample = created.iter().find(|sample| sample["public_id"] == *printed);
                    if let Some(sample) = sample {
                        seen.borrow_mut().insert("found");
                        proptest::prop_assert_eq!(found.status, axum::http::StatusCode::OK);
                        proptest::prop_assert_eq!(&found.body, sample, "{:?}", sent);
                    } else {
                        seen.borrow_mut().insert("not found");
                        let not_found = message("no sample has that public_id");
                        proptest::prop_assert_eq!(found.status, axum::http::StatusCode::NOT_FOUND);
                        proptest::prop_assert_eq!(&found.body, &not_found, "{:?}", sent);
                    }
                },
                Err(refusal) => {
                    seen.borrow_mut().insert(refusal);
                    proptest::prop_assert_eq!(
                        (found.status, &found.body),
                        (axum::http::StatusCode::UNPROCESSABLE_ENTITY, &message(refusal)),
                        "{:?}",
                        sent
                    );
                },
            }
            Ok(())
        })
        .unwrap();

    let kinds =
        ["found", "not found", "public_id is not a uuid", "public_id is not a version 7 uuid"];
    assert_eq!(seen.into_inner(), kinds.into_iter().collect());
}
