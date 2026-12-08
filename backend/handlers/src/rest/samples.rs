use base64::Engine as _;

const TRANSACTIONS_MAX: database::Budget = database::Budget::of(1);

pub(super) fn routes() -> crate::rest::budgeted::BudgetedRouter<crate::state::AppState> {
    crate::rest::budgeted::BudgetedRouter::new(
        TRANSACTIONS_MAX,
        axum::Router::new()
            .route("/samples", axum::routing::post(create).get(list))
            .route("/samples/{public_id}", axum::routing::get(get_sample))
            .route("/samples/{public_id}/archive", axum::routing::post(archive)),
    )
}

impl From<crate::failure::SampleRefusal> for crate::rest::Refusal {
    fn from(refusal: crate::failure::SampleRefusal) -> Self {
        let status = match refusal {
            crate::failure::SampleRefusal::NotFound => axum::http::StatusCode::NOT_FOUND,
            crate::failure::SampleRefusal::ArchivedAlready
            | crate::failure::SampleRefusal::SecretTaken => axum::http::StatusCode::CONFLICT,
        };
        Self::new(status, refusal.message())
    }
}

fn failure_refusal(error: &features::samples::Error) -> crate::rest::Refusal {
    match crate::failure::SampleFailure::classify(error) {
        crate::failure::SampleFailure::Database(error) => crate::rest::database_refusal(error),
        crate::failure::SampleFailure::Internal => {
            tracing::error!(%error, "a sample failed");
            crate::rest::Refusal::internal()
        },
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    non_empty_text: String,
    non_empty_bytea: Base64,
    positive_smallint: i32,
    positive_integer: i32,
    positive_bigint: Bigint,
    non_negative_smallint: i32,
    non_negative_integer: i32,
    non_negative_bigint: Bigint,
    tautology: bool,
    uuidv7: String,
    secret: String,
    note: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(transparent)]
struct Base64(String);

impl crate::parse::FromWire<Base64> for database::types::NonEmptyBytea {
    fn from_wire(wire: Base64) -> Result<Self, String> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(wire.0)
            .map_err(|_| "is not base64".to_owned())?;
        Self::from_wire(bytes)
    }
}

#[derive(serde::Deserialize)]
#[serde(transparent)]
struct Bigint(String);

impl crate::parse::FromWire<Bigint> for database::types::PositiveBigint {
    fn from_wire(wire: Bigint) -> Result<Self, String> {
        let value = wire.0.parse::<i64>().map_err(|_| "is not a bigint".to_owned())?;
        Self::from_wire(value)
    }
}

impl crate::parse::FromWire<Bigint> for database::types::NonNegativeBigint {
    fn from_wire(wire: Bigint) -> Result<Self, String> {
        let value = wire.0.parse::<i64>().map_err(|_| "is not a bigint".to_owned())?;
        Self::from_wire(value)
    }
}

async fn create(
    axum::extract::State(state): axum::extract::State<crate::state::AppState>,
    body: Result<axum::Json<CreateBody>, axum::extract::rejection::JsonRejection>,
) -> Result<
    (axum::http::StatusCode, [(axum::http::header::HeaderName, String); 1], axum::Json<SampleBody>),
    crate::rest::Refusal,
> {
    let axum::Json(CreateBody {
        non_empty_text,
        non_empty_bytea,
        positive_smallint,
        positive_integer,
        positive_bigint,
        non_negative_smallint,
        non_negative_integer,
        non_negative_bigint,
        tautology,
        uuidv7,
        secret,
        note,
    }) = body?;
    let sample = database::queries::samples::NewSample {
        non_empty_text: crate::parse::parse!(non_empty_text)?,
        non_empty_bytea: crate::parse::parse!(non_empty_bytea)?,
        positive_smallint: crate::parse::parse!(positive_smallint)?,
        positive_integer: crate::parse::parse!(positive_integer)?,
        positive_bigint: crate::parse::parse!(positive_bigint)?,
        non_negative_smallint: crate::parse::parse!(non_negative_smallint)?,
        non_negative_integer: crate::parse::parse!(non_negative_integer)?,
        non_negative_bigint: crate::parse::parse!(non_negative_bigint)?,
        tautology: crate::parse::parse!(tautology)?,
        uuidv7: crate::parse::parse!(uuidv7)?,
    };
    let secret = crate::parse::parse!(secret)?;
    let note = crate::parse::parse!(note)?;

    let (cipher, indexes) = (state.cipher.as_ref(), state.indexes.as_ref());
    match features::samples::create(&state.database, cipher, indexes, sample, secret, note).await {
        Ok(features::samples::CreateOutcome::Created(sample)) => {
            let location = format!("/samples/{}", uuid_text(sample.public_id));
            Ok((
                axum::http::StatusCode::CREATED,
                [(axum::http::header::LOCATION, location)],
                axum::Json(sample_body(sample.into())?),
            ))
        },
        Ok(features::samples::CreateOutcome::SecretTaken) => {
            Err(crate::failure::SampleRefusal::SecretTaken.into())
        },
        Err(error) => Err(failure_refusal(&error)),
    }
}

async fn get_sample(
    axum::extract::State(state): axum::extract::State<crate::state::AppState>,
    path: Result<axum::extract::Path<String>, axum::extract::rejection::PathRejection>,
) -> Result<axum::Json<SampleBody>, crate::rest::Refusal> {
    let axum::extract::Path(public_id) = path?;
    let public_id = crate::parse::parse!(public_id)?;

    let (cipher, indexes) = (state.cipher.as_ref(), state.indexes.as_ref());
    match features::samples::get(&state.database, cipher, indexes, public_id).await {
        Ok(features::samples::FindOutcome::Found(sample)) => {
            assert_eq!(sample.public_id, public_id);
            Ok(axum::Json(sample_body(sample)?))
        },
        Ok(features::samples::FindOutcome::NotFound) => {
            Err(crate::failure::SampleRefusal::NotFound.into())
        },
        Err(error) => Err(failure_refusal(&error)),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    page_size: Option<u32>,
    after: Option<String>,
}

async fn list(
    axum::extract::State(state): axum::extract::State<crate::state::AppState>,
    query: Result<axum::extract::Query<ListQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<axum::Json<PageBody>, crate::rest::Refusal> {
    let axum::extract::Query(ListQuery { page_size, after }) = query?;
    let page_size: Option<features::samples::PageSize> = crate::parse::parse!(page_size)?;
    let page_size = page_size.unwrap_or(features::samples::PageSize::MAX);
    let after = crate::parse::parse!(after)?;

    let (cipher, indexes) = (state.cipher.as_ref(), state.indexes.as_ref());
    match features::samples::list(&state.database, cipher, indexes, after, page_size).await {
        Ok(page) => {
            let next_after = page.more_after().map(|last| uuid_text(last.public_id));
            let samples = page.into_rows().into_iter().map(sample_body);
            Ok(axum::Json(PageBody { samples: samples.collect::<Result<_, _>>()?, next_after }))
        },
        Err(error) => Err(failure_refusal(&error)),
    }
}

async fn archive(
    axum::extract::State(state): axum::extract::State<crate::state::AppState>,
    path: Result<axum::extract::Path<String>, axum::extract::rejection::PathRejection>,
) -> Result<axum::Json<SampleBody>, crate::rest::Refusal> {
    let axum::extract::Path(public_id) = path?;
    let public_id = crate::parse::parse!(public_id)?;

    let (cipher, indexes) = (state.cipher.as_ref(), state.indexes.as_ref());
    match features::samples::archive(&state.database, cipher, indexes, public_id).await {
        Ok(features::samples::ArchiveOutcome::Archived(sample)) => {
            Ok(axum::Json(sample_body(sample.into())?))
        },
        Ok(features::samples::ArchiveOutcome::NotFound) => {
            Err(crate::failure::SampleRefusal::NotFound.into())
        },
        Ok(features::samples::ArchiveOutcome::AlreadyArchived) => {
            Err(crate::failure::SampleRefusal::ArchivedAlready.into())
        },
        Err(error) => Err(failure_refusal(&error)),
    }
}

#[derive(serde::Serialize)]
struct SampleBody {
    public_id: String,
    non_empty_text: String,
    non_empty_bytea: String,
    positive_smallint: i16,
    positive_integer: i32,
    positive_bigint: String,
    non_negative_smallint: i16,
    non_negative_integer: i32,
    non_negative_bigint: String,
    tautology: bool,
    uuidv7: String,
    created_at: String,
    archived_at: Option<String>,
    secret: String,
    note: Option<String>,
}

#[derive(serde::Serialize)]
struct PageBody {
    samples: Vec<SampleBody>,
    next_after: Option<String>,
}

fn uuid_text(uuid: database::types::Uuidv7) -> String {
    uuid.hyphenated().to_string()
}

fn timestamp(at: time::OffsetDateTime) -> Result<String, crate::rest::Refusal> {
    let text = at
        .checked_to_offset(time::UtcOffset::UTC)
        .map(|utc| utc.format(&time::format_description::well_known::Rfc3339));
    match text {
        Some(Ok(text)) => Ok(text),
        Some(Err(error)) => {
            tracing::error!(%at, %error, "a time that RFC 3339 can't write");
            Err(crate::rest::Refusal::internal())
        },
        None => {
            tracing::error!(%at, "a time that UTC can't hold");
            Err(crate::rest::Refusal::internal())
        },
    }
}

fn sample_body(sample: features::samples::Sample) -> Result<SampleBody, crate::rest::Refusal> {
    let features::samples::Sample {
        public_id,
        created_at,
        archived_at,
        secret,
        note,
        values:
            database::queries::samples::NewSample {
                non_empty_text,
                non_empty_bytea,
                positive_smallint,
                positive_integer,
                positive_bigint,
                non_negative_smallint,
                non_negative_integer,
                non_negative_bigint,
                tautology,
                uuidv7,
            },
    } = sample;

    Ok(SampleBody {
        public_id: uuid_text(public_id),
        non_empty_text: non_empty_text.into_string(),
        non_empty_bytea: base64::engine::general_purpose::STANDARD
            .encode(non_empty_bytea.into_vec()),
        positive_smallint: *positive_smallint,
        positive_integer: *positive_integer,
        positive_bigint: positive_bigint.to_string(),
        non_negative_smallint: *non_negative_smallint,
        non_negative_integer: *non_negative_integer,
        non_negative_bigint: non_negative_bigint.to_string(),
        tautology: *tautology,
        uuidv7: uuid_text(uuidv7),
        created_at: timestamp(created_at)?,
        archived_at: archived_at.map(timestamp).transpose()?,
        secret: secret.into_string(),
        note: note.map(database::types::NonEmptyText::into_string),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_timestamp_formats_year_zero_and_refuses_earlier_years() {
        let year_zero = time::Date::from_calendar_date(0, time::Month::December, 31)
            .unwrap()
            .with_hms(23, 59, 59)
            .unwrap()
            .assume_utc();
        assert_eq!(
            crate::rest::samples::timestamp(year_zero).ok(),
            Some("0000-12-31T23:59:59Z".to_owned())
        );
        let before_zero = time::Date::from_calendar_date(-1, time::Month::December, 31)
            .unwrap()
            .with_hms(23, 59, 59)
            .unwrap()
            .assume_utc();
        assert!(crate::rest::samples::timestamp(before_zero).is_err());
    }
}
