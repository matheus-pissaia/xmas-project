use crate::Run as _;
use diesel::expression::SelectableHelper as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;

pub type SecretClass = seal::Sensitive;

pub type NoteClass = seal::Regular;

pub type SecretBlindIndex = blind_index::SampleSecretLowerBlindIndex;

#[derive(
    Debug, Clone, PartialEq, diesel::deserialize::Queryable, diesel::expression::Selectable,
)]
#[diesel(table_name = crate::schema::samples, check_for_backend(diesel::pg::Pg))]
pub struct NewSample {
    pub non_empty_text: crate::types::NonEmptyText,
    pub non_empty_bytea: crate::types::NonEmptyBytea,
    pub positive_smallint: crate::types::PositiveSmallint,
    pub positive_integer: crate::types::PositiveInteger,
    pub positive_bigint: crate::types::PositiveBigint,
    pub non_negative_smallint: crate::types::NonNegativeSmallint,
    pub non_negative_integer: crate::types::NonNegativeInteger,
    pub non_negative_bigint: crate::types::NonNegativeBigint,
    pub tautology: crate::types::Tautology,
    pub uuidv7: crate::types::Uuidv7,
}

#[derive(
    Debug, Clone, PartialEq, diesel::deserialize::Queryable, diesel::expression::Selectable,
)]
#[diesel(table_name = crate::schema::samples, check_for_backend(diesel::pg::Pg))]
pub struct Sample {
    pub public_id: crate::types::Uuidv7,
    pub created_at: time::OffsetDateTime,
    pub archived_at: Option<time::OffsetDateTime>,
    pub secret: crate::types::SealedBytea<SecretClass>,
    pub secret_blind_index: crate::types::BlindIndex<SecretBlindIndex>,
    pub note: Option<crate::types::SealedBytea<NoteClass>>,
    #[diesel(embed)]
    pub values: NewSample,
}

pub struct SealedSecret {
    secret: crate::types::SealedBytea<SecretClass>,
    secret_blind_index: crate::types::BlindIndex<SecretBlindIndex>,
    tag: SecretBlindIndex,
}

impl SealedSecret {
    pub fn seal(
        cipher: &impl seal::Seal,
        indexes: &blind_index::Indexes,
        secret: &crate::types::NonEmptyText,
    ) -> Result<Self, seal::SealError> {
        let sealed: seal::Ciphertext<SecretClass> = cipher.seal(&**secret)?;
        let tag = SecretBlindIndex::generate(indexes, secret);
        Ok(Self {
            secret: crate::types::SealedBytea::from(&sealed),
            secret_blind_index: crate::types::BlindIndex::from(&tag),
            tag,
        })
    }

    #[must_use]
    pub const fn blind_index(&self) -> &SecretBlindIndex {
        &self.tag
    }
}

pub async fn create(
    connection: &mut crate::WriteConnection<'_>,
    sample: &NewSample,
    secret: &SealedSecret,
    note: Option<&seal::Ciphertext<NoteClass>>,
) -> Result<Sample, crate::Error> {
    let now = connection.now();
    let public_id = crate::types::Uuidv7::new(now);
    let note = note.map(crate::types::SealedBytea::from);
    let insert = diesel::insert_into(crate::schema::samples::table).values((
        crate::schema::samples::public_id.eq(public_id),
        crate::schema::samples::created_at.eq(now),
        crate::schema::samples::archived_at.eq(None::<crate::TransactionAt>),
        crate::schema::samples::secret.eq(&secret.secret),
        crate::schema::samples::secret_blind_index.eq(&secret.secret_blind_index),
        crate::schema::samples::note.eq(&note),
        crate::schema::samples::non_empty_text.eq(&sample.non_empty_text),
        crate::schema::samples::non_empty_bytea.eq(&sample.non_empty_bytea),
        crate::schema::samples::positive_smallint.eq(sample.positive_smallint),
        crate::schema::samples::positive_integer.eq(sample.positive_integer),
        crate::schema::samples::positive_bigint.eq(sample.positive_bigint),
        crate::schema::samples::non_negative_smallint.eq(sample.non_negative_smallint),
        crate::schema::samples::non_negative_integer.eq(sample.non_negative_integer),
        crate::schema::samples::non_negative_bigint.eq(sample.non_negative_bigint),
        crate::schema::samples::tautology.eq(sample.tautology),
        crate::schema::samples::uuidv7.eq(sample.uuidv7),
    ));
    let stored: Sample = insert.returning(Sample::as_returning()).get_one(connection).await?;
    let written = Sample {
        public_id,
        created_at: now.get(),
        archived_at: None,
        secret: secret.secret.clone(),
        secret_blind_index: secret.secret_blind_index.clone(),
        note,
        values: sample.clone(),
    };
    assert_eq!(stored, written);
    Ok(stored)
}

pub async fn find_by_public_id(
    connection: &mut crate::ReadConnection<'_>,
    public_id: crate::types::Uuidv7,
) -> Result<Option<Sample>, crate::Error> {
    let find = crate::schema::samples::table
        .filter(crate::schema::samples::public_id.eq(public_id))
        .select(Sample::as_select());
    let found: Option<Sample> = find.load_at_most_one(connection).await?;
    if let Some(sample) = &found {
        assert_eq!(sample.public_id, public_id);
    }
    Ok(found)
}

pub async fn find_by_secret_blind_index(
    connection: &mut crate::ReadConnection<'_>,
    secret_blind_index: &SecretBlindIndex,
) -> Result<Option<Sample>, crate::Error> {
    let secret_blind_index = crate::types::BlindIndex::from(secret_blind_index);
    let find = crate::schema::samples::table
        .filter(crate::schema::samples::secret_blind_index.eq(&secret_blind_index));
    let found: Option<Sample> =
        find.select(Sample::as_select()).load_at_most_one(connection).await?;
    if let Some(sample) = &found {
        assert!(
            sample.secret_blind_index == secret_blind_index,
            "a found sample has the secret's blind index"
        );
    }
    Ok(found)
}

pub async fn exists_by_secret_blind_index(
    connection: &mut crate::ReadConnection<'_>,
    secret_blind_index: &SecretBlindIndex,
) -> Result<bool, crate::Error> {
    let secret_blind_index = crate::types::BlindIndex::from(secret_blind_index);
    let find = crate::schema::samples::table
        .filter(crate::schema::samples::secret_blind_index.eq(secret_blind_index));
    diesel::select(diesel::dsl::exists(find)).load_one(connection).await
}

#[derive(
    Debug, Clone, PartialEq, diesel::deserialize::Queryable, diesel::expression::Selectable,
)]
#[diesel(table_name = crate::schema::samples, check_for_backend(diesel::pg::Pg))]
pub struct Archived {
    pub public_id: crate::types::Uuidv7,
    pub archived_at: Option<time::OffsetDateTime>,
}

pub async fn find_archived_by_public_ids(
    connection: &mut crate::ReadConnection<'_>,
    public_ids: &[crate::types::Uuidv7],
) -> Result<Vec<Archived>, crate::Error> {
    let ids = public_ids.len();
    let count = u16::try_from(ids);
    let count = count.unwrap_or_else(|_| unreachable!("{ids} public ids, past what a read takes"));
    let find =
        crate::schema::samples::table.filter(crate::schema::samples::public_id.eq_any(public_ids));
    let found: Vec<Archived> =
        find.select(Archived::as_select()).load_at_most(connection, count).await?;
    for sample in &found {
        assert!(public_ids.contains(&sample.public_id), "{}", *sample.public_id);
    }
    Ok(found)
}

pub async fn list_after_public_id(
    connection: &mut crate::ReadConnection<'_>,
    after: Option<crate::types::Uuidv7>,
    size: std::num::NonZeroU16,
) -> Result<crate::Page<Sample>, crate::Error> {
    let mut list = crate::schema::samples::table
        .select(Sample::as_select())
        .order(crate::schema::samples::public_id)
        .into_boxed();
    if let Some(after) = after {
        list = list.filter(crate::schema::samples::public_id.gt(after));
    }
    let page: crate::Page<Sample> = list.load_page(connection, size).await?;
    let samples = page.rows();
    for pair in samples.windows(2) {
        assert!(
            pair[0].public_id < pair[1].public_id,
            "{} {}",
            *pair[0].public_id,
            *pair[1].public_id
        );
    }
    if let Some(after) = after {
        for sample in samples {
            assert!(sample.public_id > after, "{} after {}", *sample.public_id, *after);
        }
    }
    Ok(page)
}

fn unarchived() -> diesel::dsl::IsNull<crate::schema::samples::archived_at> {
    crate::schema::samples::archived_at.is_null()
}

type IsArchived = diesel::dsl::IsNotNull<crate::schema::samples::archived_at>;

fn archived() -> IsArchived {
    crate::schema::samples::archived_at.is_not_null()
}

#[derive(diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::samples, check_for_backend(diesel::pg::Pg))]
pub struct ArchiveTarget {
    pub id: crate::types::SampleId,
    #[diesel(select_expression = archived())]
    #[diesel(select_expression_type = IsArchived)]
    pub archived: bool,
}

pub async fn find_archive_target_by_public_id(
    connection: &mut crate::ReadConnection<'_>,
    public_id: crate::types::Uuidv7,
) -> Result<Option<ArchiveTarget>, crate::Error> {
    let find = crate::schema::samples::table
        .filter(crate::schema::samples::public_id.eq(public_id))
        .select(ArchiveTarget::as_select());
    find.load_at_most_one(connection).await
}

pub async fn archive_by_id(
    connection: &mut crate::WriteConnection<'_>,
    id: crate::types::SampleId,
) -> Result<Sample, crate::Error> {
    let now = connection.now();
    let sample = crate::schema::samples::table
        .filter(crate::schema::samples::id.eq(id))
        .filter(unarchived());
    let update = diesel::update(sample).set(crate::schema::samples::archived_at.eq(now));
    let sample: Sample = update.returning(Sample::as_returning()).get_one(connection).await?;
    assert_eq!(sample.archived_at, Some(now.get()));
    Ok(sample)
}

pub async fn delete_archived_before(
    connection: &mut crate::WriteConnection<'_>,
    before: time::OffsetDateTime,
    batch: std::num::NonZeroU16,
) -> Result<usize, crate::Error> {
    let archived_samples = diesel::alias!(crate::schema::samples as archived_samples);
    let archived_at = archived_samples.field(crate::schema::samples::archived_at);
    let oldest = archived_samples
        .select(archived_samples.field(crate::schema::samples::id))
        .filter(archived_at.lt(before))
        .order(archived_at)
        .limit(i64::from(batch.get()));
    let archived = crate::schema::samples::table.filter(crate::schema::samples::id.eq_any(oldest));
    diesel::delete(archived).execute_at_most(connection, usize::from(batch.get())).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub active: u64,
    pub archived: u64,
}

pub async fn count_by_state(
    connection: &mut crate::ReadConnection<'_>,
) -> Result<Counts, crate::Error> {
    let active = crate::schema::samples::table.filter(unarchived()).count();
    let active: i64 = active.load_one(connection).await?;
    let archived = crate::schema::samples::table.filter(archived()).count();
    let archived: i64 = archived.load_one(connection).await?;
    let count = |counted: i64| u64::try_from(counted).unwrap_or_else(|_| unreachable!("{counted}"));
    Ok(Counts { active: count(active), archived: count(archived) })
}
