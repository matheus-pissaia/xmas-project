use crate::Run as _;
use diesel::expression::SelectableHelper as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;

#[derive(
    Debug, Clone, PartialEq, diesel::deserialize::Queryable, diesel::expression::Selectable,
)]
#[diesel(table_name = crate::schema::key_checks, check_for_backend(diesel::pg::Pg))]
pub struct KeyChecks {
    pub sensitive: crate::types::SealedBytea<seal::Sensitive>,
    pub regular: crate::types::SealedBytea<seal::Regular>,
    pub totp: crate::types::SealedBytea<seal::Totp>,
    pub admin_log: crate::types::SealedBytea<seal::AdminLog>,
    pub blind_index: crate::types::BlindIndex<blind_index::KeyCheckBlindIndex>,
}

pub async fn find(
    connection: &mut crate::ReadConnection<'_>,
) -> Result<Option<KeyChecks>, crate::Error> {
    crate::schema::key_checks::table
        .select(KeyChecks::as_select())
        .load_at_most_one(connection)
        .await
}

pub async fn create(
    connection: &mut crate::WriteConnection<'_>,
    sensitive: &seal::Ciphertext<seal::Sensitive>,
    regular: &seal::Ciphertext<seal::Regular>,
    totp: &seal::Ciphertext<seal::Totp>,
    admin_log: &seal::Ciphertext<seal::AdminLog>,
    blind_index: &blind_index::KeyCheckBlindIndex,
) -> Result<(), crate::Error> {
    let now = connection.now();
    let insert = diesel::insert_into(crate::schema::key_checks::table).values((
        crate::schema::key_checks::id.eq(crate::types::Tautology),
        crate::schema::key_checks::created_at.eq(now),
        crate::schema::key_checks::sensitive.eq(crate::types::SealedBytea::from(sensitive)),
        crate::schema::key_checks::regular.eq(crate::types::SealedBytea::from(regular)),
        crate::schema::key_checks::totp.eq(crate::types::SealedBytea::from(totp)),
        crate::schema::key_checks::admin_log.eq(crate::types::SealedBytea::from(admin_log)),
        crate::schema::key_checks::blind_index.eq(crate::types::BlindIndex::from(blind_index)),
    ));
    insert.execute_one(connection).await
}
