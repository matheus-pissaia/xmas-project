// @generated automatically by Diesel CLI.

pub mod sql_types {
    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "user_email_lower_blind_index"))]
    pub struct UserEmailLowerBlindIndex;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "cron_error"))]
    pub struct CronError;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "cron_key"))]
    pub struct CronKey;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "cron_outcome"))]
    pub struct CronOutcome;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "key_check_blind_index"))]
    pub struct KeyCheckBlindIndex;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "non_empty_bytea"))]
    pub struct NonEmptyBytea;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "non_empty_text"))]
    pub struct NonEmptyText;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "non_negative_bigint"))]
    pub struct NonNegativeBigint;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "non_negative_integer"))]
    pub struct NonNegativeInteger;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "non_negative_smallint"))]
    pub struct NonNegativeSmallint;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "outbox_address"))]
    pub struct OutboxAddress;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "outbox_concurrency"))]
    pub struct OutboxConcurrency;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "outbox_error"))]
    pub struct OutboxError;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "outbox_kind"))]
    pub struct OutboxKind;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "positive_bigint"))]
    pub struct PositiveBigint;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "positive_integer"))]
    pub struct PositiveInteger;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "positive_smallint"))]
    pub struct PositiveSmallint;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "sample_secret_lower_blind_index"))]
    pub struct SampleSecretLowerBlindIndex;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "sealed_regular"))]
    pub struct SealedRegular;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "sealed_sensitive"))]
    pub struct SealedSensitive;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "tautology"))]
    pub struct Tautology;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "uuidv7"))]
    pub struct Uuidv7;
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::CronKey;
    use super::sql_types::PositiveInteger;
    use super::sql_types::CronOutcome;
    use super::sql_types::CronError;

    cron_runs (key, slot) {
        id -> Int8,
        key -> CronKey,
        interval_ms -> PositiveInteger,
        slot -> Timestamptz,
        started_at -> Timestamptz,
        deadline -> Timestamptz,
        finished_at -> Nullable<Timestamptz>,
        outcome -> Nullable<CronOutcome>,
        error -> Nullable<CronError>,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::Tautology;
    use super::sql_types::SealedSensitive;
    use super::sql_types::SealedRegular;
    use super::sql_types::KeyCheckBlindIndex;

    key_checks (id) {
        id -> Tautology,
        created_at -> Timestamptz,
        sensitive -> SealedSensitive,
        regular -> SealedRegular,
        blind_index -> KeyCheckBlindIndex,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::Uuidv7;
    use super::sql_types::NonEmptyText;
    use super::sql_types::SealedSensitive;
    use super::sql_types::NonNegativeSmallint;

    login_codes (id) {
        id -> Uuidv7,
        email -> NonEmptyText,
        ip -> NonEmptyText,
        code -> SealedSensitive,
        created_at -> Timestamptz,
        expires_at -> Timestamptz,
        attempts -> NonNegativeSmallint,
        used_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::Uuidv7;
    use super::sql_types::NonEmptyText;

    login_sessions (id) {
        id -> Uuidv7,
        token_hash -> Bytea,
        email -> NonEmptyText,
        created_at -> Timestamptz,
        expires_at -> Timestamptz,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::OutboxAddress;
    use super::sql_types::NonNegativeSmallint;
    use super::sql_types::Uuidv7;
    use super::sql_types::OutboxError;
    use super::sql_types::PositiveSmallint;
    use super::sql_types::PositiveInteger;
    use super::sql_types::NonNegativeInteger;
    use super::sql_types::OutboxKind;
    use super::sql_types::OutboxConcurrency;

    outbox (id) {
        id -> Int8,
        address -> OutboxAddress,
        payload -> Jsonb,
        created_at -> Timestamptz,
        attempts -> NonNegativeSmallint,
        available_at -> Timestamptz,
        claim -> Nullable<Uuidv7>,
        last_error -> Nullable<OutboxError>,
        dead_at -> Nullable<Timestamptz>,
        expires_at -> Nullable<Timestamptz>,
        expired_at -> Nullable<Timestamptz>,
        tries_max -> PositiveSmallint,
        pause_first_ms -> PositiveInteger,
        pause_max_ms -> PositiveInteger,
        revivals -> NonNegativeInteger,
        kind -> OutboxKind,
        concurrency -> OutboxConcurrency,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::Uuidv7;
    use super::sql_types::SealedSensitive;
    use super::sql_types::SampleSecretLowerBlindIndex;
    use super::sql_types::SealedRegular;
    use super::sql_types::NonEmptyText;
    use super::sql_types::NonEmptyBytea;
    use super::sql_types::PositiveSmallint;
    use super::sql_types::PositiveInteger;
    use super::sql_types::PositiveBigint;
    use super::sql_types::NonNegativeSmallint;
    use super::sql_types::NonNegativeInteger;
    use super::sql_types::NonNegativeBigint;
    use super::sql_types::Tautology;

    samples (id) {
        id -> Int4,
        public_id -> Uuidv7,
        created_at -> Timestamptz,
        archived_at -> Nullable<Timestamptz>,
        secret -> SealedSensitive,
        secret_blind_index -> SampleSecretLowerBlindIndex,
        note -> Nullable<SealedRegular>,
        non_empty_text -> NonEmptyText,
        non_empty_bytea -> NonEmptyBytea,
        positive_smallint -> PositiveSmallint,
        positive_integer -> PositiveInteger,
        positive_bigint -> PositiveBigint,
        non_negative_smallint -> NonNegativeSmallint,
        non_negative_integer -> NonNegativeInteger,
        non_negative_bigint -> NonNegativeBigint,
        tautology -> Tautology,
        uuidv7 -> Uuidv7,
    }
}

