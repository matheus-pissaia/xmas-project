// @generated automatically by Diesel CLI.

pub mod sql_types {
    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "admin_auth_kind"))]
    pub struct AdminAuthKind;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "admin_auth_method"))]
    pub struct AdminAuthMethod;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "admin_auth_outcome"))]
    pub struct AdminAuthOutcome;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "admin_email_lower_blind_index"))]
    pub struct AdminEmailLowerBlindIndex;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "admin_method"))]
    pub struct AdminMethod;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "admin_passkey_ceremony"))]
    pub struct AdminPasskeyCeremony;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "admin_passkey_name"))]
    pub struct AdminPasskeyName;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "admin_password_source"))]
    pub struct AdminPasswordSource;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "admin_permission_method"))]
    pub struct AdminPermissionMethod;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "admin_recovery_code_blind_index"))]
    pub struct AdminRecoveryCodeBlindIndex;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "admin_session_end"))]
    pub struct AdminSessionEnd;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "admin_totp_enrolment_end"))]
    pub struct AdminTotpEnrolmentEnd;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "argon2id_hash"))]
    pub struct Argon2idHash;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "client_address"))]
    pub struct ClientAddress;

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
    #[diesel(postgres_type(name = "git_commit"))]
    pub struct GitCommit;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "grpc_code"))]
    pub struct GrpcCode;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "hostname"))]
    pub struct Hostname;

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
    #[diesel(postgres_type(name = "sealed_admin_log"))]
    pub struct SealedAdminLog;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "sealed_regular"))]
    pub struct SealedRegular;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "sealed_sensitive"))]
    pub struct SealedSensitive;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "sealed_totp"))]
    pub struct SealedTotp;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "sha256"))]
    pub struct Sha256;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "tautology"))]
    pub struct Tautology;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "trace_id"))]
    pub struct TraceId;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "uuidv7"))]
    pub struct Uuidv7;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "webauthn_challenge"))]
    pub struct WebauthnChallenge;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "webauthn_counter"))]
    pub struct WebauthnCounter;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "webauthn_credential_id"))]
    pub struct WebauthnCredentialId;

    #[derive(diesel::query_builder::QueryId, diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "webauthn_public_key"))]
    pub struct WebauthnPublicKey;
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::GrpcCode;

    admin_log_answers (admin_log_id) {
        admin_log_id -> Int8,
        code -> GrpcCode,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::AdminMethod;
    use super::sql_types::SealedAdminLog;
    use super::sql_types::GitCommit;
    use super::sql_types::TraceId;

    admin_logs (id) {
        id -> Int8,
        admin_session_id -> Nullable<Int8>,
        method -> AdminMethod,
        body -> Nullable<SealedAdminLog>,
        commit -> Nullable<GitCommit>,
        trace_id -> Nullable<TraceId>,
        at -> Timestamptz,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::WebauthnChallenge;
    use super::sql_types::AdminPasskeyCeremony;

    admin_passkey_challenges (challenge) {
        challenge -> WebauthnChallenge,
        admin_user_id -> Int4,
        ceremony -> AdminPasskeyCeremony,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::Sha256;
    use super::sql_types::AdminSessionEnd;
    use super::sql_types::Tautology;

    admin_sessions (id) {
        id -> Int8,
        admin_user_id -> Int4,
        token_sha256 -> Nullable<Sha256>,
        created_at -> Timestamptz,
        last_seen_at -> Timestamptz,
        ended_at -> Nullable<Timestamptz>,
        ended_by -> Nullable<AdminSessionEnd>,
        sign_in_attempt_id -> Int8,
        open -> Nullable<Tautology>,
        sign_in_succeeded -> Tautology,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::AdminEmailLowerBlindIndex;
    use super::sql_types::AdminAuthKind;
    use super::sql_types::AdminAuthMethod;
    use super::sql_types::AdminAuthOutcome;
    use super::sql_types::ClientAddress;
    use super::sql_types::WebauthnChallenge;
    use super::sql_types::Tautology;

    admin_user_auth_attempts (id) {
        id -> Int8,
        admin_user_id -> Nullable<Int4>,
        email_blind_index -> Nullable<AdminEmailLowerBlindIndex>,
        kind -> AdminAuthKind,
        method -> AdminAuthMethod,
        outcome -> AdminAuthOutcome,
        client_address -> ClientAddress,
        at -> Timestamptz,
        passkey_challenge -> Nullable<WebauthnChallenge>,
        passkey_id -> Nullable<Int4>,
        succeeded_sign_in -> Nullable<Tautology>,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::AdminPasskeyName;
    use super::sql_types::WebauthnCredentialId;
    use super::sql_types::WebauthnPublicKey;
    use super::sql_types::WebauthnCounter;
    use super::sql_types::Hostname;

    admin_user_passkeys (id) {
        id -> Int4,
        admin_user_id -> Int4,
        name -> AdminPasskeyName,
        credential_id -> Nullable<WebauthnCredentialId>,
        public_key -> Nullable<WebauthnPublicKey>,
        counter -> WebauthnCounter,
        added_at -> Timestamptz,
        added_by_attempt_id -> Int8,
        removed_at -> Nullable<Timestamptz>,
        removed_by_attempt_id -> Nullable<Int8>,
        removed_on_host -> Nullable<Hostname>,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::AdminPasswordSource;
    use super::sql_types::Argon2idHash;

    admin_user_passwords (admin_user_id) {
        admin_user_id -> Int4,
        source -> AdminPasswordSource,
        password_hash -> Argon2idHash,
        set_at -> Timestamptz,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::AdminPermissionMethod;

    admin_user_permissions (id) {
        id -> Int8,
        admin_user_id -> Int4,
        method -> AdminPermissionMethod,
        granted_at -> Timestamptz,
        granted_by_admin_user_id -> Nullable<Int4>,
        expires_at -> Nullable<Timestamptz>,
        revoked_at -> Nullable<Timestamptz>,
        revoked_by_admin_user_id -> Nullable<Int4>,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::AdminRecoveryCodeBlindIndex;

    admin_user_recovery_codes (admin_user_totp_id, slot) {
        admin_user_totp_id -> Int4,
        slot -> Int2,
        code_blind_index -> Nullable<AdminRecoveryCodeBlindIndex>,
        used_by_attempt_id -> Nullable<Int8>,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::SealedTotp;
    use super::sql_types::AdminTotpEnrolmentEnd;

    admin_user_totp_enrolments (id) {
        id -> Int8,
        admin_user_id -> Int4,
        secret -> Nullable<SealedTotp>,
        created_at -> Timestamptz,
        ended_at -> Nullable<Timestamptz>,
        ended_by -> Nullable<AdminTotpEnrolmentEnd>,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::SealedTotp;
    use super::sql_types::NonNegativeBigint;

    admin_user_totps (id) {
        id -> Int4,
        admin_user_id -> Int4,
        enrolment_id -> Int8,
        secret -> Nullable<SealedTotp>,
        confirmed_at -> Timestamptz,
        last_step -> NonNegativeBigint,
        last_step_at -> Timestamptz,
        removed_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::Uuidv7;
    use super::sql_types::SealedSensitive;
    use super::sql_types::AdminEmailLowerBlindIndex;
    use super::sql_types::Hostname;
    use super::sql_types::Tautology;

    admin_users (id) {
        id -> Int4,
        public_id -> Uuidv7,
        created_at -> Timestamptz,
        email -> SealedSensitive,
        email_blind_index -> AdminEmailLowerBlindIndex,
        created_on_host -> Hostname,
        deactivated_at -> Nullable<Timestamptz>,
        active -> Nullable<Tautology>,
    }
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
    use super::sql_types::CronKey;

    crons (key) {
        key -> CronKey,
        enabled -> Bool,
        changed_at -> Timestamptz,
        changed_by_admin_user_id -> Int4,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::Tautology;
    use super::sql_types::SealedSensitive;
    use super::sql_types::SealedRegular;
    use super::sql_types::KeyCheckBlindIndex;
    use super::sql_types::SealedTotp;
    use super::sql_types::SealedAdminLog;

    key_checks (id) {
        id -> Tautology,
        created_at -> Timestamptz,
        sensitive -> SealedSensitive,
        regular -> SealedRegular,
        blind_index -> KeyCheckBlindIndex,
        totp -> SealedTotp,
        admin_log -> SealedAdminLog,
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

diesel::joinable!(admin_log_answers -> admin_logs (admin_log_id));
diesel::joinable!(admin_logs -> admin_sessions (admin_session_id));
diesel::joinable!(admin_passkey_challenges -> admin_users (admin_user_id));
diesel::joinable!(admin_user_auth_attempts -> admin_users (admin_user_id));
diesel::joinable!(admin_user_passkeys -> admin_users (admin_user_id));
diesel::joinable!(admin_user_passwords -> admin_users (admin_user_id));
diesel::joinable!(admin_user_recovery_codes -> admin_user_auth_attempts (used_by_attempt_id));
diesel::joinable!(admin_user_recovery_codes -> admin_user_totps (admin_user_totp_id));
diesel::joinable!(admin_user_totp_enrolments -> admin_users (admin_user_id));
diesel::joinable!(admin_user_totps -> admin_user_totp_enrolments (enrolment_id));
diesel::joinable!(admin_user_totps -> admin_users (admin_user_id));
diesel::joinable!(cron_runs -> crons (key));
diesel::joinable!(crons -> admin_users (changed_by_admin_user_id));
