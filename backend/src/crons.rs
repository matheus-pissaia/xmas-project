pub const ARCHIVED_FOR: std::time::Duration = std::time::Duration::from_hours(30 * 24);

pub const PURGE_BATCH_ROWS_MAX: std::num::NonZeroU16 = std::num::NonZeroU16::new(1000).unwrap();

pub const PURGE_BATCHES_MAX: std::num::NonZeroU16 = std::num::NonZeroU16::new(50).unwrap();

pub const PURGE_ARCHIVED: crate::cron::Cron = crate::cron::Cron::new(
    "purge-archived-samples",
    std::time::Duration::from_hours(1),
    std::time::Duration::from_secs(60),
    database::Budget::of(PURGE_BATCHES_MAX.get()),
    |context, stop| {
        Box::pin(async move {
            let batch = || {
                context.database.write(async |connection| {
                    let before = connection.now().get() - ARCHIVED_FOR;
                    database::queries::samples::delete_archived_before(
                        connection,
                        before,
                        PURGE_BATCH_ROWS_MAX,
                    )
                    .await
                })
            };
            let (rows_max, batches_max) = (PURGE_BATCH_ROWS_MAX, PURGE_BATCHES_MAX);
            let deleted =
                crate::cron::delete_in_batches(&stop, rows_max, batches_max, batch).await?;
            tracing::info!(purged = deleted.rows, "purged the samples archived long ago");
            Ok(deleted.end)
        })
    },
);

pub const EXPIRE_ENROLMENTS: crate::cron::Cron = crate::cron::Cron::new(
    "expire-totp-enrolments",
    std::time::Duration::from_mins(1),
    std::time::Duration::from_secs(30),
    database::Budget::of(1),
    |context, _stop| {
        Box::pin(async move {
            let expired = features::admin_totp::expire_enrolments(&context.database.pool()).await?;
            tracing::info!(expired, "ended the TOTP enrolments past their life");
            Ok(crate::cron::JobEnd::Finished)
        })
    },
);

pub const EXPIRE_CHALLENGES: crate::cron::Cron = crate::cron::Cron::new(
    "expire-passkey-challenges",
    std::time::Duration::from_mins(1),
    std::time::Duration::from_secs(30),
    database::Budget::of(1),
    |context, _stop| {
        Box::pin(async move {
            let expired =
                features::admin_passkeys::expire_challenges(&context.database.pool()).await?;
            tracing::info!(expired, "deleted the passkey challenges past their life");
            Ok(crate::cron::JobEnd::Finished)
        })
    },
);

pub static CRONS: &[crate::cron::Cron] = &[PURGE_ARCHIVED, EXPIRE_ENROLMENTS, EXPIRE_CHALLENGES];
