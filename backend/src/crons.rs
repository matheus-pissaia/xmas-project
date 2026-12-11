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

pub const LOGIN_CODES_KEPT_FOR: time::Duration = time::Duration::days(1);

pub const PURGE_LOGIN: crate::cron::Cron = crate::cron::Cron::new(
    "purge-login",
    std::time::Duration::from_hours(1),
    std::time::Duration::from_secs(60),
    database::Budget::of(PURGE_BATCHES_MAX.get() * 2),
    |context, stop| {
        Box::pin(async move {
            let (rows_max, batches_max) = (PURGE_BATCH_ROWS_MAX, PURGE_BATCHES_MAX);
            let codes_batch = || {
                context.database.write(async |connection| {
                    let before = connection.now().get() - LOGIN_CODES_KEPT_FOR;
                    database::queries::login::delete_codes_created_before(
                        connection,
                        before,
                        PURGE_BATCH_ROWS_MAX,
                    )
                    .await
                })
            };
            let codes =
                crate::cron::delete_in_batches(&stop, rows_max, batches_max, codes_batch).await?;
            let sessions_batch = || {
                context.database.write(async |connection| {
                    let before = connection.now().get();
                    database::queries::login::delete_sessions_expired_before(
                        connection,
                        before,
                        PURGE_BATCH_ROWS_MAX,
                    )
                    .await
                })
            };
            let sessions =
                crate::cron::delete_in_batches(&stop, rows_max, batches_max, sessions_batch)
                    .await?;
            tracing::info!(
                codes = codes.rows,
                sessions = sessions.rows,
                "purged the login codes and sessions that are no more use"
            );
            Ok(if codes.end == sessions.end {
                sessions.end
            } else {
                crate::cron::JobEnd::Interrupted
            })
        })
    },
);

pub static CRONS: &[crate::cron::Cron] = &[PURGE_ARCHIVED, PURGE_LOGIN];
