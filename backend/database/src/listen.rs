use crate::Run as _;

pub use database_runtime::listen::Channel;

pub const PAYLOAD_SIZE_MAX: usize = 7999;

mod sql {
    #[derive(diesel::sql_types::SqlType, diesel::query_builder::QueryId)]
    #[diesel(postgres_type(oid = 2278, array_oid = 0))]
    pub struct Void;

    #[diesel::expression::functions::declare_sql_function]
    extern "SQL" {
        fn pg_notify(channel: diesel::sql_types::Text, payload: diesel::sql_types::Text) -> Void;
    }
}

pub async fn notify(
    connection: &mut crate::WriteConnection<'_>,
    channel: database_runtime::listen::Channel,
    payload: &str,
) -> Result<(), crate::Error> {
    assert!(payload.len() <= PAYLOAD_SIZE_MAX, "a payload of {} bytes", payload.len());
    diesel::select(sql::pg_notify(channel.name(), payload)).execute_one(connection).await
}
