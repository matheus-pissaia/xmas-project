use database::Run as _;

async fn commit_early(
    connection: &mut database::WriteConnection<'_>,
) -> Result<(), database::Error> {
    diesel::sql_query("COMMIT").execute_command(connection).await
}
