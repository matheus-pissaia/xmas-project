use crate::Run as _;
use diesel::expression::SelectableHelper as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;

impl diesel::query_source::TableNotEqual<crate::schema::admin_users::table>
    for crate::schema::crons::table
{
}

impl diesel::query_source::TableNotEqual<crate::schema::crons::table>
    for crate::schema::admin_users::table
{
}

pub const SWITCHES_MAX: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keys {
    keys: Vec<crate::queries::cron_runs::Key>,
    count: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeysError {
    SameKey(crate::queries::cron_runs::Key),
    TooMany(usize),
}

impl Keys {
    pub fn new(keys: Vec<crate::queries::cron_runs::Key>) -> Result<Self, KeysError> {
        let fits =
            u16::try_from(keys.len()).ok().filter(|count| usize::from(*count) <= SWITCHES_MAX);
        let count = fits.ok_or(KeysError::TooMany(keys.len()))?;
        for (index, key) in keys.iter().enumerate() {
            if keys[..index].contains(key) {
                return Err(KeysError::SameKey(*key));
            }
        }
        Ok(Self { keys, count })
    }
}

pub(crate) async fn switched_on(
    connection: &mut crate::WriteConnection<'_>,
    key: crate::queries::cron_runs::Key,
) -> Result<bool, crate::Error> {
    let switch = crate::schema::crons::table.find(key).select(crate::schema::crons::enabled);
    let enabled = switch.load_at_most_one(connection).await?;
    Ok(enabled == Some(true))
}

pub async fn set(
    connection: &mut crate::WriteConnection<'_>,
    key: crate::queries::cron_runs::Key,
    enabled: bool,
    by: crate::types::AdminUserId,
) -> Result<(), crate::Error> {
    let now = connection.now();
    let switch = crate::schema::crons::table.find(key).select(crate::schema::crons::enabled);
    let found = switch.load_at_most_one(connection).await?;
    let changed = (
        crate::schema::crons::enabled.eq(enabled),
        crate::schema::crons::changed_at.eq(now),
        crate::schema::crons::changed_by_admin_user_id.eq(by),
    );
    match (found, enabled) {
        (None | Some(false), false) | (Some(true), true) => Ok(()),
        (None, true) => {
            diesel::insert_into(crate::schema::crons::table)
                .values((crate::schema::crons::key.eq(key), changed))
                .execute_one(connection)
                .await
        },
        (Some(true), false) | (Some(false), true) => {
            let other_way = crate::schema::crons::enabled.eq(!enabled);
            diesel::update(crate::schema::crons::table.find(key).filter(other_way))
                .set(changed)
                .execute_one(connection)
                .await
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Switch {
    NeverChanged,
    Changed(Change),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Change {
    pub enabled: bool,
    pub at: time::OffsetDateTime,
    pub by_public_id: crate::types::Uuidv7,
}

#[derive(Debug, diesel::deserialize::FromSqlRow)]
struct StoredKey(String);

impl diesel::deserialize::FromSql<crate::schema::sql_types::CronKey, diesel::pg::Pg> for StoredKey {
    fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        let key: String =
            diesel::deserialize::FromSql::<diesel::sql_types::Text, diesel::pg::Pg>::from_sql(
                bytes,
            )?;
        if !crate::queries::cron_runs::Key::is_valid(&key) {
            return Err(format!("{key}: a cron's key is lowercase words joined by '-'").into());
        }
        Ok(Self(key))
    }
}

#[derive(diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::crons, check_for_backend(diesel::pg::Pg))]
struct Row {
    key: StoredKey,
    enabled: bool,
    changed_at: time::OffsetDateTime,
    #[diesel(select_expression = crate::schema::admin_users::public_id)]
    changed_by_public_id: crate::types::Uuidv7,
}

pub async fn switches(
    connection: &mut crate::ReadConnection<'_>,
    keys: &Keys,
) -> Result<Vec<Switch>, crate::Error> {
    let Keys { keys, count } = keys;
    let rows: Vec<Row> = crate::schema::crons::table
        .inner_join(crate::schema::admin_users::table)
        .filter(crate::schema::crons::key.eq_any(keys.iter().copied()))
        .select(Row::as_select())
        .load_at_most(connection, *count)
        .await?;
    let mut switches = vec![Switch::NeverChanged; keys.len()];
    for row in rows {
        let Some(index) = keys.iter().position(|key| key.get() == row.key.0) else {
            unreachable!("{}: a cron asked for", row.key.0);
        };
        assert_eq!(switches[index], Switch::NeverChanged, "{}: one row a cron", row.key.0);
        let change = Change {
            enabled: row.enabled,
            at: row.changed_at,
            by_public_id: row.changed_by_public_id,
        };
        switches[index] = Switch::Changed(change);
    }
    Ok(switches)
}
