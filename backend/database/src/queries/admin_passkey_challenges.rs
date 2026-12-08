use crate::Run as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;
use std::io::Write as _;

pub const LIFE: std::time::Duration = std::time::Duration::from_mins(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::AdminPasskeyCeremony)]
pub enum Ceremony {
    AddPasskey,
    StepUp,
}

const CEREMONIES: [Ceremony; 2] = [Ceremony::AddPasskey, Ceremony::StepUp];

impl diesel::serialize::ToSql<crate::schema::sql_types::AdminPasskeyCeremony, diesel::pg::Pg>
    for Ceremony
{
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        let label = match self {
            Self::AddPasskey => "add_passkey",
            Self::StepUp => "step_up",
        };
        out.write_all(label.as_bytes())?;
        Ok(diesel::serialize::IsNull::No)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::WebauthnChallenge)]
pub(crate) struct Stored([u8; webauthn::CHALLENGE_BYTES]);

impl Stored {
    pub(crate) const fn from_challenge(challenge: &webauthn::Challenge) -> Self {
        Self(*challenge.expose())
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::WebauthnChallenge, diesel::pg::Pg>
    for Stored
{
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        diesel::serialize::ToSql::<diesel::sql_types::Binary, diesel::pg::Pg>::to_sql(
            self.0.as_slice(),
            &mut out.reborrow(),
        )
    }
}

pub async fn begin(
    connection: &mut crate::WriteConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    ceremony: Ceremony,
    challenge: &webauthn::Challenge,
) -> Result<(), crate::Error> {
    let now = connection.now();
    let pending = crate::schema::admin_passkey_challenges::table
        .filter(crate::schema::admin_passkey_challenges::admin_user_id.eq(admin_user_id))
        .filter(crate::schema::admin_passkey_challenges::ceremony.eq(ceremony));
    diesel::delete(pending).execute_at_most_one(connection).await?;
    diesel::insert_into(crate::schema::admin_passkey_challenges::table)
        .values((
            crate::schema::admin_passkey_challenges::challenge
                .eq(Stored::from_challenge(challenge)),
            crate::schema::admin_passkey_challenges::admin_user_id.eq(admin_user_id),
            crate::schema::admin_passkey_challenges::ceremony.eq(ceremony),
            crate::schema::admin_passkey_challenges::created_at.eq(now),
        ))
        .execute_one(connection)
        .await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    Live,
    Expired,
    Missing,
}

pub async fn take(
    connection: &mut crate::WriteConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    ceremony: Ceremony,
    challenge: &webauthn::Challenge,
) -> Result<Taken, crate::Error> {
    let now = connection.now();
    let taken = crate::schema::admin_passkey_challenges::table
        .find(Stored::from_challenge(challenge))
        .filter(crate::schema::admin_passkey_challenges::admin_user_id.eq(admin_user_id))
        .filter(crate::schema::admin_passkey_challenges::ceremony.eq(ceremony));
    let created_at: Option<time::OffsetDateTime> = diesel::delete(taken)
        .returning(crate::schema::admin_passkey_challenges::created_at)
        .get_at_most_one(connection)
        .await?;
    let Some(created_at) = created_at else {
        return Ok(Taken::Missing);
    };
    assert!(created_at <= now.get(), "{created_at}: a challenge is taken after it began");
    Ok(if now.get() >= created_at + LIFE { Taken::Expired } else { Taken::Live })
}

pub async fn expire(
    connection: &mut crate::WriteConnection<'_>,
    rows_max: std::num::NonZeroU16,
) -> Result<usize, crate::Error> {
    let now = connection.now();
    let due = diesel::alias!(crate::schema::admin_passkey_challenges as due);
    let created_at = due.field(crate::schema::admin_passkey_challenges::created_at);
    let due = due
        .select(due.field(crate::schema::admin_passkey_challenges::challenge))
        .filter(created_at.le(now.get() - LIFE))
        .order(created_at)
        .limit(i64::from(rows_max.get()));
    diesel::delete(
        crate::schema::admin_passkey_challenges::table
            .filter(crate::schema::admin_passkey_challenges::challenge.eq_any(due)),
    )
    .execute_at_most(connection, usize::from(rows_max.get()))
    .await
}

pub(crate) async fn delete_of(
    connection: &mut crate::WriteConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
) -> Result<(), crate::Error> {
    let pending = crate::schema::admin_passkey_challenges::table
        .filter(crate::schema::admin_passkey_challenges::admin_user_id.eq(admin_user_id));
    diesel::delete(pending).execute_at_most(connection, CEREMONIES.len()).await.map(drop)
}
