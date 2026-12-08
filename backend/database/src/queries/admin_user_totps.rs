use crate::Run as _;
use diesel::expression::SelectableHelper as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;
use std::io::Write as _;

pub type SecretClass = seal::Totp;

pub type RecoveryCodeBlindIndex = blind_index::AdminRecoveryCodeBlindIndex;

pub const ENROLMENT_LIFE: std::time::Duration = std::time::Duration::from_mins(10);

pub const RECOVERY_CODES: usize = totp::RECOVERY_CODES;

const _: () = assert!(RECOVERY_CODES == 10);
const _: () = assert!(RecoveryCodeBlindIndex::CODE_BYTES == totp::RECOVERY_CODE_BYTES);

#[derive(Debug, Clone, Copy, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::AdminTotpEnrolmentEnd)]
pub enum EnrolmentEnd {
    Confirmed,
    Replaced,
    Expired,
}

impl diesel::serialize::ToSql<crate::schema::sql_types::AdminTotpEnrolmentEnd, diesel::pg::Pg>
    for EnrolmentEnd
{
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        let label = match self {
            Self::Confirmed => "confirmed",
            Self::Replaced => "replaced",
            Self::Expired => "expired",
        };
        out.write_all(label.as_bytes())?;
        Ok(diesel::serialize::IsNull::No)
    }
}

#[derive(diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::admin_user_totp_enrolments, check_for_backend(diesel::pg::Pg))]
struct EnrolmentRow {
    id: crate::types::AdminTotpEnrolmentId,
    created_at: time::OffsetDateTime,
    secret: Option<crate::types::SealedBytea<SecretClass>>,
}

#[derive(Debug)]
pub struct Enrolment {
    pub id: crate::types::AdminTotpEnrolmentId,
    pub created_at: time::OffsetDateTime,
    pub secret: crate::types::SealedBytea<SecretClass>,
}

impl Enrolment {
    #[must_use]
    pub fn expired(&self, now: crate::TransactionAt) -> bool {
        assert!(self.created_at <= now.get(), "an enrolment is read after it was made");
        now.get() >= self.created_at + ENROLMENT_LIFE
    }
}

fn pending() -> diesel::dsl::IsNull<crate::schema::admin_user_totp_enrolments::ended_at> {
    crate::schema::admin_user_totp_enrolments::ended_at.is_null()
}

fn on() -> diesel::dsl::IsNull<crate::schema::admin_user_totps::removed_at> {
    crate::schema::admin_user_totps::removed_at.is_null()
}

fn usable() -> diesel::dsl::IsNotNull<crate::schema::admin_user_recovery_codes::code_blind_index> {
    crate::schema::admin_user_recovery_codes::code_blind_index.is_not_null()
}

pub async fn pending_enrolment(
    connection: &mut crate::ReadConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
) -> Result<Option<Enrolment>, crate::Error> {
    let row = crate::schema::admin_user_totp_enrolments::table
        .filter(crate::schema::admin_user_totp_enrolments::admin_user_id.eq(admin_user_id))
        .filter(pending())
        .select(EnrolmentRow::as_select())
        .load_at_most_one(connection)
        .await?;
    Ok(row.map(|EnrolmentRow { id, created_at, secret }| {
        let secret = secret.unwrap_or_else(|| unreachable!("a pending enrolment holds its secret"));
        Enrolment { id, created_at, secret }
    }))
}

pub async fn enrol(
    connection: &mut crate::WriteConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    secret: &seal::Ciphertext<SecretClass>,
) -> Result<crate::types::AdminTotpEnrolmentId, crate::Error> {
    if let Some(pending) = pending_enrolment(connection, admin_user_id).await? {
        let end = if pending.expired(connection.now()) {
            EnrolmentEnd::Expired
        } else {
            EnrolmentEnd::Replaced
        };
        end_enrolment(connection, pending.id, end).await?;
    }
    let now = connection.now();
    diesel::insert_into(crate::schema::admin_user_totp_enrolments::table)
        .values((
            crate::schema::admin_user_totp_enrolments::admin_user_id.eq(admin_user_id),
            crate::schema::admin_user_totp_enrolments::secret
                .eq(crate::types::SealedBytea::from(secret)),
            crate::schema::admin_user_totp_enrolments::created_at.eq(now),
        ))
        .returning(crate::schema::admin_user_totp_enrolments::id)
        .get_one(connection)
        .await
}

pub async fn end_enrolment(
    connection: &mut crate::WriteConnection<'_>,
    id: crate::types::AdminTotpEnrolmentId,
    end: EnrolmentEnd,
) -> Result<(), crate::Error> {
    let now = connection.now();
    diesel::update(crate::schema::admin_user_totp_enrolments::table.find(id).filter(pending()))
        .set((
            crate::schema::admin_user_totp_enrolments::secret
                .eq(None::<crate::types::SealedBytea<SecretClass>>),
            crate::schema::admin_user_totp_enrolments::ended_at.eq(now),
            crate::schema::admin_user_totp_enrolments::ended_by.eq(end),
        ))
        .execute_one(connection)
        .await
}

pub async fn expire_enrolments(
    connection: &mut crate::WriteConnection<'_>,
    rows_max: std::num::NonZeroU16,
) -> Result<usize, crate::Error> {
    let now = connection.now();
    let pending = diesel::alias!(crate::schema::admin_user_totp_enrolments as pending);
    let created_at = pending.field(crate::schema::admin_user_totp_enrolments::created_at);
    let due = pending
        .select(pending.field(crate::schema::admin_user_totp_enrolments::id))
        .filter(pending.field(crate::schema::admin_user_totp_enrolments::ended_at).is_null())
        .filter(created_at.le(now.get() - ENROLMENT_LIFE))
        .order(created_at)
        .limit(i64::from(rows_max.get()));
    diesel::update(
        crate::schema::admin_user_totp_enrolments::table
            .filter(crate::schema::admin_user_totp_enrolments::id.eq_any(due)),
    )
    .set((
        crate::schema::admin_user_totp_enrolments::secret
            .eq(None::<crate::types::SealedBytea<SecretClass>>),
        crate::schema::admin_user_totp_enrolments::ended_at.eq(now),
        crate::schema::admin_user_totp_enrolments::ended_by.eq(EnrolmentEnd::Expired),
    ))
    .execute_at_most(connection, usize::from(rows_max.get()))
    .await
}

#[derive(diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::admin_user_totps, check_for_backend(diesel::pg::Pg))]
struct TotpRow {
    id: crate::types::AdminTotpId,
    secret: Option<crate::types::SealedBytea<SecretClass>>,
    last_step: crate::types::NonNegativeBigint,
}

#[derive(Debug)]
pub struct Totp {
    pub id: crate::types::AdminTotpId,
    pub secret: crate::types::SealedBytea<SecretClass>,
    pub last_step: totp::Step,
}

fn stored(step: totp::Step) -> crate::types::NonNegativeBigint {
    let step = i64::try_from(step.get())
        .unwrap_or_else(|_| unreachable!("{}: a step of a time in an i64", step.get()));
    crate::types::NonNegativeBigint::try_from(step)
        .unwrap_or_else(|_| unreachable!("{step}: a step from an unsigned one"))
}

pub async fn find_on(
    connection: &mut crate::ReadConnection<'_>,
    admin_user_id: Option<crate::types::AdminUserId>,
) -> Result<Option<Totp>, crate::Error> {
    let ids: Vec<crate::types::AdminUserId> = admin_user_id.into_iter().collect();
    let row = crate::schema::admin_user_totps::table
        .filter(crate::schema::admin_user_totps::admin_user_id.eq_any(ids))
        .filter(on())
        .select(TotpRow::as_select())
        .load_at_most_one(connection)
        .await?;
    Ok(row.map(|TotpRow { id, secret, last_step }| {
        let secret = secret.unwrap_or_else(|| unreachable!("a TOTP that is on holds its secret"));
        let last_step = u64::try_from(*last_step)
            .unwrap_or_else(|_| unreachable!("{}: a non_negative_bigint", *last_step));
        Totp { id, secret, last_step: totp::Step::new(last_step) }
    }))
}

pub async fn confirm(
    connection: &mut crate::WriteConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    enrolment: &Enrolment,
    step: totp::Step,
    codes: &[RecoveryCodeBlindIndex; RECOVERY_CODES],
) -> Result<(), crate::Error> {
    assert!(
        !enrolment.expired(connection.now()),
        "a TOTP is confirmed within its enrolment's life"
    );
    let now = connection.now();
    let id: crate::types::AdminTotpId = diesel::insert_into(crate::schema::admin_user_totps::table)
        .values((
            crate::schema::admin_user_totps::admin_user_id.eq(admin_user_id),
            crate::schema::admin_user_totps::enrolment_id.eq(enrolment.id),
            crate::schema::admin_user_totps::secret.eq(&enrolment.secret),
            crate::schema::admin_user_totps::confirmed_at.eq(now),
            crate::schema::admin_user_totps::last_step.eq(stored(step)),
            crate::schema::admin_user_totps::last_step_at.eq(now),
        ))
        .returning(crate::schema::admin_user_totps::id)
        .get_one(connection)
        .await?;
    let rows: Vec<_> = (1..)
        .zip(codes)
        .map(|(slot, code): (i16, &RecoveryCodeBlindIndex)| {
            (
                crate::schema::admin_user_recovery_codes::admin_user_totp_id.eq(id),
                crate::schema::admin_user_recovery_codes::slot.eq(slot),
                crate::schema::admin_user_recovery_codes::code_blind_index
                    .eq(crate::types::BlindIndex::from(code)),
            )
        })
        .collect();
    assert_eq!(rows.len(), RECOVERY_CODES);
    diesel::insert_into(crate::schema::admin_user_recovery_codes::table)
        .values(rows)
        .execute_exact(connection, RECOVERY_CODES)
        .await?;
    end_enrolment(connection, enrolment.id, EnrolmentEnd::Confirmed).await
}

pub async fn advance(
    connection: &mut crate::WriteConnection<'_>,
    id: crate::types::AdminTotpId,
    step: totp::Step,
) -> Result<(), crate::Error> {
    let step = stored(step);
    let now = connection.now();
    diesel::update(
        crate::schema::admin_user_totps::table
            .find(id)
            .filter(on())
            .filter(crate::schema::admin_user_totps::last_step.lt(step))
            .filter(crate::schema::admin_user_totps::last_step_at.lt(now)),
    )
    .set((
        crate::schema::admin_user_totps::last_step.eq(step),
        crate::schema::admin_user_totps::last_step_at.eq(now),
    ))
    .execute_one(connection)
    .await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryCodeSlot(i16);

impl RecoveryCodeSlot {
    #[must_use]
    pub const fn get(self) -> i16 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spend {
    Step(crate::types::AdminTotpId, totp::Step),
    RecoveryCode(crate::types::AdminTotpId, RecoveryCodeSlot),
}

async fn recovery_code_query(
    connection: &mut crate::ReadConnection<'_>,
    totp_id: Option<crate::types::AdminTotpId>,
    code: &RecoveryCodeBlindIndex,
) -> Result<Option<RecoveryCodeSlot>, crate::Error> {
    let ids: Vec<crate::types::AdminTotpId> = totp_id.into_iter().collect();
    let slot = crate::schema::admin_user_recovery_codes::table
        .filter(crate::schema::admin_user_recovery_codes::admin_user_totp_id.eq_any(ids))
        .filter(
            crate::schema::admin_user_recovery_codes::code_blind_index
                .eq(crate::types::BlindIndex::from(code)),
        )
        .select(crate::schema::admin_user_recovery_codes::slot)
        .load_at_most_one(connection)
        .await?;
    if let Some(slot) = slot {
        assert!(slot >= 1, "{slot}: a slot from 1");
        let within = usize::try_from(slot).is_ok_and(|slot| slot <= RECOVERY_CODES);
        assert!(within, "{slot}: a slot of {RECOVERY_CODES}");
    }
    Ok(slot.map(RecoveryCodeSlot))
}

pub async fn find_recovery_code(
    connection: &mut crate::ReadConnection<'_>,
    totp_id: crate::types::AdminTotpId,
    code: &RecoveryCodeBlindIndex,
) -> Result<Option<RecoveryCodeSlot>, crate::Error> {
    recovery_code_query(connection, Some(totp_id), code).await
}

pub async fn probe_no_recovery_code(
    connection: &mut crate::ReadConnection<'_>,
    code: &RecoveryCodeBlindIndex,
) -> Result<(), crate::Error> {
    let found = recovery_code_query(connection, None, code).await?;
    assert!(found.is_none(), "a recovery code of no TOTP is found");
    Ok(())
}

pub async fn use_recovery_code(
    connection: &mut crate::WriteConnection<'_>,
    totp_id: crate::types::AdminTotpId,
    slot: RecoveryCodeSlot,
    attempt: crate::types::AdminAuthAttemptId,
) -> Result<(), crate::Error> {
    diesel::update(
        crate::schema::admin_user_recovery_codes::table.find((totp_id, slot.0)).filter(usable()),
    )
    .set((
        crate::schema::admin_user_recovery_codes::code_blind_index
            .eq(None::<crate::types::BlindIndex<RecoveryCodeBlindIndex>>),
        crate::schema::admin_user_recovery_codes::used_by_attempt_id.eq(attempt),
    ))
    .execute_one(connection)
    .await
}

pub async fn remove(
    connection: &mut crate::WriteConnection<'_>,
    id: crate::types::AdminTotpId,
) -> Result<(), crate::Error> {
    let now = connection.now();
    diesel::update(crate::schema::admin_user_totps::table.find(id).filter(on()))
        .set((
            crate::schema::admin_user_totps::secret
                .eq(None::<crate::types::SealedBytea<SecretClass>>),
            crate::schema::admin_user_totps::removed_at.eq(now),
        ))
        .execute_one(connection)
        .await?;
    diesel::update(
        crate::schema::admin_user_recovery_codes::table
            .filter(crate::schema::admin_user_recovery_codes::admin_user_totp_id.eq(id))
            .filter(usable()),
    )
    .set(
        crate::schema::admin_user_recovery_codes::code_blind_index
            .eq(None::<crate::types::BlindIndex<RecoveryCodeBlindIndex>>),
    )
    .execute_at_most(connection, RECOVERY_CODES)
    .await
    .map(drop)
}
