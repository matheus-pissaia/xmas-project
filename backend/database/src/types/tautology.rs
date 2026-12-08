#[derive(diesel::expression::AsExpression, diesel::deserialize::FromSqlRow)]
#[diesel(sql_type = crate::schema::sql_types::Tautology)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Tautology;

impl std::ops::Deref for Tautology {
    type Target = bool;

    fn deref(&self) -> &Self::Target {
        &true
    }
}

#[derive(Debug, PartialEq)]
pub struct NotTrue;

impl std::fmt::Display for NotTrue {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("is not true")
    }
}

impl std::error::Error for NotTrue {}

impl TryFrom<bool> for Tautology {
    type Error = NotTrue;

    fn try_from(value: bool) -> Result<Self, Self::Error> {
        if value { Ok(Self) } else { Err(NotTrue) }
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::Tautology, diesel::pg::Pg> for Tautology {
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        diesel::serialize::ToSql::<diesel::sql_types::Bool, diesel::pg::Pg>::to_sql(
            &true,
            &mut out.reborrow(),
        )
    }
}

impl diesel::deserialize::FromSql<crate::schema::sql_types::Tautology, diesel::pg::Pg>
    for Tautology
{
    fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        let value: bool =
            diesel::deserialize::FromSql::<diesel::sql_types::Bool, diesel::pg::Pg>::from_sql(
                bytes,
            )?;
        Self::try_from(value).map_err(|error| format!("a tautology that {error}").into())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn takes_true_and_refuses_false() {
        assert_eq!(
            crate::types::tautology::Tautology::try_from(true).map(|value| *value),
            Ok(true)
        );
        assert_eq!(
            crate::types::tautology::Tautology::try_from(false),
            Err(crate::types::tautology::NotTrue)
        );
    }
}
