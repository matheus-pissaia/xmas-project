macro_rules! diesel_ids {
    ($($id:ident($integer:ty) as $sql:ident),+ $(,)?) => {
        $(
            #[derive(Debug, Clone, Copy, PartialEq, Eq)]
            #[derive(diesel::expression::AsExpression, diesel::deserialize::FromSqlRow)]
            #[diesel(sql_type = diesel::sql_types::$sql)]
            pub struct $id($integer);

            impl std::ops::Deref for $id {
                type Target = $integer;

                fn deref(&self) -> &Self::Target {
                    &self.0
                }
            }

            impl diesel::deserialize::FromSql<diesel::sql_types::$sql, diesel::pg::Pg> for $id {
                fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
                    diesel::deserialize::FromSql::<
                        diesel::sql_types::$sql,
                        diesel::pg::Pg,
                    >::from_sql(bytes)
                    .map(Self)
                }
            }

            impl diesel::serialize::ToSql<diesel::sql_types::$sql, diesel::pg::Pg> for $id {
                fn to_sql<'bytes>(
                    &'bytes self,
                    out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
                ) -> diesel::serialize::Result {
                    diesel::serialize::ToSql::<diesel::sql_types::$sql, diesel::pg::Pg>::to_sql(
                        &self.0,
                        &mut out.reborrow(),
                    )
                }
            }
        )+
    };
}

diesel_ids!(
    SampleId(i32) as Integer,
    AdminUserId(i32) as Integer,
    AdminSessionId(i64) as BigInt,
    AdminAuthAttemptId(i64) as BigInt,
    AdminTotpEnrolmentId(i64) as BigInt,
    AdminTotpId(i32) as Integer,
    AdminLogId(i64) as BigInt,
    AdminPermissionId(i64) as BigInt,
    AdminPasskeyId(i32) as Integer,
);
