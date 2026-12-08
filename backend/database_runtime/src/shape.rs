impl<T: diesel::Selectable<diesel::pg::Pg>> crate::connection::sealed::Shape
    for diesel::dsl::AsSelect<T, diesel::pg::Pg>
{
}

impl<T: crate::connection::sealed::Shape> crate::connection::sealed::Shape
    for diesel::sql_types::Nullable<T>
{
}

macro_rules! shapes_of_one_value {
    ($($type:ty),+ $(,)?) => {
        $(impl crate::connection::sealed::Shape for $type {})+
    };
}

shapes_of_one_value!(
    diesel::sql_types::Bool,
    diesel::sql_types::SmallInt,
    diesel::sql_types::Integer,
    diesel::sql_types::BigInt,
    diesel::sql_types::Text,
    diesel::sql_types::Bytea,
    diesel::sql_types::Timestamptz,
    diesel::sql_types::Uuid
);
