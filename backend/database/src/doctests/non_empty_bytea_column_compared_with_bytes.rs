use diesel::expression_methods::ExpressionMethods as _;

let _ = database::schema::samples::non_empty_bytea.eq(vec![1_u8]);
