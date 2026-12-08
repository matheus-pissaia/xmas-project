use diesel::expression_methods::ExpressionMethods as _;

let _ = database::schema::samples::non_negative_bigint.eq(0_i64);
