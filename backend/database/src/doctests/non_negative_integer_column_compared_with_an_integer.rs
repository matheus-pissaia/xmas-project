use diesel::expression_methods::ExpressionMethods as _;

let _ = database::schema::samples::non_negative_integer.eq(0_i32);
