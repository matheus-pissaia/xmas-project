use diesel::expression_methods::ExpressionMethods as _;

let _ = database::schema::samples::positive_integer.eq(1_i32);
