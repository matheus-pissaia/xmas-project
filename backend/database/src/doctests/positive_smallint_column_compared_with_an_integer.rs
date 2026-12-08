use diesel::expression_methods::ExpressionMethods as _;

let _ = database::schema::samples::positive_smallint.eq(1_i16);
