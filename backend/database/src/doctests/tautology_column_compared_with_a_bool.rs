use diesel::expression_methods::ExpressionMethods as _;

let _ = database::schema::samples::tautology.eq(true);
