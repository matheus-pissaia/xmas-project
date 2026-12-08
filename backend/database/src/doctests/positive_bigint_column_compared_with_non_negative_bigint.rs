use diesel::expression_methods::ExpressionMethods as _;

let zero = database::types::NonNegativeBigint::try_from(0).unwrap();
let _ = database::schema::samples::positive_bigint.eq(zero);
