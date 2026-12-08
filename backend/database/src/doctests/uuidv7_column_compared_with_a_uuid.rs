use diesel::expression_methods::ExpressionMethods as _;

let _ = database::schema::samples::uuidv7.eq(uuid::Uuid::nil());
