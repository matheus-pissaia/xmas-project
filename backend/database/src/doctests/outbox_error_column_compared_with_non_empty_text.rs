use diesel::expression_methods::ExpressionMethods as _;

let text = database::types::NonEmptyText::try_from("refused".to_owned()).unwrap();
let _ = database::schema::outbox::last_error.eq(text);
