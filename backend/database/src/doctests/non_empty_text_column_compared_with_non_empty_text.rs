use diesel::expression_methods::ExpressionMethods as _;

let text = database::types::NonEmptyText::try_from("typed".to_owned()).unwrap();
let _ = database::schema::samples::non_empty_text.eq(text);
