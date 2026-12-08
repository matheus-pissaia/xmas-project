use diesel::expression_methods::ExpressionMethods as _;

let _ = database::schema::samples::secret.eq(vec![0_u8; 31]);
