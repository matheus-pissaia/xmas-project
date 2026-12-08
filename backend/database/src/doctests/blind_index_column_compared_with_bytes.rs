use diesel::expression_methods::ExpressionMethods as _;

let _ = database::schema::samples::secret_blind_index.eq([0_u8; 32]);
