let token = features::admin_sessions::Token::from_text(&"A".repeat(43)).unwrap();
drop(format!("{token:?}"));
