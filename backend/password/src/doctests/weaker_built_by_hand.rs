let password = password::Password::generate().unwrap();
drop(password::Weaker { password, stored: String::new() });
