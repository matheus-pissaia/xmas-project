let password = password::Password::generate().unwrap();
drop(format!("{password:?}"));
