let password = password::Password::generate().unwrap();
drop(std::hint::black_box(password.expose()));
