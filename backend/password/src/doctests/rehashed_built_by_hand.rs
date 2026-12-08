let hasher = password::Hasher::new(std::num::NonZeroU8::MIN);
let hash = hasher.slot().unwrap().hash(&password::Password::generate().unwrap()).unwrap();
drop(password::Rehashed { replaces: String::new(), hash });
