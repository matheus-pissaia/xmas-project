let hasher = password::Hasher::new(std::num::NonZeroU8::MIN);
let password = password::Password::generate().unwrap();
let hash: password::Hash = hasher.slot().unwrap().hash(&password).unwrap();
drop(hash);
