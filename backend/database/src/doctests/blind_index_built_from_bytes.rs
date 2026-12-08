let _ = database::types::BlindIndex::<blind_index::UserEmailLowerBlindIndex>::try_from(vec![
    0;
    blind_index::TAG_BYTES
]);
