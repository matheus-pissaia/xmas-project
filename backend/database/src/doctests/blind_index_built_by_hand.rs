let _ = database::types::BlindIndex::<blind_index::KeyCheckBlindIndex>(
    [0; blind_index::TAG_BYTES],
    std::marker::PhantomData,
);
