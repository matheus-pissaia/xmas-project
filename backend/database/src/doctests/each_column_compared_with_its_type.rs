use diesel::expression_methods::ExpressionMethods as _;

let v7 = uuid::Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0000);
let sealed = |id: u8| [vec![0, id], vec![0; 29]].concat();
let indexes = blind_index::Indexes::new(
    &"QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQg=="
        .parse()
        .unwrap(),
);
let tag = blind_index::SampleSecretLowerBlindIndex::generate(&indexes, "a");
let _ =
    (
        database::schema::samples::non_empty_text
            .eq(database::types::NonEmptyText::try_from("a".to_owned()).unwrap()),
        database::schema::samples::non_empty_bytea
            .eq(database::types::NonEmptyBytea::try_from(vec![0]).unwrap()),
        database::schema::samples::secret
            .eq(database::types::SealedBytea::<seal::Sensitive>::try_from(sealed(1)).unwrap()),
        database::schema::samples::note
            .eq(database::types::SealedBytea::<seal::Regular>::try_from(sealed(2)).unwrap()),
        database::schema::samples::secret_blind_index.eq(database::types::BlindIndex::from(&tag)),
        database::schema::samples::positive_smallint
            .eq(database::types::PositiveSmallint::try_from(1).unwrap()),
        database::schema::samples::positive_integer
            .eq(database::types::PositiveInteger::try_from(1).unwrap()),
        database::schema::samples::positive_bigint
            .eq(database::types::PositiveBigint::try_from(1).unwrap()),
        database::schema::samples::non_negative_smallint
            .eq(database::types::NonNegativeSmallint::try_from(0).unwrap()),
        database::schema::samples::non_negative_integer
            .eq(database::types::NonNegativeInteger::try_from(0).unwrap()),
        database::schema::samples::non_negative_bigint
            .eq(database::types::NonNegativeBigint::try_from(0).unwrap()),
        database::schema::samples::tautology.eq(database::types::Tautology),
        database::schema::samples::uuidv7.eq(database::types::Uuidv7::try_from(v7).unwrap()),
    );
