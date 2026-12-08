macro_rules! doctests {
    (@kind runs) => {
        ""
    };
    (@kind compiles) => {
        "no_run"
    };
    (@kind fails $code:ident) => {
        concat!("compile_fail,", stringify!($code))
    };
    ($($name:ident: $kind:ident $($code:ident)?,)+) => {
        $(
            #[allow(non_camel_case_types)]
            #[doc = concat!(
                "```",
                doctests!(@kind $kind $($code)?),
                "\n",
                include_str!(concat!("doctests/", stringify!($name), ".rs")),
                "```",
            )]
            pub struct $name;
        )+
    };
}

doctests! {
    active_admin_built_by_hand: fails E0451,
    admin_created_with_a_password_hash: runs,
    admin_created_with_a_str_for_its_password_hash: fails E0308,
    address_column_compared_with_text: fails E0277,
    address_in_kebab_case: runs,
    address_not_in_kebab_case: fails E0080,
    blind_index_built_by_hand: fails E0423,
    blind_index_built_from_bytes: fails E0277,
    blind_index_column_compared_with_bytes: fails E0277,
    blind_index_column_written_and_read_as_its_kind: runs,
    claimed_run_built_by_hand: fails E0451,
    commit_inside_a_transaction: fails E0599,
    cron_error_column_compared_with_non_empty_text: fails E0277,
    cron_key_column_compared_with_text: fails E0277,
    cron_key_in_kebab_case: runs,
    cron_key_not_in_kebab_case: fails E0080,
    database_in_pool_crate: fails E0425,
    each_column_compared_with_its_type: runs,
    email_blind_index_column_set_to_a_secret_s: fails E0277,
    get_one_of_a_select: fails E0277,
    get_one_returning_a_column: runs,
    get_one_returning_nothing: fails E0277,
    hold_built_by_hand: fails E0451,
    listener_in_pool_crate: fails E0425,
    load_at_most_of_columns_into_a_struct: fails E0277,
    load_one_of_a_selection_and_of_a_count: runs,
    load_one_of_a_table_into_a_struct: fails E0277,
    lock_in_pool_crate: fails E0433,
    message_id_built_by_hand: fails E0603,
    non_empty_bytea_built_by_hand: fails E0423,
    non_empty_bytea_column_compared_with_bytes: fails E0277,
    non_empty_text_built_by_hand: fails E0423,
    non_empty_text_column_compared_with_a_str: fails E0277,
    non_empty_text_column_compared_with_non_empty_text: runs,
    non_negative_bigint_built_by_hand: fails E0423,
    non_negative_bigint_column_compared_with_an_integer: fails E0277,
    non_negative_integer_built_by_hand: fails E0423,
    non_negative_integer_column_compared_with_an_integer: fails E0277,
    non_negative_smallint_built_by_hand: fails E0423,
    non_negative_smallint_column_compared_with_an_integer: fails E0277,
    outbox_error_column_compared_with_non_empty_text: fails E0277,
    policy_of_more_tries_than_the_outbox_takes: fails E0080,
    policy_of_the_most_tries_the_outbox_takes: runs,
    pool_acquires_a_lock: fails E0599,
    pool_built_by_hand: fails E0599,
    pool_closes: fails E0599,
    pool_listens: fails E0599,
    positive_bigint_built_by_hand: fails E0423,
    positive_bigint_column_compared_with_an_integer: fails E0277,
    positive_bigint_column_compared_with_non_negative_bigint: fails E0277,
    positive_integer_built_by_hand: fails E0423,
    positive_integer_column_compared_with_an_integer: fails E0277,
    positive_smallint_built_by_hand: fails E0423,
    positive_smallint_column_compared_with_an_integer: fails E0277,
    recorded_sign_in_used_twice: fails E0382,
    regular_column_read_as_sensitive: fails E0277,
    regular_column_set_to_sensitive: fails E0277,
    regular_column_written_and_read_as_regular: runs,
    returning_columns_into_a_struct: fails E0277,
    rooms_built_by_hand: fails E0451,
    sample_id_built_by_hand: fails E0423,
    sample_id_converted_from_an_integer: fails E0277,
    sample_note_sealed_as_sensitive: fails E0308,
    sample_secret_sealed_as_regular: fails E0308,
    sample_secret_sealed_as_sensitive_and_note_as_regular: runs,
    sealed_bytea_built_by_hand: fails E0423,
    sealed_column_compared_with_bytes: fails E0277,
    secret_blind_index_column_read_as_an_email_s: fails E0277,
    secret_blind_index_column_set_to_an_email_s: fails E0277,
    select_and_return_a_struct_as_selectable: runs,
    tautology_column_compared_with_a_bool: fails E0277,
    time_to_live_of_part_of_a_second: fails E0080,
    time_to_live_of_whole_seconds: runs,
    update_on_a_read_connection: fails E0308,
    update_on_a_write_connection: runs,
    uuidv7_built_by_hand: fails E0423,
    uuidv7_column_compared_with_a_uuid: fails E0277,
    write_from_a_spawned_task: compiles,
}
