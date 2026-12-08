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
    hash_built_by_hand: fails E0603,
    hash_made_of_a_password: runs,
    password_displayed: fails E0277,
    password_exposed: runs,
    password_formatted_for_debugging: fails E0277,
    rehashed_built_by_hand: fails E0451,
    weaker_built_by_hand: fails E0451,
}
