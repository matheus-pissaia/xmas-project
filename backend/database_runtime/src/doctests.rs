macro_rules! doctests {
    (@kind runs) => {
        ""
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
    closer_cannot_be_cloned: fails E0277,
    database_cannot_acquire: fails E0599,
    database_cannot_close: fails E0599,
    pool_name_in_kebab_case: runs,
    pool_name_not_in_kebab_case: fails E0080,
}
