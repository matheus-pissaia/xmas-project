pub(crate) trait FromWire<W>: Sized {
    fn from_wire(wire: W) -> Result<Self, String>;
}

#[derive(Debug)]
pub(crate) struct FieldError {
    field: &'static str,
    error: String,
}

impl std::fmt::Display for FieldError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} {}", self.field, self.error)
    }
}

pub(crate) fn parse_field<W, T: FromWire<W>>(
    field: &'static str,
    wire: W,
) -> Result<T, FieldError> {
    T::from_wire(wire).map_err(|error| FieldError { field, error })
}

macro_rules! parse {
    ($field:ident) => {
        $crate::parse::parse_field(stringify!($field), $field)
    };
}
pub(crate) use parse;

impl<W, T: FromWire<W>> FromWire<Option<W>> for Option<T> {
    fn from_wire(wire: Option<W>) -> Result<Self, String> {
        wire.map(T::from_wire).transpose()
    }
}

macro_rules! from_wire {
    ($($type:ty: $wire:ty),+ $(,)?) => {
        $(
            impl FromWire<$wire> for $type {
                fn from_wire(wire: $wire) -> Result<Self, String> {
                    Self::try_from(wire).map_err(|error| error.to_string())
                }
            }
        )+
    };
}

from_wire! {
    database::types::NonEmptyText: String,
    database::types::NonEmptyBytea: Vec<u8>,
    database::types::PositiveInteger: i32,
    database::types::PositiveBigint: i64,
    database::types::NonNegativeInteger: i32,
    database::types::NonNegativeBigint: i64,
    database::types::Tautology: bool,
    features::samples::PageSize: u32,
}

macro_rules! from_wire_smallint {
    ($($type:ty),+ $(,)?) => {
        $(
            impl FromWire<i32> for $type {
                fn from_wire(wire: i32) -> Result<Self, String> {
                    let value = i16::try_from(wire)
                        .map_err(|_| "is out of a smallint's range".to_owned())?;
                    Self::try_from(value).map_err(|error| error.to_string())
                }
            }
        )+
    };
}

from_wire_smallint!(database::types::PositiveSmallint, database::types::NonNegativeSmallint);

impl FromWire<String> for database::types::Uuidv7 {
    fn from_wire(wire: String) -> Result<Self, String> {
        wire.parse().map_err(|error: database::types::Uuidv7TextError| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    fn refusal<T: std::fmt::Debug>(parsed: Result<T, crate::parse::FieldError>) -> String {
        parsed.unwrap_err().to_string()
    }

    #[test]
    fn a_field_is_its_type_or_an_error_naming_it() {
        let positive_integer = 1;
        let parsed: database::types::PositiveInteger = parse!(positive_integer).unwrap();
        assert_eq!(*parsed, 1);

        let positive_integer = 0;
        assert_eq!(
            refusal::<database::types::PositiveInteger>(parse!(positive_integer)),
            "positive_integer is not positive"
        );
    }

    #[test]
    fn an_optional_field_is_none_absent_and_parsed_as_the_field_present() {
        let nickname: Option<String> = None;
        let parsed: Option<database::types::NonEmptyText> = parse!(nickname).unwrap();
        assert_eq!(parsed, None);

        let nickname = Some("a".to_owned());
        let parsed: Option<database::types::NonEmptyText> = parse!(nickname).unwrap();
        assert_eq!(parsed.as_deref(), Some("a"));

        let nickname = Some(String::new());
        assert_eq!(
            refusal::<Option<database::types::NonEmptyText>>(parse!(nickname)),
            "nickname is empty"
        );

        let rank = Some(32768);
        let refused = refusal::<Option<database::types::PositiveSmallint>>(parse!(rank));
        assert_eq!(refused, "rank is out of a smallint's range");
    }
}
