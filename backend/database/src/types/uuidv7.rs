#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    diesel::expression::AsExpression,
    diesel::deserialize::FromSqlRow,
)]
#[diesel(sql_type = crate::schema::sql_types::Uuidv7)]
pub struct Uuidv7(uuid::Uuid);

impl std::ops::Deref for Uuidv7 {
    type Target = uuid::Uuid;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Uuidv7 {
    #[must_use]
    pub fn new(at: crate::TransactionAt) -> Self {
        let at = at.get();
        #[expect(clippy::expect_used, reason = "the one time that a version 7 can't hold")]
        let seconds = u64::try_from(at.unix_timestamp()).expect("a time before 1970");
        let uuid =
            uuid::Uuid::new_v7(uuid::Timestamp::from_unix_time(seconds, at.nanosecond(), 0, 0));
        assert!(Self::try_from(uuid).is_ok(), "{uuid}");
        Self(uuid)
    }

    #[must_use]
    pub fn holds_millisecond_of(self, at: time::OffsetDateTime) -> bool {
        let timestamp = self
            .0
            .get_timestamp()
            .unwrap_or_else(|| unreachable!("{}: a version 7 uuid holds a timestamp", self.0));
        let (seconds, subsec_nanos) = timestamp.to_unix();
        let start = i128::from(seconds) * 1_000_000_000 + i128::from(subsec_nanos);
        let at = at.unix_timestamp_nanos();
        at >= start && at < start + 1_000_000
    }
}

const UUID_BYTES: usize = 16;

fn uuid_of_text(text: &str) -> Option<uuid::Uuid> {
    let (braced, mut rest) = match text.as_bytes() {
        [b'{', inner @ ..] => (true, inner),
        whole => (false, whole),
    };
    let mut bytes = [0_u8; UUID_BYTES];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let [high, low, tail @ ..] = rest else {
            return None;
        };
        *byte = hex_digit(*high)? * 16 + hex_digit(*low)?;
        rest = tail;
        let ends_a_group_of_four_digits = index % 2 == 1;
        let more_digits_follow = index + 1 < UUID_BYTES;
        if ends_a_group_of_four_digits
            && more_digits_follow
            && let [b'-', tail @ ..] = rest
        {
            rest = tail;
        }
    }
    if braced {
        rest = rest.strip_prefix(b"}")?;
    }
    if !rest.is_empty() {
        return None;
    }
    Some(uuid::Uuid::from_bytes(bytes))
}

const fn hex_digit(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

#[derive(Debug, PartialEq)]
pub struct NotUuidv7;

impl std::fmt::Display for NotUuidv7 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("is not a version 7 uuid")
    }
}

impl std::error::Error for NotUuidv7 {}

impl TryFrom<uuid::Uuid> for Uuidv7 {
    type Error = NotUuidv7;

    fn try_from(uuid: uuid::Uuid) -> Result<Self, Self::Error> {
        if uuid.get_variant() != uuid::Variant::RFC4122 {
            return Err(NotUuidv7);
        }
        if uuid.get_version_num() != 7 {
            return Err(NotUuidv7);
        }
        Ok(Self(uuid))
    }
}

#[derive(Debug, PartialEq)]
pub enum Uuidv7TextError {
    NotUuid,
    NotUuidv7(NotUuidv7),
}

impl std::fmt::Display for Uuidv7TextError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotUuid => formatter.write_str("is not a uuid"),
            Self::NotUuidv7(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for Uuidv7TextError {}

impl std::str::FromStr for Uuidv7 {
    type Err = Uuidv7TextError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let uuid = uuid_of_text(text).ok_or(Uuidv7TextError::NotUuid)?;
        Self::try_from(uuid).map_err(Uuidv7TextError::NotUuidv7)
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::Uuidv7, diesel::pg::Pg> for Uuidv7 {
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        diesel::serialize::ToSql::<diesel::sql_types::Uuid, diesel::pg::Pg>::to_sql(
            &self.0,
            &mut out.reborrow(),
        )
    }
}

impl diesel::deserialize::FromSql<crate::schema::sql_types::Uuidv7, diesel::pg::Pg> for Uuidv7 {
    fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        let uuid: uuid::Uuid = diesel::deserialize::FromSql::<
            diesel::sql_types::Uuid,
            diesel::pg::Pg,
        >::from_sql(bytes)?;
        Self::try_from(uuid).map_err(|error| format!("a uuidv7 that {error}").into())
    }
}

#[cfg(test)]
mod tests {
    fn uuid(version: u8, variant: u8) -> uuid::Uuid {
        let mut bytes = [0x5a; 16];
        bytes[6] = (version << 4) | 0x0a;
        bytes[8] = variant | 0x05;
        uuid::Uuid::from_bytes(bytes)
    }

    #[test]
    fn takes_version_7_of_rfc_9562_s_variant() {
        let v7 = uuid(7, 0b1000_0000);
        assert_eq!(crate::types::uuidv7::Uuidv7::try_from(v7).map(|value| *value), Ok(v7));
    }

    #[test]
    fn refuses_another_version_and_version_7_of_another_variant() {
        for version in (0..16).filter(|version| *version != 7) {
            assert_eq!(
                crate::types::uuidv7::Uuidv7::try_from(uuid(version, 0b1000_0000)),
                Err(crate::types::uuidv7::NotUuidv7),
                "{version}"
            );
        }
        for variant in [0b0000_0000, 0b1100_0000, 0b1110_0000] {
            assert_eq!(
                crate::types::uuidv7::Uuidv7::try_from(uuid(7, variant)),
                Err(crate::types::uuidv7::NotUuidv7),
                "{variant:#010b}"
            );
        }
        assert_eq!(
            crate::types::uuidv7::Uuidv7::try_from(uuid::Uuid::nil()),
            Err(crate::types::uuidv7::NotUuidv7)
        );
        assert_eq!(
            crate::types::uuidv7::Uuidv7::try_from(uuid::Uuid::max()),
            Err(crate::types::uuidv7::NotUuidv7)
        );
    }

    const NANOSECONDS_SINCE_1970: [i128; 3] =
        [0, 1_762_605_296_123_456_000, 253_402_300_799_999_999_000];

    #[test]
    fn new_makes_a_version_7_of_the_millisecond_of_its_time() {
        for nanoseconds in NANOSECONDS_SINCE_1970 {
            let at = database_runtime::testing::transaction_at(
                time::OffsetDateTime::from_unix_timestamp_nanos(nanoseconds).unwrap(),
            );

            let made = crate::types::uuidv7::Uuidv7::new(at);

            assert_eq!(crate::types::uuidv7::Uuidv7::try_from(*made), Ok(made));
            let (seconds, subsec) = made.get_timestamp().unwrap().to_unix();
            let milliseconds = i128::from(seconds) * 1_000 + i128::from(subsec / 1_000_000);
            assert_eq!(milliseconds, nanoseconds / 1_000_000, "{}", *made);
        }
    }

    #[test]
    fn new_makes_another_each_time_at_the_same_time() {
        let at = database_runtime::testing::transaction_at(
            time::OffsetDateTime::from_unix_timestamp_nanos(NANOSECONDS_SINCE_1970[1]).unwrap(),
        );

        assert_ne!(crate::types::uuidv7::Uuidv7::new(at), crate::types::uuidv7::Uuidv7::new(at));
    }

    #[test]
    #[should_panic = "a time before 1970"]
    fn new_refuses_a_time_before_1970() {
        let at = database_runtime::testing::transaction_at(
            time::OffsetDateTime::from_unix_timestamp_nanos(-1_000).unwrap(),
        );

        let _ = crate::types::uuidv7::Uuidv7::new(at);
    }

    #[test]
    fn holds_millisecond_of_matches_only_times_in_its_millisecond() {
        let base =
            time::OffsetDateTime::from_unix_timestamp_nanos(1_762_605_296_123_000_000).unwrap();
        let id = crate::types::uuidv7::Uuidv7::new(database_runtime::testing::transaction_at(
            base + time::Duration::microseconds(456),
        ));

        assert!(id.holds_millisecond_of(base));
        assert!(id.holds_millisecond_of(base + time::Duration::nanoseconds(999_999)));
        assert!(!id.holds_millisecond_of(base - time::Duration::nanoseconds(1)));
        assert!(!id.holds_millisecond_of(base + time::Duration::milliseconds(1)));

        let far = uuid::Uuid::from_u128(0xffff_ffff_ffff_7000_8000_0000_0000_0000);
        let far = crate::types::uuidv7::Uuidv7::try_from(far).unwrap();
        assert!(!far.holds_millisecond_of(base));
    }
}
