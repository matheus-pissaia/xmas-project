pub(crate) const MIGRATE_WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MigrateWait(std::time::Duration);

impl MigrateWait {
    pub(crate) const fn get(self) -> std::time::Duration {
        self.0
    }
}

impl std::str::FromStr for MigrateWait {
    type Err = MigrateWaitError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let seconds: u64 = text.parse().map_err(|_| MigrateWaitError::NotSeconds)?;
        if seconds == 0 {
            return Err(MigrateWaitError::Zero);
        }
        if seconds > MIGRATE_WAIT_MAX.as_secs() {
            return Err(MigrateWaitError::PastMax);
        }
        Ok(Self(std::time::Duration::from_secs(seconds)))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MigrateWaitError {
    NotSeconds,
    Zero,
    PastMax,
}

impl std::fmt::Display for MigrateWaitError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSeconds => formatter.write_str("a whole number of seconds"),
            Self::Zero => formatter.write_str("at least 1, so that the lock can be waited for"),
            Self::PastMax => write!(
                formatter,
                "at most {}, past which a rollout has failed anyway",
                MIGRATE_WAIT_MAX.as_secs()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_migrate_wait_is_whole_seconds_from_one_to_its_most() {
        assert_eq!("1".parse(), Ok(crate::migrate::MigrateWait(std::time::Duration::from_secs(1))));
        assert_eq!(
            crate::migrate::MIGRATE_WAIT_MAX.as_secs().to_string().parse(),
            Ok(crate::migrate::MigrateWait(crate::migrate::MIGRATE_WAIT_MAX))
        );
        assert_eq!(
            "0".parse::<crate::migrate::MigrateWait>(),
            Err(crate::migrate::MigrateWaitError::Zero)
        );
        let past = (crate::migrate::MIGRATE_WAIT_MAX.as_secs() + 1).to_string();
        assert_eq!(
            past.parse::<crate::migrate::MigrateWait>(),
            Err(crate::migrate::MigrateWaitError::PastMax)
        );
        for text in ["-1", "1.5", "1s", " 1", ""] {
            assert_eq!(
                text.parse::<crate::migrate::MigrateWait>(),
                Err(crate::migrate::MigrateWaitError::NotSeconds),
                "{text}"
            );
        }
    }
}
