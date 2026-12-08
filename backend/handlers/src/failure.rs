pub(crate) const INTERNAL: &str = "internal error";

#[derive(Clone, Copy)]
pub(crate) enum DatabaseFailure {
    Unavailable,
    Conflicted,
    CommitUnknown,
    Internal,
}

impl DatabaseFailure {
    pub(crate) fn classify(error: &database::Error) -> Self {
        match error {
            database::Error::Pool(_) => Self::Unavailable,
            database::Error::Query(_) | database::Error::Aborted(_)
                if error.is_serialization_failure() =>
            {
                Self::Conflicted
            },
            database::Error::CommitUnknown(_) => Self::CommitUnknown,
            database::Error::Query(_)
            | database::Error::Aborted(_)
            | database::Error::RowCount { .. } => Self::Internal,
        }
    }

    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::Unavailable => "the database is unavailable, try again",
            Self::Conflicted => "the request conflicted with others, try again",
            Self::CommitUnknown => "the change may or may not have been made",
            Self::Internal => INTERNAL,
        }
    }
}

pub(crate) enum SampleFailure<'error> {
    Database(&'error database::Error),
    Internal,
}

impl SampleFailure<'_> {
    pub(crate) const fn classify(error: &features::samples::Error) -> SampleFailure<'_> {
        match error {
            features::samples::Error::Database(error) => SampleFailure::Database(error),
            features::samples::Error::Seal(_)
            | features::samples::Error::Open(_)
            | features::samples::Error::NotText(_)
            | features::samples::Error::TagNotSecret
            | features::samples::Error::PublicIdNotCreatedAt
            | features::samples::Error::ArchivedBeforeCreated => SampleFailure::Internal,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum SampleRefusal {
    NotFound,
    ArchivedAlready,
    SecretTaken,
}

impl SampleRefusal {
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::NotFound => "no sample has that public_id",
            Self::ArchivedAlready => "the sample is archived already",
            Self::SecretTaken => "another sample has that secret",
        }
    }
}
