use tracing_opentelemetry::OpenTelemetrySpanExt as _;

#[derive(Clone, Copy)]
pub enum Operation {
    Select,
    Insert,
    Update,
    Delete,
}

impl Operation {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Select => "SELECT",
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ErrorType {
    UniqueViolation,
    ForeignKeyViolation,
    UnableToSendCommand,
    SerializationFailure,
    ReadOnlyTransaction,
    RestrictViolation,
    NotNullViolation,
    CheckViolation,
    ExclusionViolation,
    ClosedConnection,
    InFailedSqlTransaction,
    Unknown,
    QueryBuilder,
    Serialization,
    Deserialization,
    RowCount,
    Other,
}

impl ErrorType {
    pub(crate) fn classify(refusal: &crate::error::Refusal) -> Self {
        match refusal {
            crate::error::Refusal::Query(diesel::result::Error::DatabaseError(kind, _)) => {
                Self::refused(*kind)
            },
            crate::error::Refusal::Query(diesel::result::Error::QueryBuilderError(_)) => {
                Self::QueryBuilder
            },
            crate::error::Refusal::Query(diesel::result::Error::SerializationError(_)) => {
                Self::Serialization
            },
            crate::error::Refusal::Query(diesel::result::Error::DeserializationError(_)) => {
                Self::Deserialization
            },
            crate::error::Refusal::Query(_) => Self::Other,
            crate::error::Refusal::Aborted {
                first: _,
                own: diesel::result::DatabaseErrorKind::Unknown,
            } => Self::InFailedSqlTransaction,
            crate::error::Refusal::Aborted { first: _, own } => Self::refused(*own),
            crate::error::Refusal::RowCount { .. } => Self::RowCount,
        }
    }

    fn refused(kind: diesel::result::DatabaseErrorKind) -> Self {
        match kind {
            diesel::result::DatabaseErrorKind::UniqueViolation => Self::UniqueViolation,
            diesel::result::DatabaseErrorKind::ForeignKeyViolation => Self::ForeignKeyViolation,
            diesel::result::DatabaseErrorKind::UnableToSendCommand => Self::UnableToSendCommand,
            diesel::result::DatabaseErrorKind::SerializationFailure => Self::SerializationFailure,
            diesel::result::DatabaseErrorKind::ReadOnlyTransaction => Self::ReadOnlyTransaction,
            diesel::result::DatabaseErrorKind::RestrictViolation => Self::RestrictViolation,
            diesel::result::DatabaseErrorKind::NotNullViolation => Self::NotNullViolation,
            diesel::result::DatabaseErrorKind::CheckViolation => Self::CheckViolation,
            diesel::result::DatabaseErrorKind::ExclusionViolation => Self::ExclusionViolation,
            diesel::result::DatabaseErrorKind::ClosedConnection => Self::ClosedConnection,
            _ => Self::Unknown,
        }
    }

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::UniqueViolation => "unique_violation",
            Self::ForeignKeyViolation => "foreign_key_violation",
            Self::UnableToSendCommand => "unable_to_send_command",
            Self::SerializationFailure => "serialization_failure",
            Self::ReadOnlyTransaction => "read_only_transaction",
            Self::RestrictViolation => "restrict_violation",
            Self::NotNullViolation => "not_null_violation",
            Self::CheckViolation => "check_violation",
            Self::ExclusionViolation => "exclusion_violation",
            Self::ClosedConnection => "closed_connection",
            Self::InFailedSqlTransaction => "in_failed_sql_transaction",
            Self::Unknown => "unknown",
            Self::QueryBuilder => "query_builder",
            Self::Serialization => "serialization",
            Self::Deserialization => "deserialization",
            Self::RowCount => "row_count",
            Self::Other => "_OTHER",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Call {
    operation: Operation,
    site: &'static std::panic::Location<'static>,
}

impl Call {
    #[track_caller]
    pub(crate) fn here(operation: Operation) -> Self {
        Self { operation, site: std::panic::Location::caller() }
    }

    pub(crate) const fn operation(self) -> Operation {
        self.operation
    }

    pub(crate) fn answered(self, sent: std::time::Instant) -> Answered {
        Answered { call: self, seconds: sent.elapsed().as_secs_f64() }
    }

    pub(crate) fn attributes(self, failure: Option<ErrorType>) -> Vec<opentelemetry::KeyValue> {
        let mut attributes = Vec::with_capacity(5);
        attributes.extend([
            opentelemetry::KeyValue::new("code.file.path", self.site.file()),
            opentelemetry::KeyValue::new("code.line.number", i64::from(self.site.line())),
            opentelemetry::KeyValue::new("code.column.number", i64::from(self.site.column())),
        ]);
        if let Some(failure) = failure {
            attributes.push(opentelemetry::KeyValue::new("error.type", failure.name()));
        }
        attributes
    }
}

#[must_use = "a statement records nothing until its method's outcome is recorded"]
pub(crate) struct Answered {
    call: Call,
    seconds: f64,
}

impl Answered {
    pub(crate) fn record(
        self,
        metrics: &crate::metrics::Metrics,
        refusal: Option<&crate::error::Refusal>,
    ) {
        let failure = refusal.map(ErrorType::classify);
        metrics.operation(self.call, self.seconds, failure);
        let mut attributes = self.call.attributes(failure);
        attributes.push(opentelemetry::KeyValue::new("db.client.operation.duration", self.seconds));
        tracing::Span::current().add_event(self.call.operation.name(), attributes);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_error_is_typed_by_its_kind() {
        let refused = |kind| {
            crate::error::Refusal::Query(diesel::result::Error::DatabaseError(
                kind,
                Box::new(String::new()),
            ))
        };
        let own = || Box::<dyn std::error::Error + Send + Sync>::from("diesel's own");
        let aborted = |own| crate::error::Refusal::Aborted {
            first: diesel::result::DatabaseErrorKind::UniqueViolation,
            own,
        };
        for (refusal, kind) in [
            (refused(diesel::result::DatabaseErrorKind::UniqueViolation), "unique_violation"),
            (
                refused(diesel::result::DatabaseErrorKind::ForeignKeyViolation),
                "foreign_key_violation",
            ),
            (
                refused(diesel::result::DatabaseErrorKind::UnableToSendCommand),
                "unable_to_send_command",
            ),
            (
                refused(diesel::result::DatabaseErrorKind::SerializationFailure),
                "serialization_failure",
            ),
            (
                refused(diesel::result::DatabaseErrorKind::ReadOnlyTransaction),
                "read_only_transaction",
            ),
            (refused(diesel::result::DatabaseErrorKind::RestrictViolation), "restrict_violation"),
            (refused(diesel::result::DatabaseErrorKind::NotNullViolation), "not_null_violation"),
            (refused(diesel::result::DatabaseErrorKind::CheckViolation), "check_violation"),
            (refused(diesel::result::DatabaseErrorKind::ExclusionViolation), "exclusion_violation"),
            (refused(diesel::result::DatabaseErrorKind::ClosedConnection), "closed_connection"),
            (refused(diesel::result::DatabaseErrorKind::Unknown), "unknown"),
            (
                crate::error::Refusal::Query(diesel::result::Error::QueryBuilderError(own())),
                "query_builder",
            ),
            (
                crate::error::Refusal::Query(diesel::result::Error::SerializationError(own())),
                "serialization",
            ),
            (
                crate::error::Refusal::Query(diesel::result::Error::DeserializationError(own())),
                "deserialization",
            ),
            (crate::error::Refusal::Query(diesel::result::Error::NotFound), "_OTHER"),
            (aborted(diesel::result::DatabaseErrorKind::Unknown), "in_failed_sql_transaction"),
            (
                aborted(diesel::result::DatabaseErrorKind::UnableToSendCommand),
                "unable_to_send_command",
            ),
            (
                crate::error::Refusal::RowCount {
                    expected: 1..=1,
                    found: crate::Found::Exactly(0),
                },
                "row_count",
            ),
        ] {
            assert_eq!(crate::call::ErrorType::classify(&refusal).name(), kind, "{refusal:?}");
        }
    }
}
