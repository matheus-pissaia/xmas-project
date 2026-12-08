const TRANSACTIONS_MAX: database::Budget = database::Budget::of(1);

pub(super) struct Samples {
    state: crate::state::AppState,
}

impl Samples {
    pub(super) fn new(state: crate::state::AppState) -> Self {
        Self { state }
    }
}

impl From<crate::failure::SampleRefusal> for tonic::Status {
    fn from(refusal: crate::failure::SampleRefusal) -> Self {
        let message = refusal.message();
        match refusal {
            crate::failure::SampleRefusal::NotFound => Self::not_found(message),
            crate::failure::SampleRefusal::ArchivedAlready => Self::failed_precondition(message),
            crate::failure::SampleRefusal::SecretTaken => Self::already_exists(message),
        }
    }
}

fn failure_status(error: &features::samples::Error) -> tonic::Status {
    match crate::failure::SampleFailure::classify(error) {
        crate::failure::SampleFailure::Database(error) => crate::grpc::database_status(error),
        crate::failure::SampleFailure::Internal => {
            tracing::error!(%error, "a sample failed");
            tonic::Status::internal(crate::failure::INTERNAL)
        },
    }
}

#[tonic::async_trait]
impl crate::grpc::whole::public::SamplesService for Samples {
    const CREATE_SAMPLE_TRANSACTIONS: database::Budget = TRANSACTIONS_MAX;

    async fn create_sample(
        &self,
        request: tonic::Request<crate::grpc::whole::public::CreateSampleRequest>,
    ) -> Result<tonic::Response<crate::proto::CreateSampleResponse>, tonic::Status> {
        let crate::grpc::whole::public::CreateSampleRequest {
            non_empty_text,
            non_empty_bytea,
            positive_smallint,
            positive_integer,
            positive_bigint,
            non_negative_smallint,
            non_negative_integer,
            non_negative_bigint,
            tautology,
            uuidv7,
            secret,
            note,
        } = request.into_inner();
        let sample = database::queries::samples::NewSample {
            non_empty_text: crate::parse::parse!(non_empty_text)?,
            non_empty_bytea: crate::parse::parse!(non_empty_bytea)?,
            positive_smallint: crate::parse::parse!(positive_smallint)?,
            positive_integer: crate::parse::parse!(positive_integer)?,
            positive_bigint: crate::parse::parse!(positive_bigint)?,
            non_negative_smallint: crate::parse::parse!(non_negative_smallint)?,
            non_negative_integer: crate::parse::parse!(non_negative_integer)?,
            non_negative_bigint: crate::parse::parse!(non_negative_bigint)?,
            tautology: crate::parse::parse!(tautology)?,
            uuidv7: crate::parse::parse!(uuidv7)?,
        };
        let secret = crate::parse::parse!(secret)?;
        let note = crate::parse::parse!(note)?;

        let (cipher, indexes) = (self.state.cipher.as_ref(), self.state.indexes.as_ref());
        let created =
            features::samples::create(&self.state.database, cipher, indexes, sample, secret, note);
        match created.await {
            Ok(features::samples::CreateOutcome::Created(sample)) => {
                let sample = Some(sample_message(sample.into()));
                Ok(tonic::Response::new(crate::proto::CreateSampleResponse { sample }))
            },
            Ok(features::samples::CreateOutcome::SecretTaken) => {
                Err(crate::failure::SampleRefusal::SecretTaken.into())
            },
            Err(error) => Err(failure_status(&error)),
        }
    }

    const GET_SAMPLE_TRANSACTIONS: database::Budget = TRANSACTIONS_MAX;

    async fn get_sample(
        &self,
        request: tonic::Request<crate::grpc::whole::public::GetSampleRequest>,
    ) -> Result<tonic::Response<crate::proto::GetSampleResponse>, tonic::Status> {
        let crate::grpc::whole::public::GetSampleRequest { public_id } = request.into_inner();
        let public_id = crate::parse::parse!(public_id)?;

        let (cipher, indexes) = (self.state.cipher.as_ref(), self.state.indexes.as_ref());
        match features::samples::get(&self.state.database, cipher, indexes, public_id).await {
            Ok(features::samples::FindOutcome::Found(sample)) => {
                assert_eq!(sample.public_id, public_id);
                let sample = Some(sample_message(sample));
                Ok(tonic::Response::new(crate::proto::GetSampleResponse { sample }))
            },
            Ok(features::samples::FindOutcome::NotFound) => {
                Err(crate::failure::SampleRefusal::NotFound.into())
            },
            Err(error) => Err(failure_status(&error)),
        }
    }

    const LIST_SAMPLES_TRANSACTIONS: database::Budget = TRANSACTIONS_MAX;

    async fn list_samples(
        &self,
        request: tonic::Request<crate::grpc::whole::public::ListSamplesRequest>,
    ) -> Result<tonic::Response<crate::proto::ListSamplesResponse>, tonic::Status> {
        let crate::grpc::whole::public::ListSamplesRequest { page_size, after } =
            request.into_inner();
        let page_size: Option<features::samples::PageSize> = crate::parse::parse!(page_size)?;
        let page_size = page_size.unwrap_or(features::samples::PageSize::MAX);
        let after = crate::parse::parse!(after)?;

        let (cipher, indexes) = (self.state.cipher.as_ref(), self.state.indexes.as_ref());
        match features::samples::list(&self.state.database, cipher, indexes, after, page_size).await
        {
            Ok(page) => {
                let next_after = page.more_after().map(|last| uuid_text(last.public_id));
                Ok(tonic::Response::new(crate::proto::ListSamplesResponse {
                    samples: page.into_rows().into_iter().map(sample_message).collect(),
                    next_after,
                }))
            },
            Err(error) => Err(failure_status(&error)),
        }
    }

    const ARCHIVE_SAMPLE_TRANSACTIONS: database::Budget = TRANSACTIONS_MAX;

    async fn archive_sample(
        &self,
        request: tonic::Request<crate::grpc::whole::public::ArchiveSampleRequest>,
    ) -> Result<tonic::Response<crate::proto::ArchiveSampleResponse>, tonic::Status> {
        let crate::grpc::whole::public::ArchiveSampleRequest { public_id } = request.into_inner();
        let public_id = crate::parse::parse!(public_id)?;

        let (cipher, indexes) = (self.state.cipher.as_ref(), self.state.indexes.as_ref());
        match features::samples::archive(&self.state.database, cipher, indexes, public_id).await {
            Ok(features::samples::ArchiveOutcome::Archived(sample)) => {
                let sample = Some(sample_message(sample.into()));
                Ok(tonic::Response::new(crate::proto::ArchiveSampleResponse { sample }))
            },
            Ok(features::samples::ArchiveOutcome::NotFound) => {
                Err(crate::failure::SampleRefusal::NotFound.into())
            },
            Ok(features::samples::ArchiveOutcome::AlreadyArchived) => {
                Err(crate::failure::SampleRefusal::ArchivedAlready.into())
            },
            Err(error) => Err(failure_status(&error)),
        }
    }

    const WATCH_SAMPLE_TRANSACTIONS: database::Budget = TRANSACTIONS_MAX;

    type WatchSampleStream = tonic::codegen::BoxStream<crate::proto::WatchSampleResponse>;

    async fn watch_sample(
        &self,
        request: tonic::Request<crate::grpc::whole::public::WatchSampleRequest>,
    ) -> Result<tonic::Response<Self::WatchSampleStream>, tonic::Status> {
        let crate::grpc::whole::public::WatchSampleRequest { public_id } = request.into_inner();
        let public_id = crate::parse::parse!(public_id)?;

        let (database, hub) = (&self.state.database, &self.state.sample_watch);
        match features::samples::watch(database, hub, public_id).await {
            Ok(features::watch::Opened::Watching { first, watcher }) => {
                let message = |archived_at: Option<time::OffsetDateTime>| {
                    let archival = Some(match archived_at {
                        None => crate::proto::watch_sample_response::Archival::Active(()),
                        Some(at) => {
                            crate::proto::watch_sample_response::Archival::Archived(timestamp(at))
                        },
                    });
                    crate::proto::WatchSampleResponse { archival }
                };
                Ok(tonic::Response::new(crate::grpc::watched(first, watcher, message)))
            },
            Ok(features::watch::Opened::NotFound) => {
                Err(crate::failure::SampleRefusal::NotFound.into())
            },
            Ok(features::watch::Opened::Refused(features::watch::Refused::Full)) => {
                Err(tonic::Status::resource_exhausted("the server holds as many watches as it can"))
            },
            Ok(features::watch::Opened::Refused(features::watch::Refused::Stopping)) => {
                Err(tonic::Status::unavailable(crate::grpc::WATCH_STOPPING))
            },
            Err(error) => Err(crate::grpc::database_status(&error)),
        }
    }
}

fn uuid_text(uuid: database::types::Uuidv7) -> String {
    uuid.hyphenated().to_string()
}

fn timestamp(at: time::OffsetDateTime) -> prost_types::Timestamp {
    #[expect(clippy::expect_used, reason = "a second has fewer nanoseconds than an i32 holds")]
    let nanoseconds = i32::try_from(at.nanosecond()).expect("below 10^9");
    prost_types::Timestamp { seconds: at.unix_timestamp(), nanos: nanoseconds }
}

fn sample_message(sample: features::samples::Sample) -> crate::proto::Sample {
    let features::samples::Sample {
        public_id,
        created_at,
        archived_at,
        secret,
        note,
        values:
            database::queries::samples::NewSample {
                non_empty_text,
                non_empty_bytea,
                positive_smallint,
                positive_integer,
                positive_bigint,
                non_negative_smallint,
                non_negative_integer,
                non_negative_bigint,
                tautology,
                uuidv7,
            },
    } = sample;

    let archival = Some(match archived_at {
        None => crate::proto::sample::Archival::Active(()),
        Some(at) => crate::proto::sample::Archival::Archived(timestamp(at)),
    });
    crate::proto::Sample {
        public_id: uuid_text(public_id),
        non_empty_text: non_empty_text.into_string(),
        non_empty_bytea: non_empty_bytea.into_vec(),
        positive_smallint: (*positive_smallint).into(),
        positive_integer: *positive_integer,
        positive_bigint: *positive_bigint,
        non_negative_smallint: (*non_negative_smallint).into(),
        non_negative_integer: *non_negative_integer,
        non_negative_bigint: *non_negative_bigint,
        tautology: *tautology,
        uuidv7: uuid_text(uuidv7),
        created_at: Some(timestamp(created_at)),
        secret: secret.into_string(),
        note: note.map(database::types::NonEmptyText::into_string),
        archival,
    }
}
