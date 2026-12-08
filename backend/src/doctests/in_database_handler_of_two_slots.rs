#[derive(serde::Serialize, serde::Deserialize)]
struct Sample;

impl scaffold::outbox::Message for Sample {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("sample");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency =
        scaffold::outbox::Concurrency::concurrent(2);
}

impl scaffold::outbox::InDatabase for Sample {
    fn handle(
        _: &mut database::WriteConnection<'_>,
        _: scaffold::outbox::MessageId,
        _: &Self,
    ) -> impl Future<Output = Result<(), database::Error>> {
        std::future::ready(Ok(()))
    }
}

const _: scaffold::outbox::Handler = scaffold::outbox::Handler::in_database::<Sample>();
