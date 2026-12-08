#[derive(serde::Serialize, serde::Deserialize)]
struct Sample;

impl scaffold::outbox::Message for Sample {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("sample");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency =
        scaffold::outbox::Concurrency::concurrent(scaffold::outbox::SLOTS_MAX);
}

impl scaffold::outbox::Outside for Sample {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    fn handle(
        _: scaffold::outbox::Context,
        _: scaffold::outbox::MessageId,
        _: Self,
    ) -> impl Future<Output = Result<(), scaffold::outbox::Error>> {
        std::future::ready(Ok(()))
    }
}

const _: scaffold::outbox::Handler = scaffold::outbox::Handler::outside::<Sample>();
