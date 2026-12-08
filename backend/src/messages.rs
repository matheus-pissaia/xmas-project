impl crate::outbox::Outside for features::samples::Created {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "a stand-in for a call outside, which a copy's handler awaits"
    )]
    async fn handle(
        _context: crate::outbox::Context,
        id: crate::outbox::MessageId,
        created: Self,
    ) -> Result<(), crate::outbox::Error> {
        let public_id = created.public_id;
        tracing::info!(message.id = %*id, sample.public_id = %public_id, "a sample was created");
        Ok(())
    }
}

pub static HANDLERS: &[crate::outbox::Handler] =
    &[crate::outbox::Handler::outside::<features::samples::Created>()];
