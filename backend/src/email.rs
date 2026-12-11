#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Email {
    pub to: String,
    pub subject: String,
    pub text: String,
    pub idempotency_key: String,
}

pub type Sending<'sender> =
    std::pin::Pin<Box<dyn Future<Output = Result<(), crate::outbox::Error>> + Send + 'sender>>;

pub trait Mailer: Send + Sync {
    fn send(&self, email: Email) -> Sending<'_>;
}

pub struct Resend {
    client: resend_rs::Resend,
    from: String,
}

impl Resend {
    #[must_use]
    pub fn new(api_key: &str, from: String) -> Self {
        Self { client: resend_rs::Resend::new(api_key), from }
    }
}

impl Mailer for Resend {
    fn send(&self, email: Email) -> Sending<'_> {
        Box::pin(async move {
            let Email { to, subject, text, idempotency_key } = email;
            let options =
                resend_rs::types::CreateEmailBaseOptions::new(self.from.as_str(), [to], subject)
                    .with_text(&text)
                    .with_idempotency_key(&idempotency_key);
            self.client.emails.send(options).await?;
            Ok(())
        })
    }
}
