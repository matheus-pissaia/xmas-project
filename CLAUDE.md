# xmas-project

An app that generates AI videos of Santa Claus from the user's input.

## Product

1. The user logs in without a password: email OTP, Google or Apple.
2. The user requests a video by filling in a form.
3. The backend creates a Stripe checkout and returns its URL.
4. The user pays on Stripe.
5. Stripe's webhook tells the backend the payment succeeded.
6. The backend queues the generation.
7. A worker generates the video with the external provider and saves it to object storage.
8. The backend makes the video available to the user.

Payment is per video: one checkout per request, with no credits or balance. Generation starts only on the webhook, never on the user's return from checkout.

If generation fails after payment, retry it. When the retries run out, refund the payment through Stripe and email the user.

## Services

| Need | Choice |
|---|---|
| Payments | Stripe |
| Email (OTP and other notifications) | Resend |
| Video storage | Cloudflare R2 |
| Video generation | External provider, not chosen yet |
| Social login | Google and Apple only, for now |

## Layout

`backend/` is a Rust service on Postgres, imported from a scaffold. The product features above are the goal, not a description of what is built.
