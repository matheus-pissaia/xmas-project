# xmas-project

An app that generates AI videos of Santa Claus from the user's input.

## Product (MVP)

Buying a video needs no login. Login exists only for the "my videos" page.

1. The user fills in the request form, including their email, and confirms it on the confirm step.
2. The backend stores the order (email in plaintext) and creates a Stripe checkout with `customer_email` set, then returns its URL.
3. The user pays on Stripe and lands on a static thank-you page. Stripe's email receipts are enabled.
4. Stripe's webhook tells the backend the payment succeeded.
5. The backend queues the generation.
6. A worker generates the video with the external provider and saves it to object storage.
7. The backend emails the user a link, `GET /videos/{token}`. The token is random and stored hashed. The endpoint redirects to a presigned R2 URL that lasts a few minutes.
8. Videos are deleted after 2 years by an R2 lifecycle rule, and the link stops working. The delivery email and the "my videos" page show the expiry date. Support can delete a video sooner if the user asks.

Payment is per video: one checkout per request, with no credits or balance. Generation starts only on the webhook, never on the user's return from checkout.

If generation fails after payment, retry it. When the retries run out, refund the payment through Stripe and email the user.

### My videos

- Login is by email OTP, built in the backend (no auth provider), with codes sent through Resend. Sessions are stored in Postgres, in a cookie that is `HttpOnly`, `Secure` and `SameSite=Lax`.
- There is no users table or sign-up: the verified email is the identity, and the page lists the paid orders with that email (compared case-insensitively), including ones still generating or refunded.
- Codes are 6 random digits, single use, valid for 10 minutes, with at most 5 attempts. Code requests are rate limited per email and per IP.

A user who lost the video email finds the video on this page. A mistyped email on the order is fixed manually by support.

## Later (not in the MVP)

- Google and Apple login.
- A status page after checkout instead of the static thank-you page.

## Services

| Need | Choice |
|---|---|
| Payments | Stripe |
| Email (OTP codes, video links, refund notices) | Resend |
| Video storage | Cloudflare R2 |
| Video generation | External provider, not chosen yet |

## Layout

`backend/` is a Rust service on Postgres, imported from a scaffold. The product features above are the goal, not a description of what is built.
