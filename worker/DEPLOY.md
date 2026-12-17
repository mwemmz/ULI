# PFP registration: deploy notes

Repo layout: the site is the repo root. The registration Worker is in `worker/` (config `worker/wrangler.jsonc`, assets directory `..`). The root `.assetsignore` keeps `worker` out of the public files. Run every command below from inside `worker/`. The Worker is named `uli`, the same as the live site, so there is one address. In the Cloudflare dashboard, open the `uli` Worker, then Settings, then Build, set Root directory to `worker` and Deploy command to `npx wrangler deploy`. The existing static deploy is untouched because there is no `wrangler.jsonc` at the repo root.

1. Create the database: `npx wrangler d1 create uli-registrations`, paste the id into `wrangler.jsonc` (in `worker/`).
2. Apply the schema: `npx wrangler d1 execute uli-registrations --remote --file=schema.sql`.
3. Secrets (never commit): `npx wrangler secret put DPO_COMPANY_TOKEN` and `npx wrangler secret put DPO_SERVICE_TYPE` with a test company token and its service type from the DPO document.
4. Email: add a Cloudflare send_email binding named EMAIL and a MAIL_FROM var. Until then every email is stored in the `outbox` table.
5. Deploy, then run a full test payment on the test link. Do not approve mobile money prompts.


## Email with Resend
1. Create a Resend account and verify the sending domain (or use their test sender while testing).
2. `npx wrangler secret put RESEND_API_KEY`.
3. In `wrangler.jsonc` set `MAIL_FROM`, for example `Ubuntu.Lab <registrations@your-verified-domain>`.
Without both, emails are only stored in the `outbox` table and nothing is sent.

## Payment settings
`PAYMENT_DEADLINE` in `wrangler.jsonc` (default 2027-02-28) is the date the final payment is due. Instalment dates are spread evenly from today to that date.
After changing the schema, run the schema file again; it only adds missing tables.

## Sign in and confirmation codes

Sign in and sign up live on `/a/login/`. A new account needs a first name, last name, email and password. A 6 digit code is emailed (via Resend) to confirm the email, then the person is signed in and sent back to the page they came from.

`OTP_ON_SCREEN` in `wrangler.jsonc` is "1" for the test link only. It shows the code on screen because emails are not sent until Resend is set up. Before real use, set it to "" and set `RESEND_API_KEY` and `MAIL_FROM`.

After updating, run the schema again from `worker/` to add the `pending` table (safe to repeat): `npx wrangler d1 execute uli-registrations --remote --file=schema.sql`.
