# Reusing registration for another programme

Everything programme-specific lives in four places. Nothing else changes.

1. `worker/index.js`: the `PACKAGES` object (package ids, labels, price per person in USD, min and max people).
2. `wrangler.jsonc` vars: `PAYMENT_DEADLINE` (last instalment date), `RETURN_PATH` (the register page DPO returns to), `MGMT_EMAILS`, `ADMIN_EMAILS`, `MAIL_FROM`.
3. The programme page and its register page, built in `gen_more.py` (PFP 2027 section). Copy that block, change the title, dates, venue, prices and the invitation PDF link.
4. The programme card on `/a/programmes/` (`gen_inner.py`, the programme list) so "Join a programme" lands on it.

Accounts, saved drafts, instalments, DPO payment, proof of payment, invoices, emails and the admin console are shared and need no change.
To keep two programmes open at once, add a `programme` column to `registrations` and filter the admin tables by it.
