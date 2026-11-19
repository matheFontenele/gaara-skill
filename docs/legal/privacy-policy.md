# Privacy Policy — Gaara

**Version 1.0-draft · Last updated: [[FIELD: effective date]]**

Gaara is a skill that runs inside an AI agent on your own machine. The person
who sells it to you and the software that analyses your files are not the same
thing, and this policy is written to keep that distinction visible.

**Controller:** [[FIELD: legal entity name]], [[FIELD: CNPJ or CPF]],
[[FIELD: registered address]], Brazil.
**Contact:** [[FIELD: privacy contact]].

**Payments** are processed by Paddle.com Market Ltd., which acts as merchant of
record and is an independent controller of the payment data it collects. What
Paddle collects is governed by Paddle's own privacy notice, shown at checkout.

## 1. What we receive

| Data | When | Why |
|---|---|---|
| Name, email address, country, order identifier | When you buy, from Paddle | To deliver the product, issue the licence, and answer support |
| GitHub account name | Only if you choose repository delivery | To send the invitation |
| The name or email you ask us to put in the licence | At purchase | It is the watermark inside `buyer.json`: it says whose copy this is |
| Emails and files you send to support | When you write to us | To answer. Send redacted evidence, not production data |

We never see your card number. Paddle collects it and passes us an order
identifier.

## 2. What we do not receive

The skill has no telemetry, no analytics and no licence server. It does not
report what it scans, what it finds, or that it ran.

`scripts/license_check.py` verifies a signature offline using the standard
library; it imports no network module and contacts nothing. There is no
heartbeat, no seat counting and no expiry that disables what you already
received.

Your logs, source code, findings and reports stay on your machine unless you
choose to send them to us.

## 3. The AI agent you run

Gaara is instructions and scripts for an agent — Claude Code, Codex, Cursor,
OpenCode, Gemini CLI or similar. Whatever you point that agent at is processed
by the model provider behind it, under **that provider's** terms, not ours. That
can include log excerpts and source files.

This is the largest data flow in the product and it is not ours. If your
material cannot leave your infrastructure, run a locally hosted model; the
skill's scripts are standard-library Python and do not require a hosted agent.

## 4. The one network call the skill can make

`scripts/deps_audit.py --online` sends package names and versions to
[OSV.dev](https://osv.dev) (maintained by Google) to look up advisories. It is
off by default, it is chosen per run, and it goes to OSV, not to us.

Without it, no advisory database is queried and the report declares that gap
instead of implying a clean result. The request contains dependency names and
versions — not your code, your hostnames or your findings.

## 5. Cookies and site analytics

[[FIELD: analytics provider, or "none"]]

The checkout is hosted by Paddle and sets what Paddle needs to process a
payment.

## 6. Why we process it, and on what basis (LGPD art. 7)

- **Performance of a contract** — delivering the product, issuing the licence,
  answering support.
- **Legal obligation** — keeping the tax and invoice records that Brazilian law
  requires, through Paddle.
- **Legitimate interest** — preventing fraud, keeping the delivery channel and
  the licence keys secure, and defending against a claim.
- **Consent**, where none of the above applies and we ask you first.

## 7. Who else sees it

- **Paddle** — payments, invoices, taxes, refunds.
- **[[FIELD: email and transactional provider]]** — sending the delivery email
  and licence.
- **GitHub** — only when you choose repository delivery, and only the account
  name you give us.

We do not sell personal data, and we do not share it for advertising.

## 8. International transfer

Paddle and our email provider may process data outside Brazil. Where that
happens, the transfer relies on the mechanisms in LGPD art. 33 — contractual
clauses with the provider, or a country with an adequacy decision — and the
provider's own safeguards.

## 9. Your rights

Under LGPD you may ask for confirmation that we process your data, access it,
correct it, anonymise or delete it, port it, be told who we share it with, and
withdraw consent. Write to [[FIELD: privacy contact]]; we answer within the
period the law sets.

Deleting your purchase record does not cancel a licence you already hold, and
we may need to keep the tax record that the law requires. You may also complain
to the **ANPD** (Autoridade Nacional de Proteção de Dados).

## 10. Retention and security

| Record | Kept for |
|---|---|
| Purchase, invoice and tax records | [[FIELD: retention for purchase and tax records]] |
| Support email | [[FIELD: retention for support mail]] |
| Licence issuance record (buyer, licence id, date) | As long as a licence may need to be re-issued or verified |

Access to purchase data is limited to [[FIELD: who has access to purchase data]].
Licences are signed with a key held offline; the private key is not on any
server we operate, and losing it does not expose your data — it only stops new
licences from being issued.

## 11. Minors

The product is a development tool and is not intended for use by minors.

## 12. Changes

A material change to this policy is announced at least
[[FIELD: notice period for term changes]] before it takes effect, by email to
the address on your purchase or on this site.
