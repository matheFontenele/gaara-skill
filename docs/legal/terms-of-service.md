# Terms of Service — Gaara

**Version 1.0-draft · Last updated: [[FIELD: effective date]]**

These terms are between you ("you", "the buyer") and [[FIELD: legal entity name]],
[[FIELD: CNPJ or CPF]], with its registered address at [[FIELD: registered address]],
Brazil ("we", "the seller"). Contact: [[FIELD: support email]].

Payments are processed by **Paddle.com Market Ltd.**, which acts as merchant of
record for every purchase. Paddle handles the transaction, the invoice and the
taxes; the licence to use the software is granted by us under these terms and
the [`LICENSE`](../../LICENSE) file that ships in the package. If these terms and
`LICENSE` ever disagree, `LICENSE` governs the licence and these terms govern
the sale.

## 1. What you are buying

A non-exclusive, non-transferable, non-sublicensable licence to use the Gaara
skill for the number of seats you purchased. Gaara is a set of instructions and
read-only analysis scripts for an AI agent: it reads logs, configuration and
source code that **you** point it at, and produces a report.

It is not a service, not an audit, and **not a security certification**. What it
does for your system is described in section 6, and that description is part of
the product, not a disclaimer bolted on at the end.

## 2. Acceptance

Completing a purchase, or installing the package, means you accept these terms
and `LICENSE`. If you do not accept them, do not install the product and request
a refund under the [refund policy](refund-policy.md).

## 3. Delivery

The package is delivered in one of two ways, depending on how you work:

- a private repository invitation, sent to the account you provide; or
- a signed archive (`gaara-<version>.tar.gz`) plus its `.sha256` and a
  `buyer.json` licence file.

Delivery happens within [[FIELD: delivery time after payment]] of the payment
clearing. If it does not arrive, write to [[FIELD: support email]] before buying
again.

You are responsible for keeping your copy, and any licence file issued to you,
out of public repositories and public file shares.

## 4. Price, taxes and currency

Prices are listed in US dollars. The amount you pay, the currency you are
charged in and any local taxes are shown by Paddle at checkout; Paddle is
responsible for collecting and remitting them. Conversion to your local
currency, where it happens, is done by Paddle or by your card issuer, and is not
controlled by us.

Current prices:

| Edition | Seats | Price |
|---|---|---|
| Developer | 1 | US$ 39 |
| Practice | 5 | US$ 499 |
| Practice | 15 | US$ 999 |

Prices may change. The price shown at the moment of your purchase is the one
that applies to it.

## 5. Updates

Every purchase includes updates for twelve months from the purchase date. After
that window, you keep the last version you received and may keep using it under
the same licence, for as long as you comply with it. Renewals, if offered, are
priced below a new purchase.

A purchase does not promise a specific feature, a release schedule, or
compatibility with a future version of any agent or operating system.

## 6. What Gaara does not promise

This section exists because the product is sold to people who cannot audit its
output, and a vague warranty would be worse than none.

- **Zero findings is not a clean bill of health.** Every report opens with what
  was *not* checked. Read that section before the findings. A report that found
  nothing means the checks that ran found nothing.
- **The scanners are static and offline by default.** They read files you give
  them. They do not exploit, fuzz, send traffic to your application, or observe
  a running system. A route with no visible authentication check may still be
  protected by middleware the scanner does not follow.
- **Dependency data is a snapshot.** Without `--online` no advisory database is
  queried and the report says so. Even with it, a package with no published
  advisory is not proven safe, only currently unlisted.
- **You remain responsible for your system.** Approving an action, running a
  command, or deciding to ignore a finding is your decision, and the reports are
  written to make that decision yours rather than the software's.

We do not warrant that the product will find any particular problem, or that
following its recommendations will prevent any particular incident.

## 7. Licence restrictions

You may:

- install and use the skill on the number of seats you purchased;
- use it on your own systems and on systems you are engaged to work on, within
  those seats;
- keep the reports it produces, and deliver them to your clients.

You may not:

- redistribute, resell, sublicense or publish the package, in whole or in part;
- share the package beyond the seats purchased, including inside your own
  organisation;
- remove or alter the licence file, the `buyer.json` watermark or the copyright
  notices;
- present the product, its reports or its posture score as an audit opinion, a
  certification, or evidence that a system complies with any standard;
- use it to test systems you do not own and are not authorised to assess.

## 8. Support

Support is by [[FIELD: support email]], with a response target of
[[FIELD: support response target]]. Response is not a fix, and no time to
resolution is promised. The Developer edition is supported by email; the
Practice editions additionally include the onboarding described in the listing.

## 9. Warranty and liability

To the extent permitted by law, the product is provided "as is", without
warranty of merchantability, fitness for a particular purpose or
non-infringement.

Our total liability under these terms is limited to the amount you paid for the
product in the twelve months before the event giving rise to the claim.

Nothing in this section limits liability that cannot be limited by law,
including the rights granted to consumers by Brazilian law (Lei 8.078/1990) and
the data protection rights granted by Lei 13.709/2018 (LGPD).

## 10. Termination

The licence terminates if you materially breach section 7. On termination you
must stop using the product and delete your copies. Termination does not create
a right to a refund; the [refund policy](refund-policy.md) applies on its own
terms.

## 11. Changes to these terms

We may change these terms. A material change is announced at least
[[FIELD: notice period for term changes]] before it takes effect, by email to
the address on your purchase or on this site. A change never shortens the update
window you already paid for, and never reduces the rights you had when you
bought.

## 12. Governing law and disputes

These terms are governed by the laws of Brazil. Disputes are brought in the
courts of [[FIELD: governing-law city and state]], except where consumer law
gives you the right to bring them where you live, in which case that right is
preserved.

Before filing, write to [[FIELD: support email]] and give us a chance to resolve
it. Most of what goes wrong with a software purchase is a file that did not
download.

## 13. Contact

[[FIELD: legal entity name]]
[[FIELD: CNPJ or CPF]]
[[FIELD: registered address]]
[[FIELD: support email]]
