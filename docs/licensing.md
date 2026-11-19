# Licensing and pricing

Two editions, one product. Both ship the same `SKILL.md`, scripts and
references; what changes is how many people may use it and what kind of support
comes with it. The legal terms are in [`LICENSE`](../LICENSE); this page explains
the offers and the reasoning behind them.

> This document describes a commercial plan, not legal advice. Before opening
> sales, have `LICENSE` and the refund text reviewed by a Brazilian lawyer and
> confirm the tax treatment with an accountant — the entity type (individual,
> MEI or company) changes the invoice, the CNAE and the export treatment.

## The two SKUs

| | **Developer** | **Practice** |
|---|---|---|
| Price | **US$ 39**, one-time | **US$ 499** (up to 5 seats) or **US$ 999** (up to 15 seats) |
| Who it is for | One developer checking their own project and server | A consultant, agency or small team running assessments for clients |
| Seats | 1 | 5 or 15, named on request |
| Update window | 12 months | 12 months |
| After the window | Keep and use the last version received | Same |
| Client work | Allowed, one seat at a time | Allowed, seats as purchased |
| Delivery | Repository access or signed package | Same, plus onboarding by email |
| Support channel | Email, installation and defects | Email, plus one review call on the first assessment |

Both editions include the full skill: 17 reference modules, 12 scripts, the test
suite and the documentation. There is no crippled tier — a buyer who cannot
evaluate the output should not also have to guess which half they got.

## What the price buys, stated plainly

Gaara is sold as a *check with declared limits*, not as a certificate. The
value is in three things a generic scanner does not do:

1. **It says what it did not check, first.** Every report opens with the gaps,
   before the findings. A report with nothing found reads as "these checks found
   nothing", never as "you are safe". This is a licensed behaviour, not
   marketing: the validator rejects a report whose coverage block is empty.
2. **It refuses to guess.** When the framework or stack is not recognized, the
   scanner performs no check, returns `stable` and puts "no check was
   performed" as the first declared gap. A quiet empty report that means "I did
   not look" is the failure mode this product exists to avoid.
3. **Every finding carries its counter-argument.** Each item names the file and
   line, the reason it might be a false positive, and what was not verified.
   The buyer is expected to read that before changing anything.

What it does not do: exploit, fuzz, certify, replace a pentest, or tell anyone
their application is secure.

## Seats, contractors and organizations

- A **Seat** is one individual who installs and uses the skill. Two developers
  on the same project need two seats under the Developer edition.
- A contractor working for the Licensee occupies a seat while using the
  product. The license does not travel with the contractor to their other
  clients.
- An **Organization** may deploy internally to the number of seats purchased,
  and may share the purchase inside its own legal group.
- Sharing the archive with a colleague outside the purchased seats is the one
  thing the license actually needs to prevent, because at this price it is also
  the only thing enforcement can realistically see.

## Delivery and enforcement

Two paths, chosen by how the buyer works:

| Buyer | Delivery | What enforces the license |
|---|---|---|
| Works connected | Private repository invite, granted after payment through the marketplace webhook → GitHub API | Revoking the invite; commits are attributable |
| Air-gapped or offline | Signed package (offline-verifiable signature) with a `buyer.json` watermark | The watermark identifies the copy if it surfaces; nothing phones home |

The planned `scripts/license_check.py` verifies a signed key with the standard
library only — no network call, no telemetry, no license server. It exists so an
offline buyer can prove the package is genuine, not so the seller can watch
usage. Until it ships, the signed-package path is not sellable.

There is deliberately no DRM. At US$ 39, a gate that can be bypassed is worse
than no gate: it breaks honest buyers' installs and slows nobody else. The
practical protection is the update window (a leaked old copy stops improving)
and the public companion repository, which demonstrates the product instead of
hiding it.

## Refunds

Payment is processed by a merchant of record (Paddle), which handles taxes,
invoices and the refund mechanics. Policy:

- **14 days**, no questions asked, if the skill does not install or does not
  run in the buyer's agent.
- **14 days** if the buyer's edition does not include what the listing said it
  includes.
- **Not** refundable because a report found nothing, or found something the
  buyer disagreed with. Disagreement is a support conversation with the file and
  line attached — that is the product working as designed, and the report itself
  lists what it could not see.

The marketplace's own policy applies on top; where it is stricter, it wins.

## Update window

Twelve months from purchase, covering fixes and new modules in the 3.x line.
After that, the buyer keeps the last version received and may keep using it
under the same license. Renewals, when offered, are priced below a new
purchase. Nothing in a purchase promises a specific feature, a release schedule
or compatibility with a future agent version.

## Turning sales on

Before the first sale, all of these must be true:

- [ ] `LICENSE` reviewed by a lawyer; entity type, CNAE and export treatment
      confirmed with an accountant.
- [ ] Paddle account approved, with product page, terms of service, privacy
      policy and refund policy published.
- [ ] The listing describes the product as a defensive check with declared
      limits — never as a security certification (see
      [`marketplace-listing.md`](marketplace-listing.md)).
- [ ] Delivery tested end to end on a clean machine, for both paths.
- [ ] `scripts/license_check.py` written and tested: rejects a tampered key,
      accepts a valid one, uses only the standard library.
- [ ] Support channel monitored; refund requests answered within the stated
      window.
- [ ] No customer data, hostname, IP or finding from a real assessment appears
      in the repository, the listing or the screenshots.

## Why these numbers

US$ 39 is low enough for a developer to buy without a procurement process and
high enough to filter out people who collect free prompts. US$ 499–999 matches
what a consultancy charges for a few hours of review, which is the alternative
the buyer is comparing against — and the Practice edition is priced for the
person who would otherwise do that review by hand. The gap between the editions
is seats and support, not capability, because a consultant who tests the
Developer edition should not find out later that the product was holding back.
