# Legal pages

Three documents a payment processor requires before it will list the product:
[`terms-of-service.md`](terms-of-service.md), [`privacy-policy.md`](privacy-policy.md)
and [`refund-policy.md`](refund-policy.md).

They are **drafts**. No lawyer has read them. They are written to be accurate
about what the product does — a check with declared limits, no telemetry, no
license server — because the fastest way to collect a complaint is a policy
that promises more than the software delivers. Accuracy is not the same as
legal sufficiency, and the pre-sale checklist in
[`../licensing.md`](../licensing.md) keeps the lawyer review open.

These files live in `docs/`, which is not part of the buyer's archive: the
package ships `SKILL.md`, `references/`, `scripts/` and `assets/` only.

## Open fields

Every value that is still unknown is written `[[FIELD: description]]` so it can
be found with one grep:

```bash
grep -rn "\[\[FIELD:" docs/legal/
```

`tests/test_legal_pages.py` fails when a page uses a token that is not in the
table below, so a page cannot be published with a field nobody tracked.

| Token | Where | Who decides |
|---|---|---|
| `effective date` | all three | publish date |
| `legal entity name` | all three | owner: PF, MEI or PJ |
| `CNPJ or CPF` | terms §1, privacy §1 | owner |
| `registered address` | terms §1, privacy §1 | owner |
| `support email` | terms §1, §3, §8, §12, §13 | owner: the mailbox that will be monitored |
| `delivery time after payment` | terms §3 | seller, from the delivery process |
| `support response target` | terms §8 | seller; a time actually kept |
| `notice period for term changes` | terms §11, privacy §12 | seller |
| `governing-law city and state` | terms §12 | owner |
| `privacy contact` | privacy §1, §9 | owner, may be the same mailbox |
| `analytics provider, or "none"` | privacy §5 | whoever builds the site |
| `email and transactional provider` | privacy §7 | seller |
| `retention for purchase and tax records` | privacy §10 | accountant, once the entity is known |
| `retention for support mail` | privacy §10 | seller |
| `who has access to purchase data` | privacy §10 | seller |
| `refund request channel` | refunds §3 | seller |
| `refund processing time` | refunds §3 | Paddle's stated window, once confirmed |

## Publishing checklist

- [ ] Every `[[FIELD:` token above replaced; `grep -rn "\[\[FIELD:" docs/legal/` returns nothing.
- [ ] Entity type decided and the accountant has confirmed the tax treatment.
- [ ] Price, refund window and update window still match
      [`../licensing.md`](../licensing.md) — the test checks the numbers, not the prose.
- [ ] Paddle has approved the account and the pages are linked from the checkout.
- [ ] A lawyer has read all three, and the changes are recorded here.
- [ ] The pages are published at stable URLs; the listing links to them.
