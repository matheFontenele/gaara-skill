#!/usr/bin/env python3
"""Tests for the legal pages: they must agree with the product they describe.

A policy is a claim too. These are mechanical checks, not a legal review: every
unfilled field is tracked in one table, the numbers match the offer document,
and no page promises something the software does not do.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LEGAL = ROOT / "docs" / "legal"
PAGES = ("terms-of-service.md", "privacy-policy.md", "refund-policy.md")
FIELD = re.compile(r"\[\[FIELD: ([^\]]+)\]\]")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
TAX_ID = re.compile(r"\b\d{2,3}\.\d{3}\.\d{3}[/-]?\d{2,4}\b")
# The index lists each open field as a backticked key in its first table column.
TRACKED = re.compile(r"(?m)^\| `([^`]+)` \|")


def page(name: str) -> str:
    return (LEGAL / name).read_text(encoding="utf-8")


class PlaceholderTests(unittest.TestCase):
    def test_every_open_field_is_tracked_in_one_table(self) -> None:
        tracked = {" ".join(key.split()).lower()
                   for key in TRACKED.findall(page("README.md"))}
        used: dict[str, list[str]] = {}
        for name in PAGES:
            for token in FIELD.findall(page(name)):
                key = " ".join(token.split()).lower()
                used.setdefault(key, []).append(name)
        self.assertTrue(used, "no placeholders at all — the pages were filled in?")
        self.assertEqual(set(used) - tracked, set(),
                         "a page uses a field the README does not list")
        self.assertEqual(tracked - set(used), set(),
                         "the README tracks a field no page uses")

    def test_a_page_with_open_fields_is_marked_as_a_draft(self) -> None:
        """Publishing a draft is the failure this guards: it looks final."""
        for name in PAGES:
            text = page(name)
            if "[[FIELD:" in text:
                self.assertIn("-draft", text, f"{name} has open fields but no draft marker")

    def test_the_three_pages_exist_and_are_announced(self) -> None:
        readme = page("README.md")
        for name in PAGES:
            self.assertTrue((LEGAL / name).is_file(), name)
            self.assertIn(f"({name})", readme, f"{name} is not linked from the index")


def normalize(text: str) -> str:
    return " ".join(text.split()).lower()


class AgreementTests(unittest.TestCase):
    """The pages must describe the same product as docs/licensing.md."""

    def setUp(self) -> None:
        self.offer = normalize((ROOT / "docs" / "licensing.md").read_text(encoding="utf-8"))

    def test_paddle_is_named_as_merchant_of_record_everywhere(self) -> None:
        for name in PAGES:
            text = normalize(page(name))
            self.assertIn("paddle", text, name)
            self.assertIn("merchant of record", text, name)

    def test_the_numbers_match_the_offer_document(self) -> None:
        terms = normalize(page("terms-of-service.md"))
        refunds = normalize(page("refund-policy.md"))
        for price in ("us$ 39", "us$ 499", "us$ 999"):
            self.assertIn(price, self.offer)
            self.assertIn(price, terms, f"{price} is not in the terms")
        self.assertIn("14 days", self.offer)
        self.assertIn("14 days", refunds)
        self.assertIn("twelve months", terms)
        self.assertIn("twelve months", self.offer)

    def test_the_terms_say_the_licence_file_wins_on_licence_questions(self) -> None:
        terms = page("terms-of-service.md")
        self.assertIn("`LICENSE` governs", terms)
        self.assertIn("not a security certification", terms)
        self.assertIn("zero findings is not a clean bill of health", terms.lower())

    def test_the_refund_page_keeps_the_statutory_right(self) -> None:
        refunds = page("refund-policy.md")
        self.assertIn("art. 49", refunds)
        self.assertIn("seven days", refunds)
        self.assertIn("fourteen", refunds)

    def test_no_page_promises_a_secure_system(self) -> None:
        forbidden = ("100% secure", "fully secure", "guaranteed secure",
                     "guarantees security", "certified secure", "your app is secure")
        for name in PAGES:
            text = normalize(page(name))
            for phrase in forbidden:
                self.assertNotIn(phrase, text, f"{name} promises: {phrase}")

    def test_no_real_personal_data_is_baked_in(self) -> None:
        for name in PAGES:
            text = page(name)
            self.assertEqual(EMAIL.findall(text), [], f"{name} contains an email address")
            self.assertEqual(TAX_ID.findall(text), [], f"{name} contains a tax id")

    def test_the_privacy_page_states_what_the_skill_does_not_send(self) -> None:
        privacy = page("privacy-policy.md")
        self.assertIn("no telemetry", privacy.lower())
        self.assertIn("OSV.dev", privacy)
        self.assertIn("--online", privacy)
        # The largest data flow is the agent, not the seller: say so.
        self.assertIn("that provider's", privacy)

    def test_the_offer_document_points_at_the_publishable_pages(self) -> None:
        offer = (ROOT / "docs" / "licensing.md").read_text(encoding="utf-8")
        self.assertIn("legal/", offer)


if __name__ == "__main__":
    unittest.main()
