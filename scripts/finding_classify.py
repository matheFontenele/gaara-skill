#!/usr/bin/env python3
"""Classify a finding by what it claims, independently of severity.

`finding_type` answers *what kind of claim this is*; `severity` and `confidence`
answer *how bad* and *how well established*. The distinction is what keeps a
lab default credential, a confirmed flow and a coverage gap from reading as the
same thing just because they share a severity color.

The mapping follows `references/finding-schema.md` §3.2.3. It is intentionally
conservative: when the evidence does not support a confirmed vulnerability, the
finding is `potential_vulnerability` or `coverage_gap`, never promoted because
the sink looks dangerous.
"""

from __future__ import annotations

from typing import Any

FINDING_TYPES = {
    "vulnerability_finding",
    "potential_vulnerability",
    "environment_observation",
    "credential_finding",
    "default_credential",
    "informational",
    "intentional_vulnerability",
    "coverage_gap",
    "not_applicable",
}
VALIDATION_STATUSES = {"unvalidated", "evidence_backed", "confirmed"}
EXPLOITABILITIES = {"not_assessed", "plausible", "constrained", "demonstrated"}
ENVIRONMENT_SCOPES = {
    "repository",
    "declared_deployment",
    "container_image",
    "deployed_host",
    "runtime_process",
    "agent_runtime",
    "unknown",
}
RUNTIME_STATUSES = {"verified", "unverified", "not_running"}
NO_APPROVAL = {"none", "monitor", "investigate", "escalate"}
COVERAGE_ACTIONS = {"none", "monitor", "investigate", "escalate"}
INFORMATIONAL_ACTIONS = {"none", "monitor", "investigate", "migrate"}
LAB_ACTIONS = {"none", "monitor", "escalate"}

# Supply-chain categories whose identity is unresolved: the tool knows a
# package or image exists but not which version, so there is nothing to patch.
COVERAGE_CATEGORIES = {
    "supply-chain/inventory-gap",
    "supply-chain/unpinned-dependency",
    "supply-chain/docker-base-image",
}
VULNERABILITY_CATEGORIES = {
    "supply-chain/known-vulnerability",
    "supply-chain/image-vulnerability",
    "supply-chain/os-package",
}


def _source_type(item: dict[str, Any]) -> str:
    evidence = item.get("evidence") or []
    if isinstance(evidence, list) and evidence and isinstance(evidence[0], dict):
        return str(evidence[0].get("source_type") or "")
    return ""


def _scope(item: dict[str, Any], default: str) -> str:
    """A code finding lives in the repository; a host control lives on the host."""
    source_type = _source_type(item)
    category = str(item.get("category") or "")
    if category.startswith(("detection/", "ir/")):
        return "deployed_host"
    if category.startswith("meta/"):
        return "agent_runtime"
    if category.startswith("code/"):
        return "repository"
    if category.startswith("posture/"):
        return "repository" if source_type == "code" else "deployed_host"
    return default


def classify(item: dict[str, Any], *, context: str | None = None) -> dict[str, str]:
    """Return the four classification fields for a finding, without mutating it."""
    category = str(item.get("category") or "")
    title = str(item.get("title") or "")
    confidence = str(item.get("confidence") or "")
    origin = str(item.get("origin") or "script")
    observations = item.get("observations")
    observations = observations if isinstance(observations, dict) else {}
    credential_type = observations.get("credential_type")
    classification = observations.get("classification")
    verdict = observations.get("verdict")
    scope = _scope(item, "repository")

    finding_type = "vulnerability_finding"
    validation_status = "evidence_backed"
    exploitability = "not_assessed"

    if origin == "inferred":
        # Reasoning is not an observation. It can point at a hypothesis, a gap
        # or an absence, but never at a confirmed vulnerability.
        finding_type, validation_status = "potential_vulnerability", "unvalidated"
    elif context == "intentional-lab" and category.startswith("code/"):
        # Intent is a property of the declared context, never of a path or a
        # repository name.
        finding_type = "intentional_vulnerability"
    elif category.startswith(("detection/", "ir/")):
        finding_type, validation_status = "environment_observation", "confirmed"
    elif category.startswith("meta/"):
        finding_type, validation_status = "environment_observation", "confirmed"
    elif category in {"posture/secrets", "code/secret-committed"}:
        if credential_type == "default_credential":
            finding_type = "default_credential"
        elif observations.get("algorithm"):
            # A fast hash is not a credential. The HIBP lookup is correct for
            # the protocol; the risk is conditional on debug logging.
            finding_type = "informational" if "lookup" in title.lower() else "potential_vulnerability"
        else:
            finding_type = "credential_finding"
    elif category == "posture/updates":
        finding_type = "potential_vulnerability"
    elif category.startswith("posture/"):
        finding_type = "vulnerability_finding"
    elif category == "legacy/migration-blocker":
        finding_type = "informational"
    elif category == "legacy/unsupported-dependency":
        finding_type = "potential_vulnerability"
    elif category == "legacy/eol-runtime":
        finding_type = "vulnerability_finding"
        scope = "declared_deployment" if scope == "repository" else scope
    elif category == "cve/patch-state":
        if classification == "runtime_version_unverified":
            finding_type, validation_status = "coverage_gap", "unvalidated"
        else:
            finding_type = "potential_vulnerability"
        scope = "declared_deployment"
    elif category == "cve/exposure":
        if confidence == "high":
            finding_type = "vulnerability_finding"
        else:
            finding_type, validation_status = "potential_vulnerability", "unvalidated"
        scope = "declared_deployment" if scope == "repository" else scope
    elif category.startswith("cve/"):
        if observations.get("package"):
            # A dependency advisory: the package and installed version are
            # resolved, so the identity of the affected component is known.
            finding_type, scope = "vulnerability_finding", "repository"
        else:
            # Advisory playbooks: a reachable/affected record is a
            # vulnerability; a record whose reachability was not decided is a
            # potential one.
            if verdict == "reach":
                finding_type, validation_status = "potential_vulnerability", "unvalidated"
            elif verdict == "disabled":
                finding_type, exploitability = "vulnerability_finding", "constrained"
            scope = "deployed_host"
    elif category in COVERAGE_CATEGORIES:
        finding_type, validation_status = "coverage_gap", "unvalidated"
    elif category == "supply-chain/image-vulnerability":
        finding_type, scope = "vulnerability_finding", "container_image"
    elif category in VULNERABILITY_CATEGORIES:
        finding_type = "vulnerability_finding"
    elif category.startswith("code/"):
        # A taint flow proves the path, not the exploit. Direct patterns at high
        # confidence are concrete weaknesses; a medium-confidence or tainted
        # finding stays potential.
        if confidence == "medium" or observations.get("sink"):
            finding_type = "potential_vulnerability"
        elif category == "code/insecure-config":
            finding_type = "potential_vulnerability"
    else:
        finding_type = "not_applicable"

    if finding_type == "coverage_gap":
        validation_status = "unvalidated"
    if finding_type == "default_credential":
        validation_status = "evidence_backed"

    return {
        "finding_type": finding_type,
        "validation_status": validation_status,
        "exploitability": exploitability,
        "environment_scope": scope,
    }


def apply_classification(item: dict[str, Any], *, context: str | None = None,
                         finding_type: str | None = None,
                         validation_status: str | None = None,
                         exploitability: str | None = None,
                         environment_scope: str | None = None) -> dict[str, Any]:
    """Fill the classification fields in place, preserving explicit values.

    Producers that know more than the category (a digest-pinned image, a lab
    context, a constrained exploit) pass an override. Everything else is
    inferred from the fields already in the finding.
    """
    inferred = classify(item, context=context)
    for field, value in (
        ("finding_type", finding_type),
        ("validation_status", validation_status),
        ("exploitability", exploitability),
        ("environment_scope", environment_scope),
    ):
        if field not in item or not item.get(field):
            item[field] = value or inferred[field]
    return item
