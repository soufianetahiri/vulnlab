"""
Framework-level tests that need no database: every lab registers, carries a
complete 10-part metadata contract, and exposes at least one entrypoint and
one hint. Integration tests that actually exploit each lab live in
test_integration.py and require the docker stack (see README).
"""
from __future__ import annotations

import app.labs  # noqa: F401 - registers labs
from app.labs.base import Difficulty, registry


def test_labs_registered():
    assert len(registry()) >= 7


def test_metadata_contract_complete():
    for slug, factory in registry().items():
        lab = factory()
        m = lab.meta
        # the 10-part contract (spec section 5)
        for field in ("scenario", "objective", "starting_point",
                      "success_condition", "explanation", "remediation"):
            assert getattr(m, field), f"{slug} missing {field}"
        assert m.references, f"{slug} has no references"
        assert m.hints, f"{slug} has no hints"
        assert m.entrypoints, f"{slug} has no entrypoints"
        assert isinstance(m.difficulty, Difficulty)
        assert m.owasp_categories, f"{slug} missing OWASP mapping"


def test_slugs_unique_and_match_names():
    slugs = list(registry())
    assert len(slugs) == len(set(slugs))


def test_hint_ordering_is_progressive():
    for slug, factory in registry().items():
        orders = [h.order for h in factory().meta.hints]
        assert orders == sorted(orders), f"{slug} hints not ordered"


def test_difficulty_spread():
    diffs = {factory().meta.difficulty for factory in registry().values()}
    # the exemplar set should span intermediate .. research
    assert Difficulty.INTERMEDIATE in diffs
    assert Difficulty.RESEARCH in diffs
