"""Every rule accepts its own sample and rejects its negative sample."""

from __future__ import annotations

import pytest

from keysweep.patterns import RULES, RULES_BY_ID
from tests.samples import cases


def test_every_rule_has_a_sample() -> None:
    assert set(cases()) == {rule.id for rule in RULES}


def test_refresh_tokens_have_no_verifier() -> None:
    for rule in RULES:
        if rule.kind == "refresh_token":
            assert rule.verifier is None


@pytest.mark.parametrize("rule_id", [rule.id for rule in RULES])
def test_positive_and_negative(rule_id: str) -> None:
    rule = RULES_BY_ID[rule_id]
    positive, negative = cases()[rule_id]
    assert rule.regex.search(positive.encode("utf-8"))
    assert rule.regex.search(negative.encode("utf-8")) is None
