"""Prompt guard blocks secrets and honors the allow-list."""

from __future__ import annotations

import json

from keysweep.hook import decision
from keysweep.util.mask import sha256_hex
from tests.samples import cases


def test_prompt_with_a_secret_exits_2_and_hides_the_value() -> None:
    secret = cases()["openai_project"][0]
    payload = json.dumps({"prompt": "OPENAI_API_KEY=" + secret}).encode()
    code, message = decision(payload, "")
    assert code == 2
    assert secret not in message
    assert ".env" in message
    digest = sha256_hex(secret.encode())
    allowed, quiet = decision(payload, digest[:12])
    assert allowed == 0
    assert quiet == ""


def test_empty_prompt_is_allowed() -> None:
    assert decision(b"", "") == (0, "")
    assert decision(b'{"prompt": "hello"}', "") == (0, "")
