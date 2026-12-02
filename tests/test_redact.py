"""Tests for centralized secret masking and log redaction."""

from __future__ import annotations

import logging

from scaudit.logging_setup import RedactingLogFilter
from scaudit.normalize.redact import mask_literal, redact_text


def test_mask_literal_bounds() -> None:
    assert mask_literal("") == "[REDACTED]"
    assert mask_literal("short123") == "[REDACTED]"
    long_tok = "ghp_" + "1234567890abcdef1234567890abcdef1234"
    masked = mask_literal(long_tok)
    assert masked == "ghp_***34"
    assert "1234567890abcdef" not in masked
    assert mask_literal(masked) == masked


def test_redact_text_masks_tokens_uris_pem_and_kv() -> None:
    raw_github = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
    raw_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    raw_db = "postgresql://admin:Sup3rS3cretPass!@prod-db.local:5432/app"
    raw_pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAtestkeymaterial\n"
        "-----END RSA PRIVATE KEY-----"
    )
    raw_kv = 'API_SECRET = "my_very_secret_value_99"'

    combined = "\n".join([raw_github, raw_aws, raw_db, raw_pem, raw_kv])
    redacted = redact_text(combined, extra_literals=["custom_detected_token_xyz"])

    assert "AbCdEfGhIjKlMnOpQrStUvWxYz" not in redacted
    assert "IOSFODNN7EXAM" not in redacted
    assert "Sup3rS3cretPass!" not in redacted
    assert "MIIEowIBAAKCAQEAtestkeymaterial" not in redacted
    assert "my_very_secret_value_99" not in redacted
    assert "[REDACTED PRIVATE KEY]" in redacted
    assert "postgresql://admin:[REDACTED]@prod-db.local:5432/app" in redacted
    # Idempotency check
    assert redact_text(redacted) == redacted


def test_logging_filter_redacts_secrets() -> None:
    flt = RedactingLogFilter()
    secret = "sk_" + "live_51H7xyzSecretStripeKey123456"
    record = logging.LogRecord(
        name="scaudit.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Found token %s in config.py",
        args=(secret,),
        exc_info=None,
    )
    assert flt.filter(record) is True
    formatted = record.getMessage()
    assert "51H7xyzSecretStripeKey" not in formatted
    assert "sk_l***56" in formatted
