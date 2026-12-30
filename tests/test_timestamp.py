#! /usr/bin/env python
#  -*- coding: utf-8 -*-
#
# This file is part of cryptidy module

"""
Tests that the timestamp of a message cannot be modified, and that 1.x messages stay readable
"""

import datetime
import logging
from base64 import b64decode, b64encode

import pytest

from cryptidy import asymmetric_encryption, symmetric_encryption
from cryptidy.padding import pad, unpad

from messages_1_2_4 import AES_KEY, AES_MESSAGES, RSA_MESSAGES, RSA_PRIVATE_KEY

UTC = datetime.timezone.utc
TIMESTAMP = slice(32, 64)


def decrypt(message, **kwargs):
    return symmetric_encryption.decrypt_message(message, AES_KEY, **kwargs)


def encrypt(**kwargs):
    return symmetric_encryption.encrypt_message("data", AES_KEY, **kwargs)


def get_timestamp(message):
    return unpad(b64decode(message)[TIMESTAMP].decode("utf-8"))


def set_timestamp(message, timestamp):
    raw = bytearray(b64decode(message))
    raw[TIMESTAMP] = pad(timestamp).encode("utf-8")
    return b64encode(bytes(raw))


def test_timestamp_is_utc():
    before = datetime.datetime.now(UTC)
    for legacy_format in (False, True):
        timestamp, _ = decrypt(encrypt(legacy_format=legacy_format))
        assert timestamp.utcoffset() == datetime.timedelta(0)
        # A microsecond may be lost by rounding
        assert before - datetime.timedelta(seconds=1) < timestamp
        assert timestamp < datetime.datetime.now(UTC) + datetime.timedelta(seconds=1)


def test_modified_timestamp_is_refused():
    message = encrypt()
    current = get_timestamp(message)
    assert current.startswith("2:")
    assert decrypt(set_timestamp(message, current))[1] == "data"
    for timestamp in (
        "2:1000000000.0",
        # Same date written another way
        current + "0",
        # Pretend to be a 1.x message
        current[2:],
        "1000000000.0",
        # Other formats
        "3:" + current[2:],
        "2:" + current,
        "2:",
        "",
    ):
        with pytest.raises(ValueError):
            decrypt(set_timestamp(message, timestamp))


def test_modified_timestamp_is_refused_with_rsa():
    private_key, public_key = asymmetric_encryption.generate_keys(1024)
    raw = b64decode(asymmetric_encryption.encrypt_message("data", public_key))
    for timestamp in ("2:1000000000.0", "1000000000.0"):
        # The encrypted AES key comes first
        message = raw[:128] + b64decode(set_timestamp(b64encode(raw[128:]), timestamp))
        with pytest.raises(ValueError, match="MAC check failed"):
            asymmetric_encryption.decrypt_message(b64encode(message), private_key)


@pytest.mark.parametrize(
    "timestamp", ["nan", "inf", "-inf", "1e15", "-1e15", "1e400", "text"]
)
@pytest.mark.parametrize("prefix", ["", "2:"])
def test_bogus_timestamps(prefix, timestamp):
    message = set_timestamp(encrypt(legacy_format=True), prefix + timestamp)
    with pytest.raises(ValueError, match="timestamp is bogus"):
        decrypt(message)


def test_future_warning(caplog, monkeypatch):
    now = symmetric_encryption.timestamp_get()
    monkeypatch.setattr(symmetric_encryption, "timestamp_get", lambda: now + 3600)
    message = encrypt()
    monkeypatch.setattr(symmetric_encryption, "timestamp_get", lambda: now)
    with caplog.at_level(logging.WARNING):
        # Do not trust the date of a modified message, not even for a warning
        with pytest.raises(ValueError):
            decrypt(set_timestamp(message, "2:9999999999.0"))
        assert not caplog.records
        decrypt(message)
        assert "in future" in caplog.text


def test_old_messages():
    timestamp, _ = decrypt(AES_MESSAGES["basic"])
    seconds = float(get_timestamp(AES_MESSAGES["basic"]))
    assert abs(timestamp.timestamp() - seconds) < 0.001
    assert timestamp.tzinfo is UTC

    with pytest.raises(ValueError, match="cannot be trusted"):
        decrypt(AES_MESSAGES["basic"], require_trusted_timestamp=True)
    # Pretend to be a 2.x message
    seconds = get_timestamp(AES_MESSAGES["basic"])
    with pytest.raises(ValueError, match="MAC check failed"):
        decrypt(set_timestamp(AES_MESSAGES["basic"], "2:" + seconds))

    asymmetric_encryption.decrypt_message(RSA_MESSAGES["basic"], RSA_PRIVATE_KEY)
    with pytest.raises(ValueError, match="cannot be trusted"):
        asymmetric_encryption.decrypt_message(
            RSA_MESSAGES["basic"], RSA_PRIVATE_KEY, require_trusted_timestamp=True
        )


def test_options_in_all_functions():
    private_key, public_key = asymmetric_encryption.generate_keys(1024)
    for module, enc_key, dec_key in (
        (symmetric_encryption, AES_KEY, AES_KEY),
        (asymmetric_encryption, public_key, private_key),
    ):
        for hf_args in ((), ("head", "foot", 5, 6)):
            suffix = "_hf" if hf_args else ""
            encrypt_fn = getattr(module, "encrypt_message" + suffix)
            decrypt_fn = getattr(module, "decrypt_message" + suffix)
            new = encrypt_fn("data", enc_key, *hf_args)
            old = encrypt_fn("data", enc_key, *hf_args, legacy_format=True)
            strict = {"require_trusted_timestamp": True}
            assert decrypt_fn(new, dec_key, *hf_args, **strict)[1] == "data"
            assert decrypt_fn(old, dec_key, *hf_args)[1] == "data"
            with pytest.raises(ValueError, match="cannot be trusted"):
                decrypt_fn(old, dec_key, *hf_args, **strict)
