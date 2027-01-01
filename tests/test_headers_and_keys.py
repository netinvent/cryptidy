#! /usr/bin/env python
#  -*- coding: utf-8 -*-
#
# This file is part of cryptidy module

"""
Tests for headers and footers, key formats and key error messages
"""

import logging

import pytest
from Cryptodome.PublicKey import RSA

from cryptidy import asymmetric_encryption, symmetric_encryption

from messages_1_2_4 import AES_KEY, RSA_PRIVATE_KEY

encrypt_hf = symmetric_encryption.encrypt_message_hf
decrypt_hf = symmetric_encryption.decrypt_message_hf

RSA_KEY = RSA.import_key(RSA_PRIVATE_KEY)
RSA_PUBLIC_KEY = RSA_KEY.publickey().export_key().decode()


@pytest.mark.parametrize("random_len", [0, 5])
@pytest.mark.parametrize("as_text", [False, True])
@pytest.mark.parametrize(
    "header, footer",
    [
        ("head", "foot"),
        ("clé:", ":clé"),
        ("日本", "éab"),
        ("clé:".encode("utf-8"), b"foot"),
        ("head", None),
        (None, "foot"),
        (None, None),
        ("", b""),
        ("head\n", "\nfoot\n"),
    ],
)
def test_headers_and_footers(header, footer, as_text, random_len, caplog):
    # Encrypted data needs to have various lengths, or alignment errors could stay unseen
    for length in range(4):
        data = "x" * length
        args = (AES_KEY, header, footer, random_len, random_len)
        message = encrypt_hf(data, *args)
        if as_text:
            message = message.decode("utf-8")
        assert decrypt_hf(message, *args)[1] == data
    assert not caplog.records


@pytest.mark.parametrize("before, after", [("\n", ""), ("", "\r\n"), (" \n", "\n\n")])
def test_spaces_around_message(before, after, caplog):
    for length in range(4):
        args = (AES_KEY, "head", "foot", 5, 5)
        message = before + encrypt_hf("x" * length, *args).decode() + after
        assert decrypt_hf(message, *args)[1] == "x" * length
    assert not caplog.records


@pytest.mark.parametrize(
    "header, footer, warning",
    [("app-1.1", "foot", "header"), ("app-1.0", "FOOT", "footer")],
)
def test_other_header_is_readable_with_warning(header, footer, warning, caplog):
    message = encrypt_hf("data", AES_KEY, "app-1.0", "foot")
    with caplog.at_level(logging.WARNING):
        assert decrypt_hf(message, AES_KEY, header, footer)[1] == "data"
        assert [warning in record.getMessage() for record in caplog.records] == [True]
        caplog.clear()
        decrypt_hf(message, AES_KEY, header, footer, ignore_warnings=True)
        assert not caplog.records


def test_ignore_warnings_in_all_functions(caplog, monkeypatch):
    now = symmetric_encryption.timestamp_get()
    clock = {"now": now + 3600}
    monkeypatch.setattr(symmetric_encryption, "timestamp_get", lambda: clock["now"])
    messages = []
    for module, enc_key, dec_key in (
        (symmetric_encryption, AES_KEY, AES_KEY),
        (asymmetric_encryption, RSA_PUBLIC_KEY, RSA_PRIVATE_KEY),
    ):
        message = module.encrypt_message("data", enc_key)
        messages.append((module.decrypt_message, message, dec_key))
        message = module.encrypt_message_hf("data", enc_key, "head")
        messages.append((module.decrypt_message_hf, message, dec_key, "head"))
    clock["now"] = now
    with caplog.at_level(logging.WARNING):
        for function, *args in messages:
            caplog.clear()
            function(*args, ignore_warnings=True)
            assert not caplog.records
            function(*args)
            assert "in future" in caplog.text


@pytest.mark.parametrize(
    "key, error",
    [
        (None, "No encryption key"),
        ("a" * 32, "should be binary"),
        (bytearray(32), "should be binary"),
        (12, "should be binary"),
        (b"short", "key sizes"),
        (b"", "key sizes"),
        (RSA_PRIVATE_KEY, "looks like an RSA key"),
        (RSA_PRIVATE_KEY.encode("utf-8"), "looks like an RSA key"),
        (b"-----BEGIN RSA PRIVATE KEY-----\n", "looks like an RSA key"),
    ],
)
def test_wrong_aes_keys(key, error):
    with pytest.raises(TypeError, match=error):
        symmetric_encryption.encrypt_message("x", key)
    with pytest.raises(TypeError, match=error):
        symmetric_encryption.decrypt_message(b"", key)


@pytest.mark.parametrize("pkcs", [1, 8])
@pytest.mark.parametrize("line_end", ["\n", "\r\n"])
@pytest.mark.parametrize("around", ["", "\n", "  \r\n"])
def test_rsa_key_formats(pkcs, line_end, around):
    def convert(key):
        return around + key.replace("\n", line_end) + around

    private_key = convert(RSA_KEY.export_key(pkcs=pkcs).decode())
    message = asymmetric_encryption.encrypt_message("x", convert(RSA_PUBLIC_KEY))
    assert asymmetric_encryption.decrypt_message(message, private_key)[1] == "x"


def test_wrong_rsa_keys():
    encrypt = asymmetric_encryption.encrypt_message
    decrypt = asymmetric_encryption.decrypt_message
    for function, key in (
        (encrypt, None),
        (encrypt, RSA_PUBLIC_KEY.encode("utf-8")),
        (encrypt, RSA_PRIVATE_KEY),
        (encrypt, "text"),
        (decrypt, None),
        (decrypt, RSA_PRIVATE_KEY.encode("utf-8")),
        (decrypt, RSA_PUBLIC_KEY),
        (decrypt, "text"),
    ):
        with pytest.raises(TypeError):
            function("x", key)
    for pkcs in (1, 8):
        key = RSA_KEY.export_key(passphrase="secret", pkcs=pkcs).decode()
        with pytest.raises(TypeError, match="passphrase"):
            decrypt("x", key)


@pytest.mark.parametrize("size", [0, 10, 31, 64, -16, None, "32"])
def test_generate_key_refuses_wrong_sizes(size):
    with pytest.raises(ValueError, match="16, 24 or 32"):
        symmetric_encryption.generate_key(size)


@pytest.mark.parametrize("size", [16, 24, 32])
def test_generate_key(size):
    assert len(symmetric_encryption.generate_key(size)) == size
