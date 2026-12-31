#! /usr/bin/env python
#  -*- coding: utf-8 -*-
#
# This file is part of cryptidy module

"""
Tests that messages which are too big are refused, unless max_size allows them
"""

from base64 import b64decode

import pytest

from cryptidy import asymmetric_encryption, symmetric_encryption

from messages_1_2_4 import RSA_PRIVATE_KEY

AES_KEY = b"0123456789abcdef0123456789abcdef"
RSA_PUBLIC_KEY = (
    asymmetric_encryption.RSA.import_key(RSA_PRIVATE_KEY)
    .publickey()
    .export_key()
    .decode()
)
DEFAULT = symmetric_encryption.DEFAULT_MAX_SIZE
# Bigger than the limit once encrypted
BIG = b"x" * (DEFAULT * 3 // 4)

ALL = [
    pytest.param(symmetric_encryption, AES_KEY, AES_KEY, id="AES"),
    pytest.param(asymmetric_encryption, RSA_PUBLIC_KEY, RSA_PRIVATE_KEY, id="RSA"),
]


@pytest.mark.parametrize("module, enc_key, dec_key", ALL)
def test_default_limit(module, enc_key, dec_key):
    with pytest.raises(ValueError, match="max_size"):
        module.encrypt_message(BIG, enc_key)
    message = module.encrypt_message(BIG, enc_key, max_size=None)
    assert len(message) > DEFAULT
    with pytest.raises(ValueError, match="max_size"):
        module.decrypt_message(message, dec_key)
    assert module.decrypt_message(message, dec_key, max_size=None)[1] == BIG
    assert module.decrypt_message(message, dec_key, max_size=len(message))[1] == BIG

    data = BIG[:-1000]
    message = module.encrypt_message(data, enc_key)
    assert module.decrypt_message(message, dec_key)[1] == data


@pytest.mark.parametrize("module, enc_key, dec_key", ALL)
def test_exact_limit(module, enc_key, dec_key):
    message = module.encrypt_message("data", enc_key)
    size = len(message)
    module.encrypt_message("data", enc_key, max_size=size)
    for msg in (message, message.decode()):
        assert module.decrypt_message(msg, dec_key, max_size=size)[1] == "data"
        with pytest.raises(ValueError, match="max_size"):
            module.decrypt_message(msg, dec_key, max_size=size - 1)
    with pytest.raises(ValueError, match="max_size"):
        module.encrypt_message("data", enc_key, max_size=size - 1)


@pytest.mark.parametrize("module, enc_key, dec_key", ALL)
def test_limit_with_headers(module, enc_key, dec_key):
    """
    Headers and footers are not counted
    """
    size = len(module.encrypt_message("data", enc_key))
    hf_args = ("head", "foot", 5, 6)
    message = module.encrypt_message_hf("data", enc_key, *hf_args, max_size=size)
    result = module.decrypt_message_hf(message, dec_key, *hf_args, max_size=size)
    assert result[1] == "data"
    with pytest.raises(ValueError, match="max_size"):
        module.encrypt_message_hf("data", enc_key, *hf_args, max_size=size - 1)
    with pytest.raises(ValueError, match="max_size"):
        module.decrypt_message_hf(message, dec_key, *hf_args, max_size=size - 1)


@pytest.mark.parametrize(
    "module, prefix, enc_key, dec_key",
    [
        pytest.param(symmetric_encryption, "aes", AES_KEY, AES_KEY, id="AES"),
        pytest.param(
            asymmetric_encryption, "rsa", RSA_PUBLIC_KEY, RSA_PRIVATE_KEY, id="RSA"
        ),
    ],
)
def test_limit_without_base64(module, prefix, enc_key, dec_key):
    encrypt = getattr(module, prefix + "_encrypt_message")
    decrypt = getattr(module, prefix + "_decrypt_message")
    message = encrypt("data", enc_key)
    size = len(message)
    assert size == len(b64decode(module.encrypt_message("data", enc_key)))
    assert decrypt(message, dec_key, max_size=size)[1] == "data"
    with pytest.raises(ValueError, match="max_size"):
        encrypt("data", enc_key, max_size=size - 1)
    with pytest.raises(ValueError, match="max_size"):
        decrypt(message, dec_key, max_size=size - 1)


def test_size_is_checked_before_decoding(monkeypatch):
    def fail(*_):
        raise AssertionError("Message has been decoded")

    monkeypatch.setattr(symmetric_encryption, "b64decode", fail)
    monkeypatch.setattr(asymmetric_encryption, "b64decode", fail)
    for module, key in (
        (symmetric_encryption, AES_KEY),
        (asymmetric_encryption, RSA_PRIVATE_KEY),
    ):
        with pytest.raises(ValueError, match="max_size"):
            module.decrypt_message(b"A" * (DEFAULT + 1), key)
