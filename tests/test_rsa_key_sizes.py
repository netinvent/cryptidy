#! /usr/bin/env python
#  -*- coding: utf-8 -*-
#
# This file is part of cryptidy module

"""
Tests that messages can be decrypted whatever the size of the RSA key is
"""

import pytest
from Cryptodome.PublicKey import RSA

from cryptidy import asymmetric_encryption

from messages_1_2_4 import RSA_1025_MESSAGE, RSA_1025_PRIVATE_KEY


@pytest.mark.parametrize(
    "rsa_size, aes_size",
    [
        (1024, 16),
        (1025, 16),
        (1031, 16),
        (1100, 16),
        (1280, 16),
        (1535, 16),
        (1536, 24),
        (1537, 24),
        (2047, 24),
        (2048, 32),
        (2049, 32),
    ],
)
def test_rsa_key_sizes(rsa_size, aes_size, monkeypatch):
    sizes = []
    get_random_bytes = asymmetric_encryption.get_random_bytes

    def spy(size):
        sizes.append(size)
        return get_random_bytes(size)

    monkeypatch.setattr(asymmetric_encryption, "get_random_bytes", spy)
    private_key, public_key = asymmetric_encryption.generate_keys(rsa_size)
    assert RSA.import_key(public_key).size_in_bits() == rsa_size
    message = asymmetric_encryption.encrypt_message(["some", b"data"], public_key)
    assert sizes == [aes_size]
    _, result = asymmetric_encryption.decrypt_message(message, private_key)
    assert result == ["some", b"data"]


def test_message_that_older_versions_could_not_decrypt():
    _, result = asymmetric_encryption.decrypt_message(
        RSA_1025_MESSAGE, RSA_1025_PRIVATE_KEY
    )
    assert result == "lost and found"


def test_too_small_rsa_key():
    with pytest.raises(ValueError, match=">= 1024"):
        asymmetric_encryption.generate_keys(1023)

    # Keys may also come from elsewhere
    small_key = RSA.construct((2**1022 + 1, 65537)).export_key().decode()
    with pytest.raises(ValueError, match=">= 1024"):
        asymmetric_encryption.encrypt_message("x", small_key)
