#! /usr/bin/env python
#  -*- coding: utf-8 -*-
#
# This file is part of cryptidy module

"""
Asymmetric encryption using RSA private + public keys that encrypt a session key for
AES-256 symmetric encryption routines based on pycryptodomex / pycryptodome
This library may encrypt / decrypt basic python types, see safe_pickle

Versioning semantics:
    Major version: backward compatibility breaking changes
    Minor version: New functionality
    Patch version: Backwards compatible bug fixes

"""

__intname__ = "cryptidy.asymmetric_encryption"
__author__ = "Orsiris de Jong"
__copyright__ = "Copyright (C) 2020-2027 Orsiris de Jong"
__licence__ = "BSD 3 Clause"
__version__ = "2.0.0"
__build__ = "2026123001"

from functools import partial
from logging import getLogger
from base64 import b64encode, b64decode
from binascii import Error as binascii_Error
from datetime import datetime
from Cryptodome.PublicKey import RSA
from Cryptodome.Random import get_random_bytes
from Cryptodome.Cipher import PKCS1_OAEP

# Make sure we use a solid Hash algorithm, industry standard is SHA256, don't use SHA3 yet as of Nov 2020
from Cryptodome.Hash import SHA384 as HASH_ALGO

# Try to import as absolute when used as module, import as relative for autotests
try:
    from cryptidy.symmetric_encryption import (
        DEFAULT_MAX_SIZE,
        aes_encrypt_message,
        aes_decrypt_message,
        verify_size,
    )
except ImportError:
    from .symmetric_encryption import (
        DEFAULT_MAX_SIZE,
        aes_encrypt_message,
        aes_decrypt_message,
        verify_size,
    )
# Try to import as absolute when used as module, import as relative for autotests
try:
    from cryptidy.hf_handling import add_hf, remove_hf
except ImportError:
    from .hf_handling import add_hf, remove_hf
# Python 2.7 compat fixes (missing typing and FileNotFoundError)
try:
    from typing import Any, Tuple, Union
except ImportError:
    pass

logger = getLogger()


def generate_keys(length=2048):
    # type: (int) -> Tuple[str, str]
    """
    RSA key pair generator

    :param length: key size, at least 1024 bits, 2048 or more recommended
    :return: (tuple) private_key, public_key as PEM format
    """
    if length < 1024:
        raise ValueError("RSA key length must be >= 1024")
    private_key = RSA.generate(length)
    public_key = private_key.publickey()
    return private_key.export_key().decode(), public_key.export_key().decode()


def verify_key(key, key_type):
    # type: (str, str) -> None
    """
    Simple key type verification to make decryption debugging easier
    """
    if key is None:
        raise TypeError("No {} key provided.".format(key_type))

    if not isinstance(key, str):
        raise TypeError(
            "Wrong {} key provided. PEM encoded key should be passed, not bytes.".format(
                key_type
            )
        )
    # Private keys may use PKCS#1 (RSA PRIVATE) or PKCS#8 (PRIVATE) format
    headers = ["-----BEGIN {} KEY-----".format(key_type)]
    if key_type == "RSA PRIVATE":
        headers.append("-----BEGIN PRIVATE KEY-----")
        if "ENCRYPTED" in key:
            raise TypeError("Private keys with a passphrase are not supported.")
    if not any(header in key for header in headers):
        raise TypeError(
            "Wrong {} key provided. Does not look like a PEM encoded key.".format(
                key_type
            )
        )


def encrypt_message_hf(
    msg,
    key,
    header=b"",
    footer=b"",
    random_header_len=0,
    random_footer_len=0,
    *,
    legacy_format=False,
    max_size=DEFAULT_MAX_SIZE
):
    # type: (Any, str, Union[str, bytes], Union[str, bytes], int, int, bool, Union[int, None]) -> bytes
    """
    Optional (user called fn) add headers / footers after encrypting
    """
    return add_hf(
        msg,
        key,
        partial(encrypt_message, legacy_format=legacy_format, max_size=max_size),
        header,
        footer,
        random_header_len,
        random_footer_len,
    )


def encrypt_message(msg, public_key, *, legacy_format=False, max_size=DEFAULT_MAX_SIZE):
    # type: (Any, str, bool, Union[int, None]) -> bytes
    """
    Simple base64 wrapper for rsa_encrypt_message

    :param msg: original data, made of basic python types
    :param public_key: rsa public key
    :param legacy_format: write a message that cryptidy 1.x can read, the timestamp of which is not protected
    :param max_size: refuse messages that are bigger, in bytes. None for no limit
    :return: (bytes) base64 encoded aes encrypted message
    """
    verify_key(public_key, "PUBLIC")
    message = b64encode(
        rsa_encrypt_message(msg, public_key, legacy_format=legacy_format, max_size=None)
    )
    verify_size(message, max_size)
    return message


def rsa_encrypt_message(
    msg, public_key, *, legacy_format=False, max_size=DEFAULT_MAX_SIZE
):
    # type: (Any, str, bool, Union[int, None]) -> bytes
    """
    RSA encrypt basic python types and add an encryption timestamp

    :param msg: original data
    :param public_key: rsa public key
    :param legacy_format: write a message that cryptidy 1.x can read, the timestamp of which is not protected
    :param max_size: refuse messages that are bigger, in bytes. None for no limit
    :return: (bytes): encrypted data
    """
    # Note: No need to pickle the message, since this will be done in symmetric encryption

    try:
        # Triggers ValueError on invalid pubkey
        public_key = RSA.import_key(public_key.strip())
        cipher_rsa = PKCS1_OAEP.new(key=public_key, hashAlgo=HASH_ALGO)

        # Let's create an aes encryption key based on the RSA pubkey size
        # AES only allows 16, 24 and 32 bytes keys, use the biggest one that fits
        rsa_key_size = public_key.size_in_bits()
        if rsa_key_size < 1024:
            raise ValueError("RSA key length must be >= 1024")
        session_key_size = max(
            size for size in (16, 24, 32) if size * 64 <= rsa_key_size
        )
        session_key = get_random_bytes(session_key_size)

        # RSA encrypt the aes encryption key and use the original key to encrypt our message using AES
        enc_session_key = cipher_rsa.encrypt(session_key)
        message = enc_session_key + aes_encrypt_message(
            msg, session_key, legacy_format=legacy_format, max_size=None
        )
    except Exception as exc:  # pylint: disable=W0703,broad-except
        raise ValueError("Cannot RSA encrypt data: {}".format(exc)) from None
    verify_size(message, max_size)
    return message


def decrypt_message_hf(
    msg,
    key,
    header=None,
    footer=None,
    random_header_len=0,
    random_footer_len=0,
    *,
    ignore_warnings=False,
    objects_as_records=False,
    require_trusted_timestamp=False,
    max_size=DEFAULT_MAX_SIZE
):
    # type: (Union[bytes, str], str, Union[str, bytes], Union[str, bytes], int, int, bool, bool, bool, Union[int, None]) -> Tuple[datetime, Any]
    """
    Optional (user called fn) remove headers / footers before decrypting
    """
    return remove_hf(
        msg,
        key,
        partial(
            decrypt_message,
            ignore_warnings=ignore_warnings,
            objects_as_records=objects_as_records,
            require_trusted_timestamp=require_trusted_timestamp,
            max_size=max_size,
        ),
        header,
        footer,
        random_header_len,
        random_footer_len,
        ignore_warnings,
    )


def decrypt_message(
    msg,
    private_key,
    ignore_warnings=False,
    *,
    objects_as_records=False,
    require_trusted_timestamp=False,
    max_size=DEFAULT_MAX_SIZE
):
    # type: (Union[bytes, str], str, bool, bool, bool, Union[int, None]) -> Tuple[datetime, Any]
    """
    Simple base64 wrapper for rsa_decrypt_message

    :param msg: b64 encoded original rsa encrypted data
    :param private_key: rsa private key
    :param ignore_warnings: whether to ignore warnings
    :param objects_as_records: return safe_pickle.Record objects instead of refusing objects which are not basic types
    :param require_trusted_timestamp: refuse messages the timestamp of which may have been modified (1.x format)
    :param max_size: refuse messages that are bigger, in bytes. None for no limit
    :return: (tuple) encryption timestamp (UTC), original data
    """
    verify_key(private_key, "RSA PRIVATE")
    verify_size(msg, max_size)
    try:
        decoded_msg = b64decode(msg)
    except (TypeError, binascii_Error):
        raise TypeError(
            "decrypt_message accepts b64 encoded byte objects"
        )  # pylint: disable=W0707,raise-missing-from

    return rsa_decrypt_message(
        decoded_msg,
        private_key,
        ignore_warnings,
        objects_as_records=objects_as_records,
        require_trusted_timestamp=require_trusted_timestamp,
        max_size=None,
    )


def rsa_decrypt_message(
    msg,
    private_key,
    ignore_warnings=False,
    *,
    objects_as_records=False,
    require_trusted_timestamp=False,
    max_size=DEFAULT_MAX_SIZE
):
    # type: (bytes, str, bool, bool, bool, Union[int, None]) -> Tuple[datetime, Any]
    """
    RSA decrypt basic python types and check the encryption timestamp

    :param msg: original rsa encrypted data
    :param private_key: rsa encryption key
    :param ignore_warnings: whether to ignore warnings
    :param objects_as_records: return safe_pickle.Record objects instead of refusing objects which are not basic types
    :param require_trusted_timestamp: refuse messages the timestamp of which may have been modified (1.x format)
    :param max_size: refuse messages that are bigger, in bytes. None for no limit
    :return: (tuple) encryption timestamp (UTC), original data
    """
    verify_size(msg, max_size)
    private_key = RSA.import_key(private_key.strip())
    # Rounded up when the key size is not a multiple of 8 bits
    enc_session_key_size = private_key.size_in_bytes()

    cipher_rsa = PKCS1_OAEP.new(key=private_key, hashAlgo=HASH_ALGO)
    private_key = None  # Wipe from memory as soon as possible
    enc_session_key, aes_encrypted_msg = (
        msg[0:enc_session_key_size],
        msg[enc_session_key_size:],
    )
    try:
        session_key = cipher_rsa.decrypt(enc_session_key)
    except TypeError:
        raise TypeError(
            "You need a private key to decrypt data."
        )  # pylint: disable=W0707,raise-missing-from
    except ValueError as exc:
        raise ValueError(
            "RSA Integrity check failed, cannot decrypt data: {}".format(exc)
        ) from None

    return aes_decrypt_message(
        aes_encrypted_msg,
        session_key,
        ignore_warnings,
        objects_as_records=objects_as_records,
        require_trusted_timestamp=require_trusted_timestamp,
        max_size=None,
    )
