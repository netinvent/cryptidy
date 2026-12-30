#! /usr/bin/env python
#  -*- coding: utf-8 -*-
#
# This file is part of cryptidy module

"""
AES-256 symmetric encryption routines based on pycryptodomex / pycryptodome
This library may encrypt / decrypt basic python types, see safe_pickle


Versioning semantics:
    Major version: backward compatibility breaking changes
    Minor version: New functionality
    Patch version: Backwards compatible bug fixes

"""

__intname__ = "cryptidy.symmetric_encryption"
__author__ = "Orsiris de Jong"
__copyright__ = "Copyright (C) 2018-2026 Orsiris de Jong"
__licence__ = "BSD 3 Clause"
__version__ = "2.0.0"
__build__ = "2026123001"


from base64 import b64encode, b64decode
from binascii import Error as binascii_Error
import datetime
from functools import partial
from logging import getLogger


def timestamp_get():
    """
    Get UTC timestamp
    """
    return datetime.datetime.now(datetime.timezone.utc).timestamp()


# Try to import as absolute when used as module, import as relative for autotests
try:
    from cryptidy.padding import pad, unpad
except ImportError:
    from .padding import pad, unpad
# noqaF401: generate_key is not used here, but should be available from the pacakge, disabling flake8 check
try:
    # pylint: disable=W0611,unused-import
    from cryptidy.aes_encryption import (
        aes_encrypt,
        aes_decrypt,
        generate_key,
    )  # noqa: F401
except ImportError:
    from .aes_encryption import (
        aes_encrypt,
        aes_decrypt,
        generate_key,
    )  # noqa: F401
try:
    from cryptidy import safe_pickle
except ImportError:
    from . import safe_pickle
try:
    from cryptidy.hf_handling import add_hf, remove_hf
except ImportError:
    from .hf_handling import add_hf, remove_hf
# Python 2.7 compat fixes (missing typing and FileNotFoundError)
try:
    from typing import Any, Union, Tuple
except ImportError:
    pass

logger = getLogger()


def verify_key(aes_key):
    # type: (bytes) -> None
    """
    Simple key length and type verification to make decryption debugging easier
    """

    if not len(aes_key) in [16, 24, 32]:
        raise TypeError(
            "Wrong encryption key provided. Allowed key sizes are 16, 24 or 32 bytes."
        )
    try:
        if "BEGIN" in aes_key.decode("utf-8", errors="backslashreplace"):
            raise TypeError(
                "Wrong encryption key provided. This looks like an RSA key."
            )
    except (UnicodeDecodeError, TypeError):
        # On earlier Python versions, keys cannot be decoded
        pass
    if not isinstance(aes_key, bytes):
        raise TypeError("Wrong encryption key provided. Key type should be binary.")


def encrypt_message_hf(
    msg, key, header=b"", footer=b"", random_header_len=0, random_footer_len=0
):
    # type: (Any, bytes, Union[str, bytes], Union[str, bytes], int, int) -> bytes
    """
    Optional (user called fn) add headers / footers after encrypting
    """
    return add_hf(
        msg, key, encrypt_message, header, footer, random_header_len, random_footer_len
    )


def encrypt_message(msg, aes_key):
    # type: (Any, bytes) -> bytes
    """
    Simple base64 wrapper for aes_encrypt_message
    """
    verify_key(aes_key)
    return b64encode(aes_encrypt_message(msg, aes_key))


def aes_encrypt_message(msg, aes_key):
    # type: (Any, bytes) -> bytes
    """
    AES encrypt basic python types and add an encryption timestamp

    :param msg: original data, made of basic python types
    :param aes_key: aes encryption key
    :return: (bytes): encrypted data
    """

    try:
        nonce, tag, ciphertext = aes_encrypt(safe_pickle.dumps(msg), aes_key)

        timestamp = pad(str(timestamp_get())).encode("utf-8")
        return nonce + tag + timestamp + ciphertext
    except Exception as exc:  # pylint: disable=W0703,broad-except
        raise ValueError(
            "Cannot AES encrypt data: %s." % exc
        )  # pylint: disable=W0707,raise-missing-from


def decrypt_message_hf(
    msg,
    key,
    header=None,
    footer=None,
    random_header_len=0,
    random_footer_len=0,
    *,
    objects_as_records=False
):
    # type: (Union[bytes, str], bytes, Union[str, bytes], Union[str, bytes], int, int, bool) -> Tuple[datetime.datetime, Any]
    """
    Optional (user called fn) remove headers / footers before decrypting
    """
    return remove_hf(
        msg,
        key,
        partial(decrypt_message, objects_as_records=objects_as_records),
        header,
        footer,
        random_header_len,
        random_footer_len,
    )


def decrypt_message(msg, aes_key, *, objects_as_records=False):
    # type: (Union[bytes, str], bytes, bool) -> Tuple[datetime.datetime, Any]
    """
    Simple base64 wrapper for aes_decrypt_message that adds optional headers and footers for message identification

    :param msg: b64 encoded original aes encrypted data
    :param aes_key: aes encryption key
    :param objects_as_records: return safe_pickle.Record objects instead of refusing objects which are not basic types
    :return: (tuple) encryption timestamp, original data
    """
    verify_key(aes_key)
    try:
        decoded_msg = b64decode(msg)
    except (TypeError, binascii_Error):
        raise TypeError(
            "decrypt_message accepts b64 encoded byte objects"
        )  # pylint: disable=W0707,raise-missing-from
    return aes_decrypt_message(
        decoded_msg, aes_key, objects_as_records=objects_as_records
    )


def aes_decrypt_message(
    msg, aes_key, ignore_warnings=False, *, objects_as_records=False
):
    # type: (bytes, bytes, bool, bool) -> Tuple[datetime.datetime, Any]
    """
    AES decrypt basic python types and check the encryption timestamp

    :param msg: original aes encrypted data
    :param aes_key: aes encryption key
    :param ignore_warnings: whether to ignore warnings or not
    :param objects_as_records: return safe_pickle.Record objects instead of refusing objects which are not basic types
    :return: (tuple) encryption timestamp, original data
    """
    nonce, tag, timestamp, ciphertext = (msg[0:16], msg[16:32], msg[32:64], msg[64:])

    try:
        source_timestamp = float(unpad(timestamp.decode("utf-8")))
        timestamp_now = timestamp_get()
        if source_timestamp > timestamp_now and ignore_warnings is not True:
            msg = "*** WARNING *** Encrypted data timestamp is in future\n"
            logger.warning(msg)
        source_timestamp = datetime.datetime.fromtimestamp(source_timestamp)
    except (
        TypeError,
        AttributeError,
        UnicodeDecodeError,
        ValueError,
        IndexError,
    ) as exc:
        raise ValueError(
            "Encryption timestamp is bogus: {}".format(exc)
        )  # pylint: disable=W0707,raise-missing-from

    try:
        data = aes_decrypt(aes_key, nonce, tag, ciphertext)
        aes_key = None  # Wipe from memory as soon as possible
        data = safe_pickle.loads(data, objects_as_records)
        return source_timestamp, data
    except Exception as exc:  # pylint: disable=W0703,broad-except
        raise ValueError("Cannot decrypt AES data: {}".format(exc)) from None
