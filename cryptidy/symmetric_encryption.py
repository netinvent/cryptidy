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
__copyright__ = "Copyright (C) 2018-2027 Orsiris de Jong"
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

# Messages are made of nonce (16 bytes), tag (16 bytes), timestamp (32 bytes) and encrypted data
# The timestamp is readable without key:
#   cryptidy 1.x: "1700000000.123", not covered by the tag, so anyone may modify it
#   cryptidy 2.x: "2:1700000000.123", covered by the tag. Removing the prefix makes decryption fail too
FORMAT_PREFIX = "2:"
TIMESTAMP_LEN = 32

# Big messages need memory and time to decode, even when they contain nothing useful
DEFAULT_MAX_SIZE = 10 * 1024 * 1024


def verify_key(aes_key):
    # type: (bytes) -> None
    """
    Simple key length and type verification to make decryption debugging easier
    """

    if aes_key is None:
        raise TypeError("No encryption key provided.")
    # The text version of bytes contains readable characters as is
    if "-----BEGIN" in repr(aes_key):
        raise TypeError("Wrong encryption key provided. This looks like an RSA key.")
    if not isinstance(aes_key, bytes):
        raise TypeError("Wrong encryption key provided. Key type should be binary.")
    if not len(aes_key) in [16, 24, 32]:
        raise TypeError(
            "Wrong encryption key provided. Allowed key sizes are 16, 24 or 32 bytes."
        )


def verify_size(msg, max_size):
    # type: (Union[bytes, str], Union[int, None]) -> None
    """
    Refuse messages that are too big, before doing anything with them
    """
    if max_size is not None and isinstance(msg, (bytes, str)) and len(msg) > max_size:
        raise ValueError(
            "Message has {} bytes, which is more than the {} allowed ones. Use max_size to change this limit".format(
                len(msg), max_size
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
    # type: (Any, bytes, Union[str, bytes], Union[str, bytes], int, int, bool, Union[int, None]) -> bytes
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


def encrypt_message(msg, aes_key, *, legacy_format=False, max_size=DEFAULT_MAX_SIZE):
    # type: (Any, bytes, bool, Union[int, None]) -> bytes
    """
    Simple base64 wrapper for aes_encrypt_message

    :param msg: original data, made of basic python types
    :param aes_key: aes encryption key
    :param legacy_format: write a message that cryptidy 1.x can read, the timestamp of which is not protected
    :param max_size: refuse messages that are bigger, in bytes. None for no limit
    :return: (bytes) base64 encoded aes encrypted message
    """
    verify_key(aes_key)
    message = b64encode(
        aes_encrypt_message(msg, aes_key, legacy_format=legacy_format, max_size=None)
    )
    verify_size(message, max_size)
    return message


def aes_encrypt_message(
    msg, aes_key, *, legacy_format=False, max_size=DEFAULT_MAX_SIZE
):
    # type: (Any, bytes, bool, Union[int, None]) -> bytes
    """
    AES encrypt basic python types and add an encryption timestamp

    :param msg: original data, made of basic python types
    :param aes_key: aes encryption key
    :param legacy_format: write a message that cryptidy 1.x can read, the timestamp of which is not protected
    :param max_size: refuse messages that are bigger, in bytes. None for no limit
    :return: (bytes): encrypted data
    """

    try:
        timestamp = str(timestamp_get())
        if not legacy_format:
            timestamp = FORMAT_PREFIX + timestamp
        timestamp = pad(timestamp, TIMESTAMP_LEN).encode("utf-8")
        nonce, tag, ciphertext = aes_encrypt(
            safe_pickle.dumps(msg), aes_key, b"" if legacy_format else timestamp
        )
        message = nonce + tag + timestamp + ciphertext
    except Exception as exc:  # pylint: disable=W0703,broad-except
        raise ValueError(
            "Cannot AES encrypt data: %s." % exc
        )  # pylint: disable=W0707,raise-missing-from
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
    # type: (Union[bytes, str], bytes, Union[str, bytes], Union[str, bytes], int, int, bool, bool, bool, Union[int, None]) -> Tuple[datetime.datetime, Any]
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
    aes_key,
    ignore_warnings=False,
    *,
    objects_as_records=False,
    require_trusted_timestamp=False,
    max_size=DEFAULT_MAX_SIZE
):
    # type: (Union[bytes, str], bytes, bool, bool, bool, Union[int, None]) -> Tuple[datetime.datetime, Any]
    """
    Simple base64 wrapper for aes_decrypt_message that adds optional headers and footers for message identification

    :param msg: b64 encoded original aes encrypted data
    :param aes_key: aes encryption key
    :param ignore_warnings: whether to ignore warnings or not
    :param objects_as_records: return safe_pickle.Record objects instead of refusing objects which are not basic types
    :param require_trusted_timestamp: refuse messages the timestamp of which may have been modified (1.x format)
    :param max_size: refuse messages that are bigger, in bytes. None for no limit
    :return: (tuple) encryption timestamp (UTC), original data
    """
    verify_key(aes_key)
    verify_size(msg, max_size)
    try:
        decoded_msg = b64decode(msg)
    except (TypeError, binascii_Error):
        raise TypeError(
            "decrypt_message accepts b64 encoded byte objects"
        )  # pylint: disable=W0707,raise-missing-from
    return aes_decrypt_message(
        decoded_msg,
        aes_key,
        ignore_warnings,
        objects_as_records=objects_as_records,
        require_trusted_timestamp=require_trusted_timestamp,
        max_size=None,
    )


def _parse_timestamp(timestamp):
    # type: (bytes) -> Tuple[datetime.datetime, bool]
    """
    Decode the timestamp of a message

    :return: (tuple) UTC timestamp, True if the timestamp is covered by the encryption tag
    """
    try:
        text = unpad(timestamp.decode("utf-8"))
        is_trusted = text.startswith(FORMAT_PREFIX)
        if is_trusted:
            text = text[len(FORMAT_PREFIX) :]
        # Unlike fromtimestamp(), this works for the same dates on all platforms
        epoch = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
        return epoch + datetime.timedelta(seconds=float(text)), is_trusted
    except (ValueError, IndexError, OverflowError) as exc:
        raise ValueError("Encryption timestamp is bogus: {}".format(exc)) from None


def aes_decrypt_message(
    msg,
    aes_key,
    ignore_warnings=False,
    *,
    objects_as_records=False,
    require_trusted_timestamp=False,
    max_size=DEFAULT_MAX_SIZE
):
    # type: (bytes, bytes, bool, bool, bool, Union[int, None]) -> Tuple[datetime.datetime, Any]
    """
    AES decrypt basic python types and check the encryption timestamp

    :param msg: original aes encrypted data
    :param aes_key: aes encryption key
    :param ignore_warnings: whether to ignore warnings or not
    :param objects_as_records: return safe_pickle.Record objects instead of refusing objects which are not basic types
    :param require_trusted_timestamp: refuse messages the timestamp of which may have been modified (1.x format)
    :param max_size: refuse messages that are bigger, in bytes. None for no limit
    :return: (tuple) encryption timestamp (UTC), original data
    """
    verify_size(msg, max_size)
    nonce, tag, timestamp, ciphertext = (msg[0:16], msg[16:32], msg[32:64], msg[64:])

    source_timestamp, is_trusted = _parse_timestamp(timestamp)
    if require_trusted_timestamp and not is_trusted:
        raise ValueError(
            "Encryption timestamp cannot be trusted, message uses cryptidy 1.x format"
        )

    try:
        data = aes_decrypt(
            aes_key, nonce, tag, ciphertext, timestamp if is_trusted else b""
        )
        aes_key = None  # Wipe from memory as soon as possible
        data = safe_pickle.loads(data, objects_as_records)
    except Exception as exc:  # pylint: disable=W0703,broad-except
        raise ValueError("Cannot decrypt AES data: {}".format(exc)) from None

    # Only now do we know that the timestamp has not been modified
    if source_timestamp.timestamp() > timestamp_get() and ignore_warnings is not True:
        logger.warning("*** WARNING *** Encrypted data timestamp is in future\n")
    return source_timestamp, data
