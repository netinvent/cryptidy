#! /usr/bin/env python
#  -*- coding: utf-8 -*-
#
# This file is part of cryptidy module

"""
Add or remove headers / footers to byte messages

Versioning semantics:
    Major version: backward compatibility breaking changes
    Minor version: New functionality
    Patch version: Backwards compatible bug fixes

"""

__intname__ = "cryptidy.hf_handling"
__author__ = "Orsiris de Jong"
__copyright__ = "Copyright (C) 2018-2027 Orsiris de Jong"
__licence__ = "BSD 3 Clause"
__version__ = "2.0.0"
__build__ = "2026123001"


from datetime import datetime
from logging import getLogger

# Python 2.7 compat fixes (missing typing and FileNotFoundError)
try:
    from typing import Any, Union, Callable, Tuple
except ImportError:
    pass
# noqaF401: generate_key is not used here, but should be available from the pacakge, disabling flake8 check
try:
    # pylint: disable=W0611,unused-import
    from cryptidy.aes_encryption import (
        generate_random_string,
    )  # noqa: F401
except ImportError:
    from .aes_encryption import (
        generate_random_string,
    )  # noqa: F401

logger = getLogger()


def add_hf(
    msg,
    key,
    encrypt_fn,
    header=b"",
    footer=b"",
    random_header_len=0,
    random_footer_len=0,
):
    # type: (Any, str, Callable, Union[str, bytes], Union[str, bytes], int, int) -> bytes
    """
    Simple wrapper for encrypt_message that adds  a given (or random) header and footer
    This function solely exists for compat reasons
    When a header/footer is added, it serves for message identification (eg like rsa key header/footers)
    When random bytes are requested, it serves to additional scramble data
    """
    header = _to_bytes(header) or b""
    footer = _to_bytes(footer) or b""
    if random_header_len > 0:
        header += generate_random_string(random_header_len).encode("utf-8")
    if random_footer_len > 0:
        footer += generate_random_string(random_footer_len).encode("utf-8")
    return header + encrypt_fn(msg, key) + footer


def remove_hf(
    msg,
    key,
    decrypt_fn,
    header=None,
    footer=None,
    random_header_len=0,
    random_footer_len=0,
    ignore_warnings=False,
):
    # type: (Union[bytes, str], str, Callable, Union[str, bytes], Union[str, bytes], int, int, bool) -> Tuple[datetime, Any]
    """
    Simple wrapper for decrypt_message that adds random header and footer chars
    This function solely exists for compat reasons

    A message with another header or footer than the expected one is still decrypted if the length is right, since
    these may contain a version number. They are not protected, hence never prove where a message comes from
    """
    # Lengths need to be counted in bytes, since that's what add_hf() has added
    msg, header, footer = _to_bytes(msg), _to_bytes(header), _to_bytes(footer)

    # A message is made of header, random header, encrypted data, footer, random footer
    # Copied messages often get additional spaces or newlines, which are never part of the random characters
    if header:
        if not msg.startswith(header) and msg.lstrip().startswith(header):
            msg = msg.lstrip()
        if not msg.startswith(header) and ignore_warnings is not True:
            logger.warning("Message does not have the expected header")
        msg = msg[len(header) :]
    elif random_header_len > 0:
        msg = msg.lstrip()
    msg = msg[random_header_len:]

    if random_footer_len > 0:
        msg = msg.rstrip()[:-random_footer_len]
    if footer:
        if not msg.endswith(footer) and msg.rstrip().endswith(footer):
            msg = msg.rstrip()
        if not msg.endswith(footer) and ignore_warnings is not True:
            logger.warning("Message does not have the expected footer")
        msg = msg[: -len(footer)]
    return decrypt_fn(msg, key)


def _to_bytes(value):
    # type: (Union[bytes, str, None]) -> Union[bytes, None]
    return value.encode("utf-8") if isinstance(value, str) else value
