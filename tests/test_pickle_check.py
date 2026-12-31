#! /usr/bin/env python
#  -*- coding: utf-8 -*-
#
# This file is part of cryptidy module

"""
Tests that a message cannot crash Python nor keep it busy, and that valid messages are not refused

Hostile messages are decoded by another process, since a crash would stop the tests
"""

import collections
import datetime
import decimal
import io
import os
import pickle
import pickletools
import random
import struct
import subprocess
import sys
import uuid

import pytest

from cryptidy import asymmetric_encryption, pickle_check, safe_pickle

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Python uses the remainder of the division by this number as hash
MODULUS = sys.hash_info.modulus
PROTOCOL = b"\x80\x04"

DECODE = """
import sys
from cryptidy import safe_pickle
data = sys.stdin.buffer.read()
try:
    safe_pickle.loads(data, objects_as_records=True)
    print("decoded")
except ValueError as exc:
    print("refused:", exc)
"""


def decode(payload):
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([ROOT] + sys.path))
    # Decoding takes less than a second, but computers that run tests may be slow
    process = subprocess.run(
        [sys.executable, "-c", DECODE],
        input=payload,
        stdout=subprocess.PIPE,
        timeout=20,
        env=env,
    )
    assert process.returncode == 0, "Python crashed"
    return process.stdout.decode()


def number(value):
    data = value.to_bytes(value.bit_length() // 8 + 1, "little", signed=True)
    return b"\x8a" + struct.pack("B", len(data)) + data


def text(value):
    value = value.encode()
    return b"X" + struct.pack("<I", len(value)) + value


def get_class(name):
    module = "collections" if name == "OrderedDict" else "builtins"
    module = {"Decimal": "decimal", "UUID": "uuid"}.get(name, module)
    return "c{}\n{}\n".format(module, name).encode()


def in_dict(keys):
    return PROTOCOL + b"}(" + b"".join(key + b"N" for key in keys) + b"u."


def in_set(keys):
    return PROTOCOL + b"\x8f(" + b"".join(keys) + b"\x90."


def in_set_call(keys):
    return PROTOCOL + get_class("set") + b"](" + b"".join(keys) + b"e\x85R."


COUNT = 20000
NUMBERS = [number(MODULUS * index) for index in range(1, COUNT)]
UUIDS = [
    get_class("UUID") + b")\x81}" + text("int") + value + b"sb" for value in NUMBERS
]
DECIMALS = [
    get_class("Decimal") + text(str(MODULUS * index)) + b"\x85R"
    for index in range(1, COUNT)
]
COMPLEX = [
    # The hash of the imaginary part is multiplied by 1000003, then added
    get_class("complex")
    + b"G"
    + struct.pack(">d", -1000003.0 * index)
    + b"G"
    + struct.pack(">d", float(index))
    + b"\x86R"
    for index in range(1, COUNT)
]

DEEP_TUPLE = b")" + b"\x85" * 1000000
# Every tuple contains the previous one twice
DOUBLED_TUPLE = b")" + b"2\x86" * 60

# A list of 100000 numbers as first memo entry, used again and again
LONG_LIST = b"](" + b"K\x01" * 100000 + b"eq\x000"
BIG_NUMBER = b"\x8b" + struct.pack("<i", 1000000) + b"\x01" * 1000000 + b"q\x000"
BIG_TEXT = text("1" * 1000000) + b"q\x000"
BIG_BYTES = b"B" + struct.pack("<I", 1000000) + b"x" * 1000000 + b"q\x000"

HOSTILE = {
    "deep tuple as key": in_dict([DEEP_TUPLE]),
    "deep tuple in set": in_set([DEEP_TUPLE]),
    "deep tuple in set call": in_set_call([DEEP_TUPLE]),
    "deep tuple in frozenset": PROTOCOL + b"(" + DEEP_TUPLE + b"\x91.",
    "deep tuple alone": PROTOCOL + DEEP_TUPLE + b".",
    "doubled tuple as key": in_dict([DOUBLED_TUPLE]),
    "doubled tuple in set": in_set([DOUBLED_TUPLE]),
    "doubled tuple in set call": in_set_call([DOUBLED_TUPLE]),
    "doubled tuple in ordered dict": PROTOCOL
    + get_class("OrderedDict")
    + b"](("
    + DOUBLED_TUPLE
    + b"Nte\x85R.",
    "doubled tuple in ordered dict lists": PROTOCOL
    + get_class("OrderedDict")
    + b"](]("
    + DOUBLED_TUPLE
    + b"Nee\x85R.",
    "doubled tuple as record key": PROTOCOL
    + b"capp\nClass\n)\x81"
    + DOUBLED_TUPLE
    + b"Ns.",
    "doubled tuple in state": PROTOCOL
    + b"capp\nClass\n)\x81}"
    + DOUBLED_TUPLE
    + b"Nsb.",
    "doubled tuple as uuid value": in_dict(
        [get_class("UUID") + b")\x81}" + text("int") + DOUBLED_TUPLE + b"sb"]
    ),
    "same hash numbers": in_dict(NUMBERS),
    "same hash numbers in set": in_set(NUMBERS),
    "same hash numbers in set call": in_set_call(NUMBERS),
    "same hash tuples": in_dict([value + b"\x85" for value in NUMBERS]),
    "same hash frozensets": in_dict([b"(" + value + b"\x91" for value in NUMBERS]),
    "same hash uuids": in_dict(UUIDS),
    "same hash decimals": in_dict(DECIMALS),
    "same hash complex": in_dict(COMPLEX),
    "huge memo index": PROTOCOL + b"K\x01r\xff\xff\xff\xef.",
    "huge memo index as text": b"I1\np4000000000\n.",
    "long tuple as key": PROTOCOL
    + b"("
    + b"K\x01" * 100000
    + b"tq\x000]("
    + b"}h\x00Ns" * 100000
    + b"e.",
    "long list in sets": PROTOCOL
    + LONG_LIST
    + b"]("
    + (get_class("set") + b"h\x00\x85R") * 20000
    + b"e.",
    "big number as key": PROTOCOL + BIG_NUMBER + b"](" + b"}h\x00Ns" * 100000 + b"e.",
    "big text in decimals": PROTOCOL
    + BIG_TEXT
    + b"]("
    + (get_class("Decimal") + b"h\x00\x85R") * 20000
    + b"e.",
    "big bytes in bytearrays": PROTOCOL
    + BIG_BYTES
    + b"]("
    + (get_class("bytearray") + b"h\x00\x85R") * 20000
    + b"e.",
}

DOUBLED_LIST = b"](" + DOUBLED_TUPLE + b"e"

# These would make the unpickler do something else than what has been checked
EVASIONS = {
    "replace list item": PROTOCOL
    + get_class("set")
    + b"]K\x01aK\x00"
    + DOUBLED_TUPLE
    + b"s\x85R.",
    "replace class method": PROTOCOL
    + get_class("set")
    + b"q\x00N}"
    + text("__new__")
    + b"capp\nClass\n"
    + b"s\x86b0h\x00)R.",
    "replace append": PROTOCOL
    + get_class("OrderedDict")
    + b")R}"
    + text("extend")
    + get_class("set")
    + b"sb("
    + DOUBLED_TUPLE
    + b"e.",
    "replace add": PROTOCOL
    + get_class("OrderedDict")
    + b")R}"
    + text("add")
    + get_class("set")
    + b"sb("
    + DOUBLED_LIST
    + b"\x90.",
    "replace setstate": PROTOCOL
    + get_class("OrderedDict")
    + b")R}"
    + text("__setstate__")
    + get_class("set")
    + b"sb"
    + DOUBLED_LIST
    + b"b.",
    "octal number": in_dict([b"I010\n"]),
    "hexadecimal number": in_dict([b"I0x10\n"]),
    "extension": PROTOCOL + b"\x82\x01.",
}


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_messages_are_refused(name):
    assert decode(HOSTILE[name]).startswith("refused:")


@pytest.mark.parametrize("name", EVASIONS)
def test_check_cannot_be_evaded(name):
    with pytest.raises(Exception):
        pickle_check.check(EVASIONS[name], safe_pickle._is_safe_type)
    assert decode(EVASIONS[name]).startswith("refused:")


def test_hostile_message_with_public_key(monkeypatch):
    private_key, public_key = asymmetric_encryption.generate_keys(1024)
    monkeypatch.setattr(safe_pickle, "dumps", lambda _: in_dict([DOUBLED_TUPLE]))
    message = asymmetric_encryption.encrypt_message(None, public_key)
    with pytest.raises(ValueError, match="too long"):
        asymmetric_encryption.decrypt_message(message, private_key)


# --- Valid messages


def random_data(rng, depth=0):
    kinds = 12 if depth > 4 else 17
    kind = rng.randrange(kinds)
    if kind < 12:
        return random_key(rng, kind)
    size = rng.randrange(6)
    if kind == 12:
        return [random_data(rng, depth + 1) for _ in range(size)]
    if kind == 13:
        return tuple(random_data(rng, depth + 1) for _ in range(size))
    keys = [random_key(rng) for _ in range(size)]
    if kind == 14:
        return set(keys)
    pairs = [(key, random_data(rng, depth + 1)) for key in keys]
    return dict(pairs) if kind == 15 else collections.OrderedDict(pairs)


def random_key(rng, kind=None):
    kind = rng.randrange(14) if kind is None else kind
    if kind == 0:
        return rng.choice([None, True, False, 0, 1, -1, -2])
    if kind == 1:
        return rng.randrange(-(2**70), 2**70)
    if kind == 2:
        return rng.randrange(-300, 70000)
    if kind == 3:
        return rng.uniform(-1e9, 1e9)
    if kind == 4:
        return rng.choice(["", "é\n", "int", "__dict__", "x" * 2000])
    if kind == 5:
        return bytes(bytearray(rng.randrange(256) for _ in range(5)))
    if kind == 6:
        return uuid.UUID(int=rng.randrange(2**128))
    if kind == 7:
        return decimal.Decimal(rng.randrange(10**6)) / 7
    if kind == 8:
        return complex(rng.randrange(9), rng.random())
    if kind == 9:
        return datetime.datetime(2024, 1, 2, tzinfo=datetime.timezone.utc)
    if kind == 10:
        return datetime.timedelta(rng.randrange(99), 1)
    if kind == 11:
        return datetime.date(2024, 1, rng.randrange(1, 28))
    items = [random_key(rng) for _ in range(rng.randrange(4))]
    return tuple(items) if kind == 12 else frozenset(items)


@pytest.mark.parametrize("protocol", range(3, pickle.HIGHEST_PROTOCOL + 1))
def test_random_data_is_accepted(protocol):
    rng = random.Random(protocol)
    for _ in range(500):
        data = [random_data(rng) for _ in range(5)]
        assert safe_pickle.loads(pickle.dumps(data, protocol)) == data
        assert safe_pickle.loads(safe_pickle.dumps(data)) == data


def test_hashes_are_the_real_ones():
    """
    Keys with the same hash would not be noticed otherwise
    """
    rng = random.Random(1)
    checked = 0
    for _ in range(3000):
        kind = rng.choice([0, 1, 2, 3, 5, 6, 7, 8, 12, 13])
        key = random_key(rng, kind)
        if any(type(item) in (datetime.date, datetime.timedelta) for item in walk(key)):
            continue
        if any(type(item) is datetime.datetime for item in walk(key)):
            continue
        if any(type(item) is str and len(item) > 1000 for item in walk(key)):
            continue
        hashes = [hash(item) for item in key] if type(key) is frozenset else []
        if len(set(hashes)) != len(hashes):
            continue
        checker = pickle_check._Checker(
            safe_pickle.dumps({key: 1}), safe_pickle._is_safe_type
        )
        stack = checker.stack
        checker.check()
        assert list(stack[-1].seen) == [hash(key)]
        checked += 1
    assert checked > 1000


def walk(key):
    yield key
    if type(key) in (tuple, frozenset):
        for item in key:
            for sub_item in walk(item):
                yield sub_item


@pytest.mark.parametrize("protocol", range(3, pickle.HIGHEST_PROTOCOL + 1))
def test_large_data_is_accepted(protocol):
    data = [
        {index: str(index) for index in range(20000)},
        {uuid.UUID(int=index << 64): index for index in range(5000)},
        {(index, str(index)): (index,) for index in range(20000)},
        {decimal.Decimal(index) / 8 for index in range(20000)},
        {index * 2**40 for index in range(20000)},
        [{"shared": "text", "values": (1, 2)} for _ in range(5000)],
        {frozenset([index]) for index in range(5000)},
        b"\x85\x86" * 1000000,
        {"x" * 100000: 1},
    ]
    assert safe_pickle.loads(pickle.dumps(data, protocol)) == data


def test_large_data_without_memo_is_accepted():
    """
    Objects may be freed while checking, others must not be taken for them
    """
    start = datetime.datetime(2024, 1, 2)
    data = {start + datetime.timedelta(index): 1 for index in range(5000)}
    # Add elements one by one, so the check frees each key right after usage
    output = io.BytesIO()
    pickler = pickle._Pickler(output, 4)
    pickler._BATCHSIZE = 1
    pickler.dump(data)
    assert safe_pickle.loads(pickletools.optimize(output.getvalue())) == data


def test_nested_data_is_accepted():
    for build in (lambda x: (x,), lambda x: [x], lambda x: {1: x}):
        data = ()
        for _ in range(200):
            data = build(data)
        assert safe_pickle.loads(safe_pickle.dumps(data)) == data
    key = ()
    for _ in range(200):
        key = (key,)
    assert safe_pickle.loads(safe_pickle.dumps({key: 1})) == {key: 1}


def test_damaged_data_never_crashes():
    """
    Errors other than ValueError would be a bug too
    """
    rng = random.Random(2)
    for _ in range(3000):
        data = bytearray(safe_pickle.dumps(random_data(rng)))
        for _ in range(rng.randrange(1, 4)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            safe_pickle.loads(bytes(data), objects_as_records=True)
        except ValueError:
            pass
