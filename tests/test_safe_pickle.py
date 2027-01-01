#! /usr/bin/env python
#  -*- coding: utf-8 -*-
#
# This file is part of cryptidy module

"""
Tests that decryption never runs code, that data is not altered, and that older messages stay readable
"""

import collections
import datetime
import decimal
import enum
import os
import pickle
import struct
import uuid
from base64 import b64encode

import pytest

from cryptidy import asymmetric_encryption, safe_pickle, symmetric_encryption
from cryptidy.aes_encryption import aes_encrypt
from cryptidy.padding import pad

from messages_1_2_4 import AES_KEY, AES_MESSAGES, RSA_MESSAGES, RSA_PRIVATE_KEY

UTC = datetime.timezone.utc

BASIC = {
    1: "a",
    "1": "b",
    (1, 2): b"\x00\xff",
    None: [True, 1.5, 2**99, {"deep": (1,)}],
    "set": {1, 2},
    "frozen": frozenset([3]),
    "bytearray": bytearray(b"x"),
    "complex": 1j,
    "date": datetime.date(2024, 1, 2),
    "naive": datetime.datetime(2024, 1, 2, 3, 4, 5, 6),
    "aware": datetime.datetime(2024, 1, 2, tzinfo=UTC),
    "time": datetime.time(1, 2),
    "delta": datetime.timedelta(1, 2, 3),
    "decimal": decimal.Decimal("1.20"),
    "uuid": uuid.UUID("12345678123456781234567812345678"),
    "ordered": collections.OrderedDict([("z", 1), ("a", 2)]),
}


def assert_same(result, expected):
    """
    Equality is not enough, since 1 == True == 1.0
    """
    assert type(result) is type(expected)
    assert result == expected
    if isinstance(expected, dict):
        for (key, value), (exp_key, exp_value) in zip(result.items(), expected.items()):
            assert_same(key, exp_key)
            assert_same(value, exp_value)
    elif isinstance(expected, (list, tuple)):
        for value, exp_value in zip(result, expected):
            assert_same(value, exp_value)


def aes_message(payload):
    """
    What an attacker would do: encrypt any payload they want
    """
    nonce, tag, ciphertext = aes_encrypt(payload, AES_KEY)
    timestamp = pad("1700000000.0").encode("utf-8")
    return b64encode(nonce + tag + timestamp + ciphertext)


def decrypt(message, **kwargs):
    return symmetric_encryption.decrypt_message(message, AES_KEY, **kwargs)[1]


def global_opcode(module, name):
    return "c{}\n{}\n".format(module, name).encode("utf-8")


class RunsCode(object):
    def __init__(self, path):
        self.path = path

    def __reduce__(self):
        return os.mkdir, (self.path,)


# --- Attacks


@pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
@pytest.mark.parametrize("objects_as_records", [False, True])
def test_code_is_not_run(tmp_path, protocol, objects_as_records):
    target = str(tmp_path / "created")
    payload = pickle.dumps(RunsCode(target), protocol)
    try:
        result = decrypt(aes_message(payload), objects_as_records=objects_as_records)
        assert objects_as_records
        assert result.args == (target,)
    except ValueError:
        assert not objects_as_records
    assert not os.path.exists(target)

    # Make sure the attack is a real one
    pickle.loads(payload)
    assert os.path.exists(target)


def test_code_is_not_run_with_public_key(tmp_path, monkeypatch):
    target = str(tmp_path / "created")
    private_key, public_key = asymmetric_encryption.generate_keys(1024)
    monkeypatch.setattr(safe_pickle, "dumps", pickle.dumps)
    message = asymmetric_encryption.encrypt_message(RunsCode(target), public_key)
    with pytest.raises(ValueError, match="not allowed"):
        asymmetric_encryption.decrypt_message(message, private_key)
    assert not os.path.exists(target)


@pytest.mark.parametrize(
    "payload",
    [
        global_opcode("os", "system") + b".",
        b"(Vecho\nios\nsystem\n.",
        global_opcode("builtins", "eval") + b".",
        global_opcode("__builtin__", "eval") + b".",
        global_opcode("builtins", "getattr") + b".",
        global_opcode("datetime", "sys.modules") + b".",
        global_opcode("cryptidy.safe_pickle", "SAFE_TYPES") + b".",
        b"Pwhatever\n.",
        b"\x80\x02\x82\x01.",
        b"not a pickle",
        b"",
        b"\x80\x04]",
        b"\x80\x04",
        b"\x80\xff.",
    ],
)
def test_bad_payloads_are_refused(payload):
    with pytest.raises(ValueError):
        decrypt(aes_message(payload))


@pytest.mark.parametrize("objects_as_records", [False, True])
def test_class_name_is_not_run_as_code(tmp_path, objects_as_records):
    """
    Errors contain names chosen by the sender. Cryptidy 1.x raised errors with exec()
    """
    target = str(tmp_path / "created").replace("\\", "/")
    name = 'x", __import__("os").mkdir("{}"), "'.format(target)
    # Second global makes loading fail with records too
    payload = global_opcode(name, name) + b"0Pfail\n."
    with pytest.raises(ValueError):
        decrypt(aes_message(payload), objects_as_records=objects_as_records)
    assert not os.path.exists(target)


@pytest.mark.parametrize(
    "message", ['a "quoted" text', "a\nnew line", '") or 1/0 or ("']
)
def test_encryption_error_text_is_not_run_as_code(message, monkeypatch):
    def fail(_):
        raise RuntimeError(message)

    monkeypatch.setattr(safe_pickle, "dumps", fail)
    _, public_key = asymmetric_encryption.generate_keys(1024)
    with pytest.raises(ValueError) as exc_info:
        asymmetric_encryption.encrypt_message("x", public_key)
    assert message in str(exc_info.value)


@pytest.mark.parametrize("module, name", list(safe_pickle.SAFE_TYPES))
def test_safe_types_cannot_be_modified(module, name):
    # Push the class, then set its attribute "hacked" to 1
    payload = global_opcode(module, name) + b"(N}Vhacked\nI1\nstb."
    try:
        decrypt(aes_message(payload))
    except ValueError:
        pass
    real_class = getattr(__import__(module), name)
    assert not hasattr(real_class, "hacked")


def test_records_cannot_be_modified():
    payload = global_opcode("app", "Class") + b"(N}Vhacked\nI1\nstb."
    try:
        decrypt(aes_message(payload), objects_as_records=True)
    except ValueError:
        pass
    assert not hasattr(safe_pickle.Record, "hacked")


def test_bytearray_cannot_eat_memory():
    payload = global_opcode("builtins", "bytearray") + b"(I1000000000000\ntR."
    with pytest.raises(ValueError, match="bytearray"):
        decrypt(aes_message(payload))


@pytest.mark.parametrize("encoding", ["utf-8", "latin-1\\x00", "rot13", ""])
def test_bytearray_only_accepts_what_pickle_writes(encoding):
    payload = global_opcode("builtins", "bytearray") + "(Vx\nV{}\ntR.".format(
        encoding
    ).encode("utf-8")
    with pytest.raises(ValueError, match="bytearray"):
        decrypt(aes_message(payload))


# --- Data is not altered


@pytest.mark.parametrize("module", ["builtins", "__builtin__"])
def test_bytearray_written_as_text(module):
    """
    Python 2 and PyPy up to 3.7 write them this way
    """
    data = bytearray(range(256))
    text = data.decode("latin-1").encode("utf-8")
    payload = (
        b"\x80\x02"
        + global_opcode(module, "bytearray")
        + b"X"
        + struct.pack("<I", len(text))
        + text
        + b"X\x07\x00\x00\x00latin-1\x86R."
    )
    assert pickle.loads(payload) == data
    assert_same(decrypt(aes_message(payload)), data)


def test_basic_types_are_identical():
    assert_same(decrypt(symmetric_encryption.encrypt_message(BASIC, AES_KEY)), BASIC)


@pytest.mark.parametrize("protocol", range(3, pickle.HIGHEST_PROTOCOL + 1))
def test_all_pickle_protocols_are_readable(protocol):
    assert_same(decrypt(aes_message(pickle.dumps(BASIC, protocol))), BASIC)


def test_shared_and_recursive_objects():
    shared = ["x"]
    result = safe_pickle.loads(safe_pickle.dumps([shared, shared]))
    assert result[0] is result[1]
    recursive = []
    recursive.append((recursive,))
    result = safe_pickle.loads(safe_pickle.dumps(recursive))
    assert result[0][0] is result


def test_subclasses_become_basic_types():
    class Number(enum.IntEnum):
        ONE = 1

    class Text(str):
        def __str__(self):
            return "wrong"

    class Float(float):
        pass

    class Bytes(bytes):
        pass

    class Date(datetime.datetime):
        pass

    pair = collections.namedtuple("pair", "x y")
    counter = collections.defaultdict(list, a=[1])
    data = [Number.ONE, Text("é"), Float(-0.0), Bytes(b"b"), pair(1, 2), counter]
    data.append(Date(2024, 1, 2, tzinfo=UTC))
    expected = [1, "é", -0.0, b"b", (1, 2), {"a": [1]}]
    expected.append(datetime.datetime(2024, 1, 2, tzinfo=UTC))
    result = safe_pickle.loads(safe_pickle.dumps(data))
    assert_same(result, expected)
    assert str(result[2]) == "-0.0"


def test_time_zones_keep_their_offset():
    class Paris(datetime.tzinfo):
        def utcoffset(self, dt):
            return datetime.timedelta(hours=2)

    class Unknown(datetime.tzinfo):
        def utcoffset(self, dt):
            return None

    date = datetime.datetime(2024, 7, 1, 12, tzinfo=Paris())
    result = safe_pickle.loads(safe_pickle.dumps(date))
    assert result == date
    assert result.utcoffset() == datetime.timedelta(hours=2)
    with pytest.raises(ValueError, match="UTC offset"):
        safe_pickle.dumps(datetime.datetime(2024, 7, 1, tzinfo=Unknown()))


def test_nanoseconds_are_not_lost_silently():
    class Timestamp(datetime.datetime):
        nanosecond = 5

    with pytest.raises(ValueError, match="nanoseconds"):
        safe_pickle.dumps(Timestamp(2024, 1, 1))


def test_elements_are_not_lost_silently():
    class Key(str):
        def __eq__(self, other):
            return self is other

        def __hash__(self):
            return id(self)

    with pytest.raises(ValueError, match="identical"):
        safe_pickle.dumps({Key("a"): 1, Key("a"): 2})


@pytest.mark.parametrize(
    "obj", [object(), len, lambda: 0, RunsCode, RunsCode("x"), memoryview(b"x")]
)
def test_other_objects_are_refused_when_encrypting(obj):
    for data in (obj, [obj], {"key": obj}):
        with pytest.raises(ValueError, match="Cannot encrypt objects of type"):
            symmetric_encryption.encrypt_message(data, AES_KEY)


def test_too_deep_data():
    data = []
    for _ in range(100000):
        data = [data]
    with pytest.raises(ValueError, match="too deep"):
        safe_pickle.dumps(data)


# --- Messages from cryptidy 1.2.4


def test_old_basic_messages():
    assert_same(decrypt(AES_MESSAGES["basic"]), BASIC)
    _, result = asymmetric_encryption.decrypt_message(
        RSA_MESSAGES["basic"], RSA_PRIVATE_KEY
    )
    assert_same(result, BASIC)


@pytest.mark.parametrize("name", [name for name in AES_MESSAGES if name != "basic"])
def test_old_objects_are_refused_by_default(name):
    with pytest.raises(ValueError, match="legacy_app"):
        decrypt(AES_MESSAGES[name])


def test_old_objects_as_records():
    def record(name):
        return decrypt(AES_MESSAGES[name], objects_as_records=True)

    lic = record("license")
    assert lic.class_name == "legacy_app.License"
    assert lic.name == "ACME"
    with pytest.raises(AttributeError):
        lic.missing
    assert lic.to_dict() == {
        "name": "ACME",
        "end_date": datetime.datetime(2030, 1, 2),
        "sites": [{"seats": 3}],
        "color": "red",
    }
    assert record("enum").args == ("red",)
    assert record("dataclass").to_dict() == {"x": 1, "y": 2}
    assert record("slots").a == 7
    assert record("list_class").items == [1, 2]
    assert record("dict_class").mapping == {"a": 1}


class Thing(object):
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


def thing_as_record(**kwargs):
    return safe_pickle.loads(pickle.dumps(Thing(**kwargs), 4), objects_as_records=True)


@pytest.mark.parametrize(
    "build",
    [
        lambda x: [x, x],
        lambda x: (x, x),
        lambda x: {1: x, 2: x},
        lambda x: collections.OrderedDict([(1, x), (2, x)]),
        lambda x: Thing(a=x, b=x),
    ],
)
def test_to_dict_refuses_repeated_content(build):
    """
    These need 100 bytes or so, but whoever goes through the result would never finish
    """
    data = []
    for _ in range(60):
        data = build(data)
    record = thing_as_record(content=data)
    with pytest.raises(ValueError, match="too many times"):
        record.to_dict()


def test_to_dict_keeps_shared_objects():
    shared = {"values": list(range(1000))}
    things = [Thing(config=shared, index=index) for index in range(500)]
    result = thing_as_record(things=things).to_dict()
    assert result == {
        "things": [{"config": shared, "index": index} for index in range(500)]
    }
    assert result["things"][0]["config"] is result["things"][499]["config"]


def test_to_dict_result_is_a_copy():
    record = thing_as_record(content=[{"a": 1}])
    record.to_dict()["content"][0]["a"] = 2
    assert record.content == [{"a": 1}]


def test_to_dict_refuses_recursive_records():
    for build in (lambda x: x, lambda x: [x], lambda x: {"a": (x,)}):
        thing = Thing()
        thing.content = build(thing)
        record = safe_pickle.loads(pickle.dumps(thing, 4), objects_as_records=True)
        with pytest.raises(ValueError, match="refers to itself"):
            record.to_dict()


def test_records_cannot_be_encrypted():
    lic = decrypt(AES_MESSAGES["license"], objects_as_records=True)
    with pytest.raises(ValueError, match="Cannot encrypt"):
        symmetric_encryption.encrypt_message(lic, AES_KEY)


def test_objects_as_records_in_all_functions(monkeypatch):
    private_key, public_key = asymmetric_encryption.generate_keys(1024)
    monkeypatch.setattr(safe_pickle, "dumps", pickle.dumps)
    for module, enc_key, dec_key in (
        (symmetric_encryption, AES_KEY, AES_KEY),
        (asymmetric_encryption, public_key, private_key),
    ):
        obj = RunsCode("x")
        message = module.encrypt_message(obj, enc_key)
        message_hf = module.encrypt_message_hf(obj, enc_key, "head", "foot", 5, 6)
        hf_args = (message_hf, dec_key, "head", "foot", 5, 6)
        with pytest.raises(ValueError):
            module.decrypt_message(message, dec_key)
        with pytest.raises(ValueError):
            module.decrypt_message_hf(*hf_args)
        _, result = module.decrypt_message(message, dec_key, objects_as_records=True)
        assert result.args == ("x",)
        _, result = module.decrypt_message_hf(*hf_args, objects_as_records=True)
        assert result.args == ("x",)
