#! /usr/bin/env python
#  -*- coding: utf-8 -*-
#
# This file is part of cryptidy module

"""
Pickle encoding and decoding limited to basic types

Loading a pickle normally allows whoever wrote it to run code, since it may name any function and call it.
Here, the names found in a pickle are only looked up in the fixed list below, hence no function and no
application class is ever loaded.

SECURITY: Never add a type to SAFE_TYPES without checking what an attacker may do by calling it with any
argument, and never allow the caller to extend that list. Use Record objects instead.

Versioning semantics:
    Major version: backward compatibility breaking changes
    Minor version: New functionality
    Patch version: Backwards compatible bug fixes

"""

__intname__ = "cryptidy.safe_pickle"
__author__ = "Orsiris de Jong"
__copyright__ = "Copyright (C) 2026 Orsiris de Jong"
__licence__ = "BSD 3 Clause"
__version__ = "1.0.0"
__build__ = "2026123001"


import datetime
import decimal
import io
import pickle
import uuid
from collections import OrderedDict
from typing import Any

# Fixed so messages do not depend on the Python version that wrote them. Readable by Python 3.4+
PICKLE_PROTOCOL = 4


def _safe_bytearray(*args):
    # bytearray(10**12) would allocate that much memory
    if not args:
        return bytearray()
    if len(args) != 1 or type(args[0]) is not bytes:
        raise ValueError("Invalid bytearray content")
    return bytearray(args[0])


def _safe_uuid(*args):
    # Pickle creates an empty UUID, then fills it
    return uuid.UUID(*args) if args else object.__new__(uuid.UUID)


def _stand_in(build):
    """
    A pickle may modify the attributes of any class it gets.
    Give it a stand-in that creates the right object, so the real class is out of reach
    """
    return type("SafeType", (), {"__new__": lambda cls, *args: build(*args)})


SAFE_TYPES = {
    ("datetime", "datetime"): datetime.datetime,
    ("datetime", "date"): datetime.date,
    ("datetime", "time"): datetime.time,
    ("datetime", "timedelta"): datetime.timedelta,
    ("datetime", "timezone"): datetime.timezone,
    ("decimal", "Decimal"): decimal.Decimal,
    ("uuid", "UUID"): _safe_uuid,
    ("collections", "OrderedDict"): OrderedDict,
    ("builtins", "complex"): complex,
    ("builtins", "set"): set,
    ("builtins", "frozenset"): frozenset,
    ("builtins", "bytearray"): _safe_bytearray,
}


class Record(object):
    """
    Content of an object whose class has not been loaded. None of the code of that class is run.

    Everything in here has been chosen by the sender, including class_name: validate it before usage, and never
    use class_name to load a class.

    class_name: name of the original class
    fields:     attributes of the original object. Also readable as record.some_field, unless the field has
                the name of one of the attributes listed here
    args:       arguments the object would have been created with (eg the value of an Enum)
    items:      content, for classes based on list
    mapping:    content, for classes based on dict
    state:      raw state, when it is not made of named attributes
    """

    __slots__ = ("class_name", "fields", "args", "items", "mapping", "state")
    _class_name = None

    def __new__(cls, *args, **kwargs):
        self = object.__new__(cls)
        self.class_name = cls._class_name
        self.fields = dict(kwargs)
        self.args = args
        self.items = []
        self.mapping = {}
        self.state = None
        return self

    def __init__(self, *args, **kwargs):
        pass

    def __setstate__(self, state):
        # Classes with __slots__ use a (attributes, slots) tuple
        is_pair = isinstance(state, tuple) and len(state) == 2
        parts = [part for part in (state if is_pair else (state,)) if part is not None]
        if not all(isinstance(part, dict) for part in parts):
            self.state = state
            return
        for part in parts:
            # Pydantic stores the attributes one level deeper
            attributes = part.get("__dict__")
            self.fields.update(attributes if isinstance(attributes, dict) else part)

    def __setitem__(self, key, value):
        self.mapping[key] = value

    def append(self, item):
        self.items.append(item)

    def extend(self, items):
        self.items.extend(items)

    def __getattr__(self, name):
        if not name.startswith("__") and name not in Record.__slots__:
            try:
                return self.fields[name]
            except KeyError:
                pass
        raise AttributeError("Record has no field {!r}".format(name))

    def __repr__(self):
        return "<Record of {!r}: {}>".format(
            self.class_name, ", ".join(repr(name) for name in self.fields)
        )

    def to_dict(self):
        # type: () -> dict
        """
        Get the fields as dict, in which other records are also converted
        """
        try:
            return {key: _simplify(value) for key, value in self.fields.items()}
        except RecursionError:
            raise ValueError("Record refers to itself or is too deep") from None


def _simplify(value):
    # type: (Any) -> Any
    if isinstance(value, Record):
        if value.fields:
            return value.to_dict()
        if value.mapping:
            return {key: _simplify(item) for key, item in value.mapping.items()}
        if value.items:
            return [_simplify(item) for item in value.items]
        if len(value.args) == 1:
            return _simplify(value.args[0])
        return _simplify(value.args) if value.args else {}
    if type(value) in (list, tuple):
        return type(value)(_simplify(item) for item in value)
    if type(value) in (dict, OrderedDict):
        return type(value)((key, _simplify(item)) for key, item in value.items())
    return value


class _SafeUnpickler(pickle.Unpickler):
    objects_as_records = False

    def find_class(self, module, name):
        # Python 2 name of builtins
        safe_module = "builtins" if module == "__builtin__" else module
        try:
            return _stand_in(SAFE_TYPES[(safe_module, name)])
        except KeyError:
            pass
        class_name = "{}.{}".format(module, name)
        if self.objects_as_records:
            # Use a new class every time, so modifying it has no effect on others
            return type(
                "Record", (Record,), {"__slots__": (), "_class_name": class_name}
            )
        raise ValueError(
            "Class {!r} is not allowed. Use objects_as_records=True to read its content".format(
                class_name
            )
        )

    def persistent_load(self, pid):
        raise ValueError("Persistent references are not allowed")


def loads(data, objects_as_records=False):
    # type: (bytes, bool) -> Any
    """
    Decode pickled data without running any code from it

    :param data: pickled data
    :param objects_as_records: return Record objects instead of refusing objects which are not basic types
    :return: decoded data
    """
    try:
        unpickler = _SafeUnpickler(io.BytesIO(data))
        unpickler.objects_as_records = objects_as_records
        return unpickler.load()
    except Exception as exc:  # pylint: disable=W0703,broad-except
        # A bogus pickle may trigger about any exception
        raise ValueError("Cannot decode data: {}".format(exc)) from None


def dumps(obj):
    # type: (Any) -> bytes
    """
    Encode basic types only, so loads() can always read the result

    :param obj: data to encode
    :return: pickled data
    """
    try:
        return pickle.dumps(_to_basic(obj, {}), PICKLE_PROTOCOL)
    except RecursionError:
        raise ValueError("Data is nested too deeply") from None


def _to_basic(obj, memo):
    # type: (Any, dict) -> Any
    """
    Copy data, replacing subclasses of basic types by the basic type itself

    memo keeps objects that are present more than once (or contain themselves) as is. It also holds a reference
    to the original object, since ids are reused once an object is freed
    """
    if id(obj) in memo:
        return memo[id(obj)][0]

    obj_type = type(obj)
    if obj is None or obj_type in (
        bool,
        int,
        float,
        complex,
        str,
        bytes,
        bytearray,
        decimal.Decimal,
        uuid.UUID,
        datetime.date,
        datetime.timedelta,
        datetime.timezone,
    ):
        return obj

    if isinstance(obj, dict):
        result = OrderedDict() if obj_type is OrderedDict else {}
        memo[id(obj)] = (result, obj)
        for key, value in obj.items():
            result[_to_basic(key, memo)] = _to_basic(value, memo)
        _check_length(result, obj)
        return result
    if isinstance(obj, list):
        result = []
        memo[id(obj)] = (result, obj)
        result.extend(_to_basic(item, memo) for item in obj)
        return result
    if isinstance(obj, (tuple, set, frozenset)):
        for basic_type in (tuple, set, frozenset):
            if isinstance(obj, basic_type):
                result = basic_type(_to_basic(item, memo) for item in obj)
        _check_length(result, obj)
        memo[id(obj)] = (result, obj)
        return result

    # datetime is a subclass of date, hence needs to be checked first
    if isinstance(obj, datetime.datetime):
        _check_nanoseconds(obj, "nanosecond")
        return datetime.datetime(
            obj.year,
            obj.month,
            obj.day,
            obj.hour,
            obj.minute,
            obj.second,
            obj.microsecond,
            _to_fixed_timezone(obj),
            fold=obj.fold,
        )
    if isinstance(obj, datetime.date):
        return datetime.date(obj.year, obj.month, obj.day)
    if isinstance(obj, datetime.time):
        return datetime.time(
            obj.hour,
            obj.minute,
            obj.second,
            obj.microsecond,
            _to_fixed_timezone(obj),
            fold=obj.fold,
        )
    if isinstance(obj, datetime.timedelta):
        _check_nanoseconds(obj, "nanoseconds")
        return datetime.timedelta(obj.days, obj.seconds, obj.microseconds)

    # Do not rely on str(), int() and so on, since subclasses may redefine what these return
    if isinstance(obj, str):
        return "".join((obj,))
    if isinstance(obj, bytes):
        return b"".join((obj,))
    if isinstance(obj, int):
        return int.__pos__(obj)
    if isinstance(obj, float):
        return float.__pos__(obj)

    raise ValueError(
        "Cannot encrypt objects of type {}.{}. Convert them to a dict or another basic type first".format(
            obj_type.__module__, obj_type.__qualname__
        )
    )


def _check_length(result, obj):
    # Different objects may become equal once converted
    if len(result) != len(obj):
        raise ValueError(
            "Some elements of a {} are identical once converted to basic types".format(
                type(obj).__qualname__
            )
        )


def _check_nanoseconds(obj, attribute):
    # Pandas timestamps are more precise than Python ones
    if getattr(obj, attribute, 0):
        raise ValueError("Cannot encrypt dates with nanoseconds without losing them")


def _to_fixed_timezone(obj):
    """
    Time zones are arbitrary objects, only keep their UTC offset
    """
    if obj.tzinfo is None or type(obj.tzinfo) is datetime.timezone:
        return obj.tzinfo
    offset = obj.utcoffset()
    if offset is None:
        raise ValueError(
            "Cannot get UTC offset of time zone {!r}".format(str(obj.tzinfo))
        )
    return datetime.timezone(offset)
