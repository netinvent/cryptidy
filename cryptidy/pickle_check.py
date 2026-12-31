#! /usr/bin/env python
#  -*- coding: utf-8 -*-
#
# This file is part of cryptidy module

"""
Check the structure of a pickle before loading it

safe_pickle makes sure that a pickle cannot run code, but a small one may still crash Python or keep it busy for hours:
    - Hashing deeply nested tuples overflows the C stack, which no exception handler can catch
    - A tuple that contains the same tuple twice, and so on, takes twice as long to hash with every level
    - Numbers can be chosen to have the same hash, so every new dict key gets compared to all others
    - A huge memo index allocates as much memory

A pickle is a list of instructions for a stack machine. We follow these instructions without creating the objects,
in order to know what hashing them would cost. Whatever pickle itself never writes is refused.

SECURITY: This must see the same objects as the real unpickler. Hence anything that could make a difference needs to be
refused, like modifying a class, or replacing the methods of an object.

Versioning semantics:
    Major version: backward compatibility breaking changes
    Minor version: New functionality
    Patch version: Backwards compatible bug fixes

"""

__intname__ = "cryptidy.pickle_check"
__author__ = "Orsiris de Jong"
__copyright__ = "Copyright (C) 2026 Orsiris de Jong"
__licence__ = "BSD 3 Clause"
__version__ = "1.0.0"
__build__ = "2026123101"


import decimal
import itertools
import pickletools
import uuid
from typing import Callable  # noqa: F401 pylint: disable=unused-import

# Pickle itself cannot write tuples that are much deeper
MAX_DEPTH = 1000

# Allowed work for hashing and comparing keys. One unit takes about 10 nanoseconds
BASE_WORK = 1000000
WORK_PER_BYTE = 10

# Comparing these runs Python code
UUID_COST = 20
DECIMAL_COST = 10

# Longer texts are not kept in memory while checking
MAX_KEPT_LEN = 1000

CONSTANTS = {
    "NONE": None,
    "NEWTRUE": True,
    "NEWFALSE": False,
}
VALUES = {
    "INT",
    "BININT",
    "BININT1",
    "BININT2",
    "LONG",
    "LONG1",
    "LONG4",
    "FLOAT",
    "BINFLOAT",
    "STRING",
    "BINSTRING",
    "SHORT_BINSTRING",
    "UNICODE",
    "SHORT_BINUNICODE",
    "BINUNICODE",
    "BINUNICODE8",
    "SHORT_BINBYTES",
    "BINBYTES",
    "BINBYTES8",
}
FIXED_TUPLES = {"TUPLE1": 1, "TUPLE2": 2, "TUPLE3": 3}
DICT_TYPES = ("dict", "OrderedDict", "record")
SET_TYPES = ("set", "frozenset")


# Do not use id(), which is given again to another object once the first one is freed
UNIQUE_HASHES = itertools.count(2**40)


class _Hash(object):
    """
    Object with a given hash, so Python computes the hash of tuples and sets that contain it
    """

    __slots__ = ("value",)

    def __init__(self, value):
        self.value = value

    def __hash__(self):
        return self.value


class _Node(object):
    """
    What we need to know about an object which is not a plain text or number

    kind:     type of object
    cost:     work for hashing or comparing it
    depth:    levels to go through when hashing it
    hash:     hash of the object, or None when nobody can choose it
    children: content of lists and tuples, None when empty
    work:     work for adding the content to a dict or set
    seen:     hashes of the content of dicts and sets, with the number of elements that have it
    special:  values of the state of an object that we need to know
    built:    the state of the object has been set
    """

    __slots__ = (
        "kind",
        "cost",
        "depth",
        "hash",
        "children",
        "work",
        "seen",
        "special",
        "built",
    )

    def __init__(self, kind, children=None):
        self.kind = kind
        self.cost = 1
        self.depth = 0
        self.hash = None
        self.children = children
        self.work = 0
        self.seen = None
        self.special = None
        self.built = False


def _cost(item):
    if type(item) is _Node:
        return item.cost
    if type(item) is int:
        return 1 + (item.bit_length() >> 6)
    return 1


def _hash(item):
    if type(item) is not _Node:
        return hash(item)
    if item.hash is None:
        item.hash = next(UNIQUE_HASHES)
    return item.hash


def _is_node(item, *kinds):
    return type(item) is _Node and item.kind in kinds


class _Checker(object):
    def __init__(self, data, is_safe_type):
        self.data = data
        self.is_safe_type = is_safe_type
        self.allowed_work = BASE_WORK + WORK_PER_BYTE * len(data)
        self.stack = []
        self.marks = []
        self.memo = {}

    def spend(self, work):
        self.allowed_work -= work
        if self.allowed_work < 0:
            raise ValueError("Data takes too long to decode")

    def check(self):
        handlers = {}
        count = 0
        for opcode, arg, pos in pickletools.genops(self.data):
            name = opcode.name
            count += 1
            if name in VALUES:
                self.push_value(name, arg, pos)
            elif name in ("BINGET", "LONG_BINGET", "GET"):
                self.stack.append(self.memo[arg])
            elif name == "MEMOIZE":
                self.memo[len(self.memo)] = self.stack[-1]
            elif name in ("BINPUT", "LONG_BINPUT", "PUT"):
                # Pickle numbers these one after another. Memory is allocated for all numbers up to the biggest one
                if not 0 <= arg <= count:
                    raise ValueError("Bogus memo index")
                self.memo[arg] = self.stack[-1]
            elif name in CONSTANTS:
                self.stack.append(CONSTANTS[name])
            elif name in FIXED_TUPLES:
                length = FIXED_TUPLES[name]
                if len(self.stack) < length:
                    raise ValueError("Missing data")
                items = self.stack[-length:]
                del self.stack[-length:]
                self.stack.append(self.make_tuple(items))
            else:
                handler = handlers.get(name)
                if handler is None:
                    handler = getattr(self, "op_" + name.lower(), None)
                    if handler is None:
                        raise ValueError("{} is not allowed".format(name))
                    handlers[name] = handler
                handler(arg)

    # --- Creating objects

    def push_value(self, name, arg, pos):
        if name in ("INT", "LONG"):
            # Pickle reads 010 as octal number here, and we do not. Only accept what can be read in one way
            text = self.data[pos + 1 : self.data.index(b"\n", pos)].decode("ascii")
            if text not in (str(arg), str(arg) + "L", "00", "01"):
                raise ValueError("Bogus number")
        elif type(arg) in (str, bytes) and len(arg) > MAX_KEPT_LEN:
            node = _Node("text")
            node.work = len(arg)
            arg = node
        self.stack.append(arg)

    def make_tuple(self, items):
        node = _Node("tuple", items)
        self.set_hash_cost(node, items)
        node.hash = hash(tuple([_Hash(_hash(item)) for item in items]))
        return node

    @staticmethod
    def set_hash_cost(node, items):
        node.cost = 1
        for item in items:
            node.cost += _cost(item)
            if type(item) is _Node and item.depth >= node.depth:
                node.depth = item.depth + 1
        node.depth = max(node.depth, 1)
        if node.depth > MAX_DEPTH:
            raise ValueError("Data is nested too deeply")

    def insert(self, node, key):
        """
        Add a key to a dict or set. It gets compared to all other keys that have the same hash
        """
        key_hash = _hash(key)
        if node.seen is None:
            node.seen = {}
        same_hash = node.seen.get(key_hash, 0)
        node.seen[key_hash] = same_hash + 1
        work = _cost(key) * (1 + same_hash)
        node.work += work
        self.spend(work)

    def make_set(self, kind, items):
        node = _Node(kind)
        for item in items:
            self.insert(node, item)
        if kind == "frozenset":
            self.set_hash_cost(node, items)
            hashes = node.seen or ()
            if len(hashes) == len(items):
                node.hash = hash(frozenset([_Hash(value) for value in hashes]))
            else:
                # We cannot tell which elements are identical. Suppose that all of these sets have the same hash
                node.hash = 0
        return node

    def make_dict(self, kind, items):
        node = _Node(kind)
        self.set_items(node, items)
        return node

    def set_items(self, node, items):
        if len(items) % 2:
            raise ValueError("Odd number of items for a dict")
        for index in range(0, len(items), 2):
            key, value = items[index], items[index + 1]
            self.insert(node, key)
            if type(key) is str and key in ("int", "__dict__"):
                if node.special is None:
                    node.special = {}
                node.special[key] = value

    def work_of(self, item):
        """
        Work for going through the content of an object
        """
        if type(item) is _Node:
            return len(item.children) if item.children is not None else item.work
        return len(item) if type(item) in (str, bytes) else 1

    def call(self, func, args):
        """
        Create an object from a class. Pickle may call functions too, but safe_pickle replaces these by a record
        """
        if not _is_node(func, "class"):
            raise ValueError("Only classes can be called")
        name = func.special["name"]
        # Arguments get copied
        self.spend(1 + len(args) + sum(self.work_of(arg) for arg in args))

        if name in SET_TYPES:
            return self.call_set(name, args)
        if name == "OrderedDict":
            return self.call_ordered_dict(args)

        node = _Node(name)
        if name in ("Decimal", "complex", "UUID"):
            self.set_number(node, name, args)
        return node

    def call_set(self, name, args):
        if not args:
            return self.make_set(name, ())
        if len(args) != 1 or not _is_node(args[0], "list", "tuple"):
            raise ValueError("Bogus set content")
        return self.make_set(name, args[0].children or ())

    def call_ordered_dict(self, args):
        # Python 2 gives a list of [key, value] lists, Python 3 adds the elements later
        if not args:
            return self.make_dict("OrderedDict", [])
        if len(args) != 1 or not _is_node(args[0], "list"):
            raise ValueError("Bogus OrderedDict content")
        items = []
        for pair in args[0].children or ():
            if not _is_node(pair, "list", "tuple") or len(pair.children or ()) != 2:
                raise ValueError("Bogus OrderedDict content")
            items.extend(pair.children)
        return self.make_dict("OrderedDict", items)

    @staticmethod
    def set_number(node, name, args):
        """
        The hash of these can be chosen by whoever wrote the message
        """
        if name == "complex":
            if not all(type(arg) in (int, float) for arg in args):
                raise ValueError("Bogus complex number")
            node.hash = hash(complex(*args))
            return
        if name == "UUID":
            node.cost = UUID_COST
            if not args:
                # The value comes later
                return
        if len(args) != 1 or not (type(args[0]) is str or _is_node(args[0], "text")):
            raise ValueError("Bogus {} content".format(name))
        text = args[0]
        if name == "UUID":
            node.hash = hash(uuid.UUID(text))
            return
        if type(text) is _Node:
            # Nobody needs that many digits in a key, and we did not keep them
            node.cost = DECIMAL_COST + text.work
            node.hash = 0
            return
        node.cost = DECIMAL_COST + len(text)
        value = decimal.Decimal(text)
        if not value.is_snan():
            node.hash = hash(value)

    # --- Stack

    def pop_mark(self):
        items = self.stack
        self.stack = self.marks.pop()
        return items

    def op_proto(self, _):
        pass

    def op_frame(self, _):
        pass

    def op_stop(self, _):
        if self.marks or not self.stack:
            raise ValueError("Incomplete data")

    def op_mark(self, _):
        self.marks.append(self.stack)
        self.stack = []

    def op_pop(self, _):
        if self.stack:
            self.stack.pop()
        else:
            self.pop_mark()

    def op_pop_mark(self, _):
        self.pop_mark()

    def op_dup(self, _):
        self.stack.append(self.stack[-1])

    # --- Containers

    def op_empty_tuple(self, _):
        self.stack.append(self.make_tuple([]))

    def op_tuple(self, _):
        items = self.pop_mark()
        self.stack.append(self.make_tuple(items))

    def op_empty_list(self, _):
        self.stack.append(_Node("list"))

    def op_list(self, _):
        items = self.pop_mark()
        self.stack.append(_Node("list", items))

    def op_append(self, _):
        self.append([self.stack.pop()])

    def op_appends(self, _):
        self.append(self.pop_mark())

    def append(self, items):
        node = self.stack[-1]
        # Other objects could have an append attribute that comes from the message
        if not _is_node(node, "list", "record"):
            raise ValueError("Only lists can be extended")
        if node.kind == "list":
            if node.children is None:
                node.children = items
            else:
                node.children.extend(items)

    def op_empty_dict(self, _):
        self.stack.append(_Node("dict"))

    def op_dict(self, _):
        items = self.pop_mark()
        self.stack.append(self.make_dict("dict", items))

    def op_setitem(self, _):
        value = self.stack.pop()
        self.set_object_items([self.stack.pop(), value])

    def op_setitems(self, _):
        self.set_object_items(self.pop_mark())

    def set_object_items(self, items):
        node = self.stack[-1]
        if not _is_node(node, *DICT_TYPES):
            raise ValueError("Only dicts can have items")
        self.set_items(node, items)

    def op_empty_set(self, _):
        self.stack.append(_Node("set"))

    def op_additems(self, _):
        items = self.pop_mark()
        node = self.stack[-1]
        if not _is_node(node, "set"):
            raise ValueError("Only sets can have elements")
        for item in items:
            self.insert(node, item)

    def op_frozenset(self, _):
        items = self.pop_mark()
        self.stack.append(self.make_set("frozenset", items))

    def op_bytearray8(self, _):
        self.stack.append(_Node("bytearray"))

    # --- Objects

    def push_class(self, module, name):
        node = _Node("class")
        node.special = {"name": name if self.is_safe_type(module, name) else "record"}
        self.stack.append(node)

    def op_global(self, arg):
        module, name = arg.split(" ", 1)
        if " " in name:
            # Cannot tell where the module name ends, but no basic type has spaces in its name
            module = name = ""
        self.push_class(module, name)

    def op_stack_global(self, _):
        name = self.stack.pop()
        module = self.stack.pop()
        if type(name) is not str or type(module) is not str:
            raise ValueError("Bogus class name")
        self.push_class(module, name)

    def op_reduce(self, _):
        args = self.stack.pop()
        self.new_object(self.stack.pop(), args)

    op_newobj = op_reduce

    def new_object(self, func, args):
        if not _is_node(args, "tuple"):
            raise ValueError("Bogus arguments")
        self.stack.append(self.call(func, args.children))

    def op_newobj_ex(self, _):
        kwargs = self.stack.pop()
        args = self.stack.pop()
        func = self.stack.pop()
        if not _is_node(kwargs, "dict"):
            raise ValueError("Bogus arguments")
        self.spend(kwargs.work)
        self.new_object(func, args)

    def op_obj(self, _):
        items = self.pop_mark()
        self.stack.append(self.call(items[0], items[1:]))

    def op_inst(self, arg):
        args = self.pop_mark()
        self.op_global(arg)
        self.stack.append(self.call(self.stack.pop(), args))

    def op_build(self, _):
        """
        Set the attributes of an object
        """
        state = self.stack.pop()
        node = self.stack[-1]
        # Attributes of a class are the methods of its objects, and an object with a __setstate__ attribute would
        # call it the second time
        if type(node) is not _Node or node.kind == "class" or node.built:
            raise ValueError("Attributes of this object cannot be set")
        node.built = True

        parts = [state]
        if _is_node(state, "tuple"):
            parts.extend(state.children)
        for part in parts:
            self.spend(self.work_of(part))
            if type(part) is _Node and part.special and "__dict__" in part.special:
                self.spend(self.work_of(part.special["__dict__"]))

        if node.kind == "UUID":
            value = None
            if _is_node(state, "dict") and state.special:
                value = state.special.get("int")
            if type(value) is not int:
                raise ValueError("Bogus UUID content")
            node.cost = UUID_COST + _cost(value)
            node.hash = hash(value)


def check(data, is_safe_type):
    # type: (bytes, Callable) -> None
    """
    Raise ValueError if loading that pickle could crash Python or take too long

    :param data: pickled data
    :param is_safe_type: function that gets a module and a name, and tells if the real type will be created
    """
    _Checker(data, is_safe_type).check()
