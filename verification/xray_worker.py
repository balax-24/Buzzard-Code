"""
The part of `buzzard xray` that runs inside the project's own Python (see xray.py).

xray.py copies this file into a scratch folder and starts it with the project's interpreter, so it
uses only the standard library, supports Python 3.8 and imports nothing from Buzzard.

- As a pytest plugin (`-p buzzard_xray_worker`) it records the arguments the tests really pass to
  the functions under examination.
- `plan` turns those recordings, type hints and literals from the code into inputs.
- `probe` calls every function with every input and writes down what happened.

`plan` and `probe` run behind `Guard`: writing files, starting programs and using the network raise
instead of happening. The guard prevents accidents in ordinary Python code. It is not a sandbox: a
C extension can act without Python noticing.
"""

import base64
import collections
import contextlib
import copy
import dataclasses
import datetime
import decimal
import enum
import hashlib
import importlib
import inspect
import io
import itertools
import json
import os
import pickle
import random
import re
import sys
import threading
import time
import types
import typing

MAX_RECORDED_PER_TARGET = 60
MAX_RECORD_ATTEMPTS = 3000
MAX_PICKLE_BYTES = 100000
MAX_SHOWN = 200
MAX_ITEMS = 1000
MAX_DEPTH = 8
HANG_EXIT = 97
_ADDRESS = re.compile(r" at 0x[0-9A-Fa-f]+")
_PLAIN_CONTAINERS = (list, tuple, collections.deque, set, frozenset, dict)
_SCALARS = (bool, int, float, str, type(None))


# --- recording (pytest plugin) ------------------------------------------------------------------

class Recorder:
    """Saves the arguments of every call to a target, seen through the interpreter's profile hook."""

    def __init__(self, spec, output):
        self.root = spec["root"]
        self.targets = {
            (os.path.normcase(os.path.realpath(os.path.join(self.root, target["path"]))), target["first_line"],
             target["qualname"].rsplit(".", 1)[-1]): index
            for index, target in enumerate(spec["targets"]) if target["first_line"]
        }
        self.names = {name for _, _, name in self.targets}
        self.known = {}
        self.seen = collections.defaultdict(set)
        self.attempts = collections.Counter()
        self.unsaved = collections.Counter()
        self.lock = threading.Lock()
        self.output = open(output, "w", encoding="utf-8")

    def _target_of(self, code):
        if code.co_name not in self.names:
            return None
        path = os.path.normcase(os.path.realpath(code.co_filename))
        return self.targets.get((path, code.co_firstlineno, code.co_name))

    def __call__(self, frame, event, argument):
        if event != "call":
            return
        code = frame.f_code
        try:
            target = self.known[code]
        except KeyError:
            target = self.known[code] = self._target_of(code)
        if target is None or self.attempts[target] >= MAX_RECORD_ATTEMPTS:
            return
        if len(self.seen[target]) >= MAX_RECORDED_PER_TARGET:
            return
        self.attempts[target] += 1
        values = frame.f_locals
        names = code.co_varnames
        try:
            args = [values[name] for name in names[:code.co_argcount]]
            position = code.co_argcount + code.co_kwonlyargcount
            kwargs = {name: values[name] for name in names[code.co_argcount:position]}
            if code.co_flags & inspect.CO_VARARGS:
                args.extend(values[names[position]])
                position += 1
            if code.co_flags & inspect.CO_VARKEYWORDS:
                kwargs.update(values[names[position]])
            data = pickle.dumps((args, kwargs), protocol=4)
        except Exception:  # mocks, open files, lambdas: such a call cannot be replayed, and is counted
            self.unsaved[target] += 1
            return
        if len(data) > MAX_PICKLE_BYTES:
            self.unsaved[target] += 1
            return
        digest = hashlib.sha256(data).digest()
        with self.lock:
            if digest in self.seen[target]:
                return
            self.seen[target].add(digest)
            self._write({"target": target, "module": frame.f_globals.get("__name__"),
                         "data": base64.b64encode(data).decode("ascii")})

    def _write(self, record):
        self.output.write(json.dumps(record) + "\n")
        self.output.flush()

    def start(self):
        threading.setprofile(self)
        sys.setprofile(self)

    def stop(self):
        sys.setprofile(None)
        threading.setprofile(None)
        root = os.path.normcase(os.path.realpath(self.root))
        inside = []
        for entry in sys.path:
            path = os.path.normcase(os.path.realpath(entry or os.getcwd()))
            if path == root or path.startswith(root + os.sep):
                inside.append(os.path.relpath(path, root))
        with self.lock:
            self._write({"import_roots": inside, "unsaved": dict(self.unsaved)})
            self.output.close()


_recorder = None


def pytest_configure(config):
    global _recorder
    if os.environ.get("BUZZARD_XRAY_SPEC") and _recorder is None:
        with open(os.environ["BUZZARD_XRAY_SPEC"], encoding="utf-8") as file:
            _recorder = Recorder(json.load(file), os.environ["BUZZARD_XRAY_RECORDING"])
        _recorder.start()


def pytest_runtest_call(item):
    if _recorder is not None and sys.getprofile() is None:  # a test or plugin replaced the hook
        sys.setprofile(_recorder)


def pytest_unconfigure(config):
    global _recorder
    if _recorder is not None:
        _recorder.stop()
        _recorder = None


# --- guard --------------------------------------------------------------------------------------

class Blocked(BaseException):
    """Not an Exception, so ordinary `except Exception` code does not hide it."""


class Guard:
    FORBIDDEN = (
        "os.remove", "os.rename", "os.rmdir", "os.mkdir", "os.chmod", "os.chown", "os.link", "os.symlink",
        "os.truncate", "os.utime", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.startfile", "os.kill",
        "os.killpg", "os.fork", "os.forkpty", "os.setxattr", "os.removexattr",
        "shutil.", "subprocess.", "socket.connect", "socket.bind",
        "socket.sendto", "socket.sendmsg", "socket.getaddrinfo", "socket.gethostby", "urllib.Request", "ftplib.",
        "smtplib.", "imaplib.", "poplib.", "telnetlib.", "nntplib.", "http.client.", "winreg.SetValue",
        "winreg.CreateKey", "winreg.DeleteKey", "winreg.DeleteValue", "winreg.LoadKey", "winreg.SaveKey",
        "webbrowser.open", "signal.pthread_kill", "syslog.", "pty.spawn", "_winapi.CreateProcess",
        "_winapi.TerminateProcess", "_posixsubprocess.",
    )

    def __init__(self):
        self.active = False
        self.reason = None

    def install(self):
        sys.addaudithook(self)
        self.active = True

    def __call__(self, event, arguments):
        if not self.active:
            return
        if event == "open":
            path, mode, flags = (tuple(arguments) + (None, None, None))[:3]
            writes = isinstance(mode, str) and any(letter in mode for letter in "wax+")
            if not writes and isinstance(flags, int):
                writes = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            if writes and path != os.devnull:
                self._refuse("writes a file")
        elif event == "sqlite3.connect":
            if not arguments or arguments[0] not in (":memory:", b":memory:"):
                self._refuse("opens a database")
        elif event.startswith(self.FORBIDDEN):
            self._refuse({"soc": "uses the network", "sub": "starts a program", "url": "uses the network"}.get(
                event[:3], "changes the system (%s)" % event))

    def _refuse(self, reason):
        self.reason = reason
        raise Blocked(reason)


# --- describing values --------------------------------------------------------------------------

class Describer:
    """A stable text for a value. Two values with the same text count as the same behaviour."""

    def __init__(self, root):
        plain = os.path.realpath(root)
        self.roots = sorted({root, plain, root.replace("\\", "/"), plain.replace("\\", "/"),
                             root.replace("\\", "\\\\"), plain.replace("\\", "\\\\")}, key=len, reverse=True)

    def clean(self, text):
        for root in self.roots:
            text = text.replace(root, "<project>")
        return _ADDRESS.sub("", text)

    def shown(self, value, limit=MAX_SHOWN):
        try:
            text = self.clean(repr(value))
        except Exception as error:  # a broken __repr__ must not end the examination
            text = "<%s, whose repr raises %s>" % (type(value).__name__, type(error).__name__)
        return text if len(text) <= limit else text[:limit - 1] + "\u2026"

    def key(self, value, depth=0, parents=()):
        if value is None or isinstance(value, (bool, int, str, bytes)) and type(value) in (bool, int, str, bytes):
            return self.clean(repr(value))
        if type(value) is float:
            return "float:" + format(value, ".12g")  # the last bits of a float are not behaviour
        name = type(value).__name__
        if id(value) in parents:
            return "<%s, again>" % name
        if depth >= MAX_DEPTH:
            return "<%s>" % name
        parents = parents + (id(value),)

        def each(items):
            return [self.key(item, depth + 1, parents) for item in itertools.islice(items, MAX_ITEMS)]

        if isinstance(value, enum.Enum):
            return "%s.%s" % (name, value.name)
        if type(value) not in _PLAIN_CONTAINERS and isinstance(value, _PLAIN_CONTAINERS):
            return self._container_with_more(value, name, depth, parents)
        if isinstance(value, (list, tuple, collections.deque)):
            return "%s(%s;%d)" % (name, ",".join(each(value)), len(value))
        if isinstance(value, (set, frozenset)):
            return "%s{%s;%d}" % (name, ",".join(sorted(each(value))), len(value))
        if isinstance(value, dict):  # order is visible to callers, so it stays
            pairs = zip(each(value.keys()), each(value.values()))
            return "%s{%s;%d}" % (name, ",".join("%s:%s" % pair for pair in pairs), len(value))
        if isinstance(value, (types.FunctionType, types.BuiltinFunctionType, types.MethodType, type, types.ModuleType)):
            return "<%s %s>" % (name, getattr(value, "__qualname__", getattr(value, "__name__", "")))
        if isinstance(value, BaseException):
            return "%s(%s)" % (name, ",".join(each(value.args)))
        if hasattr(value, "tolist") and hasattr(value, "dtype"):
            return "%s[%s]%s" % (name, value.dtype, self.key(value.tolist(), depth + 1, parents))
        if type(value).__module__.split(".")[0] == "pandas" and hasattr(value, "to_dict"):
            return "%s%s" % (name, self.key(value.to_dict(), depth + 1, parents))
        state = self._state(value)
        if state:
            return "%s<%s>" % (name, self.key(state, depth + 1, parents))
        return "%s:%s" % (name, self.shown(value, 5000))

    @staticmethod
    def _state(value):
        state = dict(getattr(value, "__dict__", None) or {})
        for kind in type(value).__mro__:
            slots = kind.__dict__.get("__slots__", ())
            for slot in (slots,) if isinstance(slots, str) else slots:
                if hasattr(value, slot):
                    state[slot] = getattr(value, slot)
        return state

    def _container_with_more(self, value, name, depth, parents):
        """A subclass can hold more than its base shows, so its attributes and its own repr count as well."""
        base = next(kind for kind in _PLAIN_CONTAINERS if isinstance(value, kind))
        if base is dict:
            plain = dict(zip(dict.keys(value), dict.values(value)))
        else:
            plain = base(base.__iter__(value))
        return "%s<%s|%s|%s>" % (name, self.key(plain, depth + 1, parents), self.key(self._state(value), depth + 1, parents),
                                 self.shown(value, 5000))


# --- loading ------------------------------------------------------------------------------------

def resolve(root, target):
    """The callable for a target, in the tree at `root`. Raises ImportError when the module comes from elsewhere."""
    module = importlib.import_module(target["module"])
    origin = os.path.normcase(os.path.realpath(getattr(module, "__file__", None) or ""))
    expected = os.path.normcase(os.path.realpath(os.path.join(root, target["path"])))
    if origin != expected:
        raise ImportError("Python loads %s from %s instead of this project" % (target["module"], origin or "elsewhere"))
    owner = module
    parts = target["qualname"].split(".")
    for part in parts[:-1]:
        owner = getattr(owner, part)
    value = getattr(owner, parts[-1])
    if not callable(value):  # a property, functools.cached_property, or a project's own version of them
        value = getattr(value, "fget", None) or getattr(value, "func", None)
    if not callable(value):
        raise ImportError("%s is not callable" % target["qualname"])
    return value, owner


def prepare_imports(spec):
    root = spec["root"]
    sys.path[:0] = [os.path.normpath(os.path.join(root, entry)) for entry in spec["import_roots"]]
    os.chdir(root)


def load(data):
    return pickle.loads(base64.b64decode(data))


# --- making inputs ------------------------------------------------------------------------------

class CannotBuild(Exception):
    pass


class InputMaker:
    """Varies real inputs and builds new ones from type hints. Deterministic for a given target."""

    def __init__(self, literals, seed):
        self.random = random.Random(seed)
        numbers = [value for value in literals if isinstance(value, (int, float)) and not isinstance(value, bool)]
        self.integers = sorted({int(value) + step for value in numbers if abs(value) < 10 ** 9 for step in (-1, 0, 1)})
        self.floats = sorted({float(value) + step for value in numbers if abs(value) < 10 ** 9 for step in (-0.01, 0, 0.01)})
        self.texts = sorted({value for value in literals if isinstance(value, str) and len(value) <= 200})

    def _pick(self, values, count):
        values = list(values)
        return values if len(values) <= count else self.random.sample(values, count)

    def variants(self, value, depth=0):
        """Values of the same type that are close to `value` or near a number the code mentions."""
        if isinstance(value, bool):
            return [not value]
        if isinstance(value, enum.Enum):
            return [member for member in type(value) if member is not value]
        if type(value) is int:
            near = [0, 1, -1, 2, 3, 10, 100, value - 1, value + 1, value * 2, -value, value // 2]
            return self._unique(near + self.integers + [self.random.randint(-abs(value) - 10, abs(value) * 3 + 100) for _ in range(8)])
        if type(value) is float:
            near = [0.0, 1.0, -1.0, 0.5, value - 0.01, value + 0.01, value * 2, -value]
            return self._unique(near + self.floats + [round(self.random.uniform(-abs(value) - 10, abs(value) * 3 + 100), 2) for _ in range(6)])
        if type(value) is str:
            near = ["", " ", value.upper(), value.lower(), value.title(), " " + value + " ", value + value,
                    value[:-1], value[1:], value[::-1], value + "\n", "\u00e9" + value, "0", "a"]
            return self._unique(near + self.texts)
        if type(value) is bytes:
            return self._unique([b"", value + value, value[:-1], b"\x00" + value])
        if type(value) is decimal.Decimal:
            return self._unique([decimal.Decimal(0), decimal.Decimal(1), -value, value + 1, value - 1, value * 2]
                                + [decimal.Decimal(number) for number in self.integers])
        if isinstance(value, datetime.timedelta):
            return self._unique([datetime.timedelta(0), value * 2, -value])
        if isinstance(value, (datetime.date, datetime.datetime)):
            found = []
            for days in (-366, -31, -1, 1, 31, 366):
                with contextlib.suppress(OverflowError):
                    found.append(value + datetime.timedelta(days=days))
            return found
        if depth >= 3:
            return []
        if type(value) in (list, tuple):
            items = list(value)
            found = [[], items + items, items[::-1], items[:-1], items[1:]]
            for index in self._pick(range(len(items)), 4):
                for other in self._pick(self.variants(items[index], depth + 1), 6):
                    found.append(items[:index] + [other] + items[index + 1:])
            return self._unique([type(value)(item) for item in found])
        if type(value) in (set, frozenset):
            items = sorted(value, key=repr)
            return self._unique([type(value)(), type(value)(items[1:])])
        if type(value) is dict:
            found = [{}]
            for name in self._pick(value, 4):
                found.append({other: item for other, item in value.items() if other != name})
                for other in self._pick(self.variants(value[name], depth + 1), 6):
                    found.append(dict(value, **{name: other}) if isinstance(name, str) else {**value, name: other})
            return self._unique(found)
        fields = getattr(value, "__dict__", None)
        if fields and not isinstance(value, (type, types.ModuleType, types.FunctionType)):
            found = []
            for name in self._pick(fields, 4):
                for other in self._pick(self.variants(fields[name], depth + 1), 6):
                    changed = copy.copy(value)
                    changed.__dict__[name] = other  # skips __setattr__, so frozen dataclasses work too
                    found.append(changed)
            return found
        return []

    @staticmethod
    def _unique(values):
        seen, found = set(), []
        for value in values:
            key = repr(value)
            if key not in seen:
                seen.add(key)
                found.append(value)
        return found

    def build(self, hint, depth=0):
        """Example values for a type hint."""
        origin = typing.get_origin(hint)
        arguments = [argument for argument in typing.get_args(hint)]
        if hint is None or hint is type(None):
            return [None]
        if origin is typing.Union or origin is getattr(types, "UnionType", typing.Union):
            return [value for argument in arguments for value in self.build(argument, depth)]
        if origin is getattr(typing, "Literal", ()):
            return list(arguments)
        if origin is getattr(typing, "Annotated", ()):
            return self.build(arguments[0], depth)
        simple = {
            bool: [False, True], int: [1, 0], float: [1.5, 0.0], str: ["abc", ""], bytes: [b"abc", b""],
            decimal.Decimal: [decimal.Decimal("1.50")], datetime.date: [datetime.date(2024, 2, 29), datetime.date(2025, 1, 31)],
            datetime.datetime: [datetime.datetime(2024, 2, 29, 12, 30)], datetime.timedelta: [datetime.timedelta(days=1)],
            datetime.time: [datetime.time(12, 30)], object: [1, "abc"], typing.Any: [1, "abc", None],
        }
        with contextlib.suppress(TypeError):  # an unhashable hint is simply not in the table
            if hint in simple:
                return self._unique(simple[hint] + [near for value in simple[hint][:1] for near in self.variants(value)])
        if depth >= 3:
            raise CannotBuild("nested too deeply")
        container = origin or hint
        if container in (list, set, frozenset, tuple, dict) or getattr(container, "__module__", "") == "collections.abc":
            return self._containers(container, arguments, depth)
        if isinstance(hint, type) and issubclass(hint, enum.Enum):
            return list(hint)
        if isinstance(hint, type) and hint.__module__ not in ("builtins", "typing"):
            return self._objects(hint, depth)
        raise CannotBuild(getattr(hint, "__name__", str(hint)))

    def _containers(self, container, arguments, depth):
        name = getattr(container, "__name__", "")
        if container is dict or name in ("Mapping", "MutableMapping"):
            keys, values = arguments if len(arguments) == 2 else (str, int)
            keys, values = self.build(keys, depth + 1), self.build(values, depth + 1)
            return [{}, dict(zip(keys[:1], values)), dict(zip(keys[:3], values))]
        if container is tuple and arguments and arguments[-1] is not Ellipsis:
            choices = [self.build(argument, depth + 1) for argument in arguments]
            return [tuple(self.random.choice(choice) for choice in choices) for _ in range(12)]
        if container not in (list, set, frozenset, tuple) and name not in ("Sequence", "Iterable", "Collection", "Set"):
            raise CannotBuild(name or str(container))
        items = self.build(arguments[0] if arguments else int, depth + 1)
        make = container if container in (list, set, frozenset, tuple) else set if name == "Set" else list
        found = [make()]
        for size in (1, 2, 3, 5, 10):
            for _ in range(3):
                with contextlib.suppress(TypeError):  # items that a set cannot hold
                    found.append(make(self.random.choice(items) for _ in range(size)))
        return found

    def _objects(self, kind, depth):
        required, optional = self.parameters(kind)
        found = []
        for _ in range(8):
            arguments = {name: self.random.choice(self.build(hint, depth + 1)) for name, hint in required}
            for name, hint in optional:
                if self.random.random() < 0.5:
                    with contextlib.suppress(CannotBuild):
                        arguments[name] = self.random.choice(self.build(hint, depth + 1))
            try:
                found.append(kind(**arguments))
            except Exception:  # the class rejected these values; other attempts may work
                continue
            if not arguments:
                break
        if not found:
            raise CannotBuild(kind.__name__)
        return found

    @staticmethod
    def parameters(function):
        """((name, hint) required, (name, hint) optional). Raises CannotBuild when a required one has no hint."""
        try:
            signature = inspect.signature(function)
        except (TypeError, ValueError):
            raise CannotBuild("its parameters cannot be read")
        source = function.__init__ if isinstance(function, type) else function
        try:
            hints = typing.get_type_hints(source)
            if isinstance(function, type) and dataclasses.is_dataclass(function):
                hints = typing.get_type_hints(function)
        except Exception:  # hints may name things that exist only while type checking
            hints = {}
        required, optional = [], []
        for parameter in signature.parameters.values():
            if parameter.kind in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD):
                continue
            has_default = parameter.default is not parameter.empty
            if parameter.name in hints:
                hint = hints[parameter.name]
            elif has_default and parameter.default is not None:
                hint = type(parameter.default)
            elif has_default:
                continue
            else:
                raise CannotBuild("no test calls it and %s has no type hint" % parameter.name)
            (optional if has_default else required).append((parameter.name, hint))
        return required, optional

    def calls_from_hints(self, function, count):
        """Argument dictionaries for a function that no test calls."""
        required, optional = self.parameters(function)
        choices = {name: self.build(hint) for name, hint in required}
        for name, hint in optional:
            with contextlib.suppress(CannotBuild):
                choices[name] = self.build(hint)
        needed = [name for name, _ in required]
        for name, values in choices.items():  # every value of every parameter at least once
            for value in values:
                yield dict({other: self.random.choice(choices[other]) for other in needed}, **{name: value})
        for _ in range(count):
            yield {name: self.random.choice(values) for name, values in choices.items()
                   if name in needed or self.random.random() < 0.7}


def vary(maker, args, kwargs, count):
    """Neighbours of one real call: every parameter changed alone, then two or more together."""
    slots = [("a", index) for index in range(len(args))] + [("k", name) for name in kwargs]
    choices = {}
    for kind, key in slots:
        found = maker.variants(args[key] if kind == "a" else kwargs[key])
        if found:
            choices[(kind, key)] = found

    def change(picked):
        new_args, new_kwargs = list(args), dict(kwargs)
        for (kind, key), value in picked:
            (new_args if kind == "a" else new_kwargs)[key] = value
        return new_args, new_kwargs

    singles = [((slot, value),) for slot, values in choices.items() for value in values]
    maker.random.shuffle(singles)
    for picked in singles[:max(count * 2 // 3, 1)]:
        yield change(picked)
    if len(choices) > 1:
        for _ in range(count // 3):
            chosen = maker.random.sample(sorted(choices, key=str), maker.random.randint(2, len(choices)))
            yield change([(slot, maker.random.choice(choices[slot])) for slot in chosen])


def describe_call(describer, target, args, kwargs):
    """(text of the call, plain values by parameter name)"""
    names = list(target["parameters"]) + ["argument %d" % (index + 1) for index in range(len(target["parameters"]), len(args))]
    pairs = list(zip(names, args)) + list(kwargs.items())
    parts, plain = [], {}
    defaults = target["defaults"]
    for name, value in pairs:
        if name not in defaults or type(value) is not type(defaults[name]) or value != defaults[name]:
            text = describer.shown(value, 90)
            parts.append(text if name.startswith("argument ") else "%s=%s" % (name, text))
        if isinstance(value, _SCALARS) and len(str(value)) <= 40:
            plain[name] = value
        elif isinstance(value, (list, tuple, set, dict)):
            plain["len(%s)" % name] = len(value)
    return "%s(%s)" % (target["qualname"], ", ".join(parts)), plain


def plan(spec, recording, output, guard):
    describer = Describer(spec["root"])
    seeds = collections.defaultdict(list)
    for record in recording:
        if "target" in record:
            seeds[record["target"]].append(record["data"])
    limit = spec["inputs"]
    for index, target in enumerate(spec["targets"]):
        guard.reason = None
        written, seen, note = 0, set(), ""

        def add(args, kwargs, source):
            nonlocal written
            try:
                data = pickle.dumps((args, kwargs), protocol=4)
            except Exception:  # an input that cannot be sent to the other version is no use
                return
            digest = hashlib.sha256(data).digest()
            if digest in seen or len(data) > MAX_PICKLE_BYTES or written >= limit:
                return
            seen.add(digest)
            written += 1
            call, plain = describe_call(describer, target, args, kwargs)
            output.write(json.dumps({"target": index, "source": source, "call": call, "plain": plain,
                                     "data": base64.b64encode(data).decode("ascii")}) + "\n")

        try:
            function, owner = resolve(spec["root"], target)
            maker = InputMaker(target["literals"], target["path"] + target["qualname"])
            real = []
            for data in seeds[index]:
                try:
                    args, kwargs = load(data)
                except Exception:  # for example a class that a test defines inside a function
                    continue
                if target["kind"] == "classmethod":
                    args = args[1:]  # the lookup below is already bound to the class
                real.append((args, kwargs))
                add(args, kwargs, "tests")
            if real:
                share = max((limit - written) // len(real), 12)
                for args, kwargs in real:
                    for new_args, new_kwargs in vary(maker, args, kwargs, share):
                        add(new_args, new_kwargs, "varied")
            else:
                selves = maker.build(owner) if target["kind"] in ("method", "property") else [None]
                bound = target["kind"] in ("method", "property")
                probe = types.MethodType(function, selves[0]) if bound else function
                for arguments in maker.calls_from_hints(probe, limit * 2):
                    add([maker.random.choice(selves)] if bound else [], arguments, "types")
        except CannotBuild as error:
            text = str(error)
            note = text if " " in text else "no test calls it and Buzzard cannot make a %s" % text
        except Blocked as error:
            note = "loading it %s" % error
        except BaseException as error:  # importing project code can raise anything, SystemExit included
            note = "it could not be loaded: %s: %s" % (type(error).__name__, describer.clean(str(error))[:200])
        if guard.reason and not written and not note:
            note = "making its inputs %s" % guard.reason
        output.write(json.dumps({"target": index, "inputs": written, "note": note}) + "\n")
    output.flush()


# --- probing ------------------------------------------------------------------------------------

class Prober:
    def __init__(self, spec, guard, loop):
        self.spec = spec
        self.guard = guard
        self.loop = loop
        self.describer = Describer(spec["root"])
        self.functions = {}
        self.case = None  # (number, start time) while a call runs

    def function(self, index):
        if index not in self.functions:
            self.guard.reason = None
            try:
                self.functions[index] = resolve(self.spec["root"], self.spec["targets"][index])[0]
            except Blocked as error:
                self.functions[index] = "loading it %s" % error
            except BaseException as error:  # see plan()
                self.functions[index] = "it could not be loaded: %s: %s" % (
                    type(error).__name__, self.describer.clean(str(error))[:200])
        return self.functions[index]

    def _finish(self, value):
        if inspect.iscoroutine(value):
            return self.loop.run_until_complete(value)
        if inspect.isgenerator(value):
            return ["yields"] + list(itertools.islice(value, 50))
        return value

    def call(self, function, data):
        """One outcome: {"kind", "key", "shown"}."""
        self.guard.reason = None
        try:
            args, kwargs = load(data)
        except BaseException as error:  # the input's class does not exist in this version
            return {"kind": "unusable", "key": type(error).__name__, "shown": ""}
        random.seed(0)
        printed = io.StringIO()
        try:
            with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(io.StringIO()):
                value = self._finish(function(*args, **kwargs))
            outcome = {"kind": "returns", "key": self.describer.key(value), "shown": self.describer.shown(value)}
        except Blocked as error:
            return {"kind": "blocked", "key": str(error), "shown": str(error)}
        except MemoryError:
            return {"kind": "unusable", "key": "MemoryError", "shown": ""}
        except BaseException as error:  # whatever it raises is its behaviour; SystemExit counts too
            message = self.describer.clean(str(error)).strip().split("\n")[0][:120]
            name = type(error).__name__
            outcome = {"kind": "raises", "key": name, "shown": name + (": " + message if message else "")}
        if self.guard.reason:  # the function swallowed the refusal, so its answer is not its real one
            return {"kind": "blocked", "key": self.guard.reason, "shown": self.guard.reason}
        after = self.describer.key([args, kwargs])
        text = self.describer.clean(printed.getvalue())
        outcome["key"] = hashlib.sha256("\0".join([outcome["kind"], outcome["key"], after, text]).encode(
            "utf-8", "backslashreplace")).hexdigest()
        outcome["arguments"] = self.describer.shown([*args, *kwargs.values()])
        if text:
            outcome["printed"] = text.strip()[:MAX_SHOWN]
        return outcome

    def examine(self, case):
        function = self.function(case["target"])
        if isinstance(function, str):
            return {"kind": "unavailable", "key": function, "shown": function}
        first = self.call(function, case["data"])
        if first["kind"] in ("blocked", "unusable"):
            return first
        if self.call(function, case["data"])["key"] != first["key"]:
            return {"kind": "unstable", "key": "", "shown": "gives a different answer each time"}
        return first


def probe(spec, cases, output, guard, loop, start, given_up):
    prober = Prober(spec, guard, loop)
    limit = spec["seconds_per_call"]

    def watch():
        while True:
            time.sleep(0.05)
            current = prober.case
            if current is not None and time.monotonic() - current[1] > limit:
                os._exit(HANG_EXIT)  # Python cannot stop a running call; xray.py continues after it

    for target in sorted({case["target"] for case in cases} - given_up):
        prober.function(target)  # importing may be slow and must not count as a slow call
    threading.Thread(target=watch, daemon=True).start()
    for number in range(start, len(cases)):
        if cases[number]["target"] in given_up:
            continue
        prober.case = (number, time.monotonic())
        outcome = prober.examine(cases[number])
        prober.case = None
        outcome["case"] = number
        output.write(json.dumps(outcome) + "\n")
        output.flush()


def _read_lines(path):
    with open(path, encoding="utf-8") as file:
        for line in file:
            with contextlib.suppress(ValueError):  # the last line may be cut off when a run was stopped
                yield json.loads(line)


def main(arguments):
    action, spec_path, source, destination = arguments[:4]
    with open(spec_path, encoding="utf-8") as file:
        spec = json.load(file)
    records = list(_read_lines(source))
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 2000))
    import asyncio  # before the guard: creating a loop opens a local socket pair on Windows

    loop = asyncio.new_event_loop()
    guard = Guard()
    with open(destination, "a", encoding="utf-8") as output:
        prepare_imports(spec)
        guard.install()
        if action == "plan":
            plan(spec, records, output, guard)
        else:
            probe(spec, records, output, guard, loop, int(arguments[4]), set(json.loads(arguments[5])))
        output.flush()
        os._exit(0)  # no exit handlers: project code may have registered some, and the guard is still on


if __name__ == "__main__":
    main(sys.argv[1:])
