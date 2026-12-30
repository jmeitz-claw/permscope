"""Zero-dependency test runner for Python 3.9 verification (supports parametrize, raises, approx, skip)."""
from __future__ import annotations

import importlib
import inspect
import os
import sys
import tempfile
import traceback
from pathlib import Path


class _SkipTest(Exception):
    pass


class _Mark:
    @staticmethod
    def parametrize(argnames, argvalues):
        names = [n.strip() for n in argnames.split(",")] if isinstance(argnames, str) else list(argnames)
        def deco(fn):
            fn._parametrize = (names, list(argvalues))
            return fn
        return deco


class _SimplePytest:
    mark = _Mark()

    @staticmethod
    def skip(msg: str = ""):
        raise _SkipTest(msg)

    class raises:
        def __init__(self, exc_type):
            self.exc_type = exc_type
        def __enter__(self):
            return self
        def __exit__(self, exc_type, exc_val, tb):
            if exc_type is None:
                raise AssertionError(f"Expected {self.exc_type} to be raised")
            return issubclass(exc_type, self.exc_type)

    @staticmethod
    def approx(val, rel=1e-6):
        class _Approx:
            def __eq__(self, other):
                return abs(other - val) <= abs(val) * rel + 1e-12
        return _Approx()

    class CaptureFixture:
        def __class_getitem__(cls, item):
            return cls


class _CapRes:
    def __init__(self):
        self.out = ""
        self.err = ""


class _DummyCapsys:
    def readouterr(self):
        return _CapRes()


def main() -> int:
    sys.modules["pytest"] = _SimplePytest  # type: ignore[assignment]
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if root not in sys.path:
        sys.path.insert(0, root)

    test_files = sorted(Path(root, "tests").glob("test_*.py"))
    passed = 0
    failed = 0
    skipped = 0
    for tf in test_files:
        mod_name = f"tests.{tf.stem}"
        mod = importlib.import_module(mod_name)
        for name, fn in sorted(inspect.getmembers(mod, inspect.isfunction)):
            if not name.startswith("test_"):
                continue
            sig = inspect.signature(fn)
            param_spec = getattr(fn, "_parametrize", None)
            cases = [{}]
            if param_spec:
                pnames, pvals = param_spec
                cases = []
                for v in pvals:
                    if len(pnames) == 1:
                        cases.append({pnames[0]: v})
                    else:
                        cases.append(dict(zip(pnames, v)))

            for case in cases:
                with tempfile.TemporaryDirectory(prefix="ps39-") as td:
                    kwargs = dict(case)
                    if "tmp_path" in sig.parameters:
                        kwargs["tmp_path"] = Path(td)
                    if "capsys" in sig.parameters:
                        kwargs["capsys"] = _DummyCapsys()
                    try:
                        fn(**kwargs)
                        passed += 1
                    except _SkipTest:
                        skipped += 1
                    except Exception:
                        failed += 1
                        print(f"FAIL {tf.name}::{name} {case}")
                        traceback.print_exc()
    print(f"Python {sys.version.split()[0]} summary: {passed} passed, {failed} failed, {skipped} skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
