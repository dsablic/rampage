# SPDX-License-Identifier: Apache-2.0
"""Tests for msvc_acceptance.py's classification (python3 -I -m unittest discover -s tools/flywheel -p 'test_*.py')."""

import sys
import unittest
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import msvc_acceptance as acceptance  # noqa: E402


def function(objects, procedure=True, modules=()):
    return {"objects": list(objects), "procedure": procedure, "modules": list(modules)}


class Classify(unittest.TestCase):
    def test_origins(self):
        self.assertEqual(acceptance.classify(function(["libcmt.lib"])), ("runtime", "msvc-crt"))
        self.assertEqual(acceptance.classify(function(["libucrt.lib"])), ("runtime", "ucrt"))
        self.assertEqual(acceptance.classify(function(["main.obj", "msvcprt.lib"])), ("runtime", "msvc-crt"))
        self.assertEqual(acceptance.classify(function(["libconcrt.lib"])), ("concrt", None))
        self.assertEqual(acceptance.classify(function(["libcmtd.lib"])), ("debug-crt", None))
        self.assertEqual(acceptance.classify(function(["main.obj"])), ("other", None))

    def test_import_thunks(self):
        thunk = function(["vcruntime.lib"], procedure=False, modules=["Import:VCRUNTIME140.dll"])
        self.assertEqual(acceptance.classify(thunk), ("import", None))
        assembly = function(["libvcruntime.lib"], procedure=False, modules=["memcpy.obj"])
        self.assertEqual(acceptance.classify(assembly), ("runtime", "msvc-crt"))


class RuntimeOf(unittest.TestCase):
    def test_linkage(self):
        static = Counter(runtime=10)
        self.assertEqual(acceptance.runtime_of(["kernel32.dll"], static), "/MT")
        self.assertEqual(acceptance.runtime_of(["kernel32.dll"], Counter(runtime=1, **{"debug-crt": 9})), "/MTd")
        self.assertEqual(acceptance.runtime_of(["vcruntime140.dll", "kernel32.dll"], static), "/MD")
        self.assertEqual(acceptance.runtime_of(["api-ms-win-crt-runtime-l1-1-0.dll"], Counter()), "/MD")
        self.assertEqual(acceptance.runtime_of(["ucrtbased.dll", "vcruntime140d.dll"], Counter()), "/MDd")

    def test_no_runtime_and_managed_images(self):
        self.assertEqual(acceptance.runtime_of(["kernel32.dll"], Counter(other=40)), "none")
        self.assertEqual(acceptance.runtime_of(["mscoree.dll"], Counter(), clr=True), "clr")


class Causes(unittest.TestCase):
    def row(self, **fields):
        row = {"truth": "f", "got": "g", "kind": "other", "size": 64, "objects": ["main.obj"]}
        row.update(fields)
        return row

    def test_version_alias_comes_before_size(self):
        row = self.row(truth="?eq_int_type@?$char_traits@D@std@@SA_NAEBH0@Z",
                       got="?eq_int_type@?$_Narrow_char_traits@DH@std@@SA_NAEBH0@Z", size=8)
        self.assertTrue(acceptance.cause(row).startswith("version alias"))
        wide = self.row(truth="?do_widen@?$ctype@G@std@@MEBAGD@Z", got="?do_widen@?$ctype@_W@std@@MEBA_WD@Z")
        self.assertTrue(acceptance.cause(wide).startswith("version alias"))
        other = self.row(truth="??$_Min_value@_K@std@@YAAEB_KAEB_K0@Z", got="??$min@_K@std@@YAAEB_KAEB_K0@Z", size=8)
        self.assertTrue(acceptance.cause(other).startswith("body under 32"))

    def test_size_falls_back_to_the_discovered_extent(self):
        self.assertTrue(acceptance.cause(self.row(size=None, discovered_size=18)).startswith("body under 32"))
        self.assertTrue(acceptance.cause(self.row(size=None)).startswith("program code"))

    def test_concrt_and_runtime(self):
        self.assertTrue(acceptance.cause(self.row(kind="concrt", size=8)).startswith("ConcRT"))
        self.assertTrue(acceptance.cause(self.row(kind="runtime")).startswith("runtime function"))

    def test_no_function(self):
        base = {"truth": None, "got": "g", "kind": "no function", "size": None}
        self.assertIn("linker", acceptance.cause({**base, "objects": [], "module": "* Linker *"}))
        self.assertIn("runtime code", acceptance.cause({**base, "objects": ["libcpmt.lib"]}))
        self.assertIn("other code", acceptance.cause({**base, "objects": ["main.obj"]}))
        self.assertIn("label", acceptance.cause({**base, "objects": [], "labels": ["h"]}))


if __name__ == "__main__":
    unittest.main()
