#!/usr/bin/env python3
"""Tests for the roots, logarithms and angles of the detection MIR (specs/mir.md#roots-logarithms-and-angles).

The expected doubles are those of mpmath at 8000 bits. Most are hard to round: beside a point half way between two doubles,
on one, beside a multiple of pi/2, or at an edge of the range.
"""

from __future__ import annotations

import unittest
from fractions import Fraction

import mir_real
from mir_reference import MISSING, nearest

TINY = 5e-324
HARD = (
    ("sqrt", (2,), "0x1.6a09e667f3bcdp+0"),
    ("sqrt", (4611686018427388929,), "0x1.0000000000001p+31"),  # an int is not rounded first
    ("sqrt", (4611686018427388928,), "0x1.0000000000000p+31"),  # just below a midpoint
    ("sqrt", (3 * TINY,), "0x1.bb67ae8584caap-537"),
    ("log", (1 + 2.0**-52,), "0x1.fffffffffffffp-53"),
    ("log", (TINY,), "-0x1.74385446d71c3p+9"),
    ("log", (1000, 10), "0x1.8000000000000p+1"),
    ("log", (243, 3), "0x1.4000000000000p+2"),
    ("exp", (2.0**-53,), "0x1.0000000000001p+0"),
    ("exp", (-(2.0**-54),), "0x1.0000000000000p+0"),
    ("exp", (-745.1332191019411,), "0x0.0000000000001p-1022"),
    ("exp", (-1e300,), "0x0.0p+0"),
    ("exp", (709.782712893384,), "0x1.fffffffffff2ap+1023"),
    ("exp", (709.7827128933841,), None),
    ("power", (3.0, 34.0), "0x1.d9fe779881944p+53"),  # half way between two doubles
    ("power", (81.0, 8.5), "0x1.d9fe779881944p+53"),  # the same, through a square root
    ("power", (6561.0, 4.25), "0x1.d9fe779881944p+53"),  # the same, through a fourth root
    ("power", (2.0, -1075.0), "0x0.0p+0"),  # half way between 0 and the least double
    ("power", (4.0, -537.0), "0x0.0000000000001p-1022"),
    ("power", (1 + 2.0**-52, 0.5), "0x1.0000000000000p+0"),
    ("power", (-3.0, 35.0), "-0x1.637ed9b2612f3p+55"),
    ("power", (1.0000001, 1e300), None),
    ("power", (1.0000001, -1e300), "0x0.0p+0"),
    ("sin", (1e22,), "-0x1.b453ab76bf397p-1"),
    ("sin", (6381956970095103 * 2.0**797,), "0x1.0000000000000p+0"),  # the double nearest to a multiple of pi/2
    ("cos", (6381956970095103 * 2.0**797,), "-0x1.14ae72e6ba22fp-61"),
    ("cos", (2.0**-27,), "0x1.0000000000000p+0"),
    ("cos", (1.5707963267948966,), "0x1.1a62633145c07p-54"),
    ("tan", (1.5707963267948966,), "0x1.d02967c31cdb5p+53"),
    ("tan", (1.7976931348623157e308,), "-0x1.4530cfe729484p-8"),
    ("asin", (1 - 2.0**-53,), "0x1.921fb50442d18p+0"),
    ("asin", (2.0**-26,), "0x1.0000000000000p-26"),
    ("acos", (1 - 2.0**-53,), "0x1.0000000000000p-26"),
    ("acos", (-1.0,), "0x1.921fb54442d18p+1"),
    ("acos", (1.0,), "0x0.0p+0"),  # the bounds close on 0 from both sides
    ("atan", (1e308,), "0x1.921fb54442d18p+0"),
    ("atan2", (TINY, 2.0), "0x0.0p+0"),  # just below half way between 0 and the least double
    ("atan2", (3 * TINY, 2.0), "0x0.0000000000001p-1022"),
    ("atan2", (-TINY, -1.0), "-0x1.921fb54442d18p+1"),
)


class RealTests(unittest.TestCase):
    def test_hard_cases(self) -> None:
        for name, args, expected in HARD:
            with self.subTest(function=name, args=args):
                exact = [Fraction(a) for a in args]
                if name == "log" and len(exact) == 1:
                    exact.append(None)  # the base e
                out = getattr(mir_real, name)(*exact, nearest)
                self.assertEqual(out if out is MISSING else out.hex(), expected or MISSING)

    def test_an_exact_root_half_way_goes_to_the_even_double(self) -> None:
        for odd, even in ((2**53 + 1, 1.0), (2**53 + 3, 1.0 + 2.0**-51)):
            self.assertEqual(mir_real.sqrt(Fraction(odd**2, 2**106), nearest), even)
        for odd, even in ((1, 0.0), (3, 2 * TINY)):  # half way between subnormals: a variance can be so small
            self.assertEqual(mir_real.sqrt(Fraction(odd**2, 2**2150), nearest), even)

    def test_where_a_function_is_undefined(self) -> None:
        for name, args in (("sqrt", (-1,)), ("log", (0, None)), ("asin", (2,)), ("acos", (-2,)), ("power", (0, -1)), ("power", (-8, 0.5))):
            with self.subTest(function=name, args=args):
                self.assertIsNone(getattr(mir_real, name)(*[a if a is None else Fraction(a) for a in args], nearest))


if __name__ == "__main__":
    unittest.main()
