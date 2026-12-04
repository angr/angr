"""
Pin the models that solver evaluations select.

Most queries in this file have more than one solution, so the values and their order depend on how the solver
draws its models. Analyses such as VM deobfuscation act on these values.
A solver refactoring that changes a pinned value can change the output of these analyses, so the change must be
deliberate.

The values also depend on the queries that the process solved before.
Each test therefore runs the scenarios of one solver kind in a new Python process.

`PINS` holds the values of solvers with the `fresh_solver_for_single_eval` and `packed_batch_eval` flags, which VM
deobfuscation selects with the `FRESH_SOLVER_FOR_SINGLE_EVAL` and `PACKED_BATCH_EVAL` state options. `DEFAULT_PINS`
holds the values that differ on a default solver.

The pinned values were recorded with the z3 version in `PINNED_Z3_VERSION`.
With another z3 version, the tests only check that every returned value is a solution and that the values are
distinct.
"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest

import z3

import angr
from angr import claripy
from angr.engines.vm_deobfuscation.state_options import vm_deobfuscation_state_options
from angr.errors import SimValueError

PINNED_Z3_VERSION = "5.4.1"


def _bvs(name: str, bits: int):
    return claripy.BVS(f"pin_{name}", bits, explicit_name=True)


def _bvv(value: int, bits: int):
    return claripy.BVV(value, bits)


class _Recorder:
    """
    A solver under test. Each query is recorded with the constraints that held when the query ran.
    """

    def __init__(self, log, constraints=()):
        self.log = log
        self.constraints = list(constraints)

    def _record(self, exprs, limit, rows, extra=()):
        self.log.append((list(self.constraints) + list(extra), exprs, limit, rows))

    def add(self, *constraints):
        self.constraints.extend(constraints)
        self._add(constraints)

    def eval(self, e, n, extra=()):
        self._record([e], n, [(v,) for v in self._eval(e, n, tuple(extra))], extra)

    def batch_eval(self, exprs, n):
        self._record(list(exprs), n, [tuple(row) for row in self._batch_eval(list(exprs), n)])

    def unique(self, e):
        self._record([e], 2, [(v,) for v in self._unique(e)])

    def min(self, e, signed=False):
        self._record([e], 1, [(self._min(e, signed),)])

    def max(self, e, signed=False):
        self._record([e], 1, [(self._max(e, signed),)])


class _ClaripyRecorder(_Recorder):
    def __init__(self, solver, log, constraints=()):
        super().__init__(log, constraints)
        self.solver = solver

    def _add(self, constraints):
        self.solver.add(list(constraints))

    def satisfiable(self):
        return self.solver.satisfiable()

    def branch(self):
        return _ClaripyRecorder(self.solver.branch(), self.log, self.constraints)

    def _eval(self, e, n, extra):
        return self.solver.eval(e, n, extra_constraints=extra)

    def _batch_eval(self, exprs, n):
        return self.solver.batch_eval(exprs, n)

    def _unique(self, e):
        return self.solver.eval_unique(e)

    def _min(self, e, signed):
        return self.solver.min(e, signed=signed)

    def _max(self, e, signed):
        return self.solver.max(e, signed=signed)


class _StateRecorder(_Recorder):
    def __init__(self, state, log, constraints=()):
        super().__init__(log, constraints)
        self.state = state

    def _add(self, constraints):
        self.state.solver.add(*constraints)

    def satisfiable(self):
        return self.state.solver.satisfiable()

    def branch(self):
        return _StateRecorder(self.state.copy(), self.log, self.constraints)

    def _eval(self, e, n, extra):
        return self.state.solver.eval_upto(e, n, extra_constraints=extra)

    def _batch_eval(self, exprs, n):
        return self.state.solver._solver.batch_eval(exprs, n)

    def _unique(self, e):
        # `eval_one` only tells that there are several solutions
        try:
            return [self.state.solver.eval_one(e)]
        except SimValueError:
            return []

    def _min(self, e, signed):
        return self.state.solver.min(e, signed=signed)

    def _max(self, e, signed):
        return self.state.solver.max(e, signed=signed)


def _unconstrained(s):
    for bits in (1, 8, 16, 32, 64, 128):
        s.eval(_bvs(f"free{bits}", bits), 1)
    s.eval(_bvs("free32_upto3", 32), 3)
    s.eval(_bvs("free64_upto5", 64), 5)
    x, y = _bvs("free_x", 32), _bvs("free_y", 32)
    s.eval(x + y, 1)
    s.eval((x ^ 0x5A5A5A5A) - y, 3)
    s.eval(claripy.UGT(x, 5), 1)
    s.eval(claripy.UGT(x, 5), 2)


def _ranges(s):
    x = _bvs("range64", 64)
    s.add(claripy.UGT(x, 0x1000), claripy.ULT(x, 0x2000))
    s.eval(x, 1)
    s.eval(x, 3)
    s.eval(x, 5)
    y = _bvs("range8", 8)
    s.add(claripy.UGT(y, 5), claripy.ULT(y, 200), y != 100)
    s.eval(y, 1)
    z = _bvs("range32", 32)
    s.add(claripy.SGT(z, _bvv(-100 & 0xFFFFFFFF, 32)), claripy.SLT(z, 100), z != 0)
    s.eval(z, 1)
    s.eval(z, 5)
    w = _bvs("range16", 16)
    s.add(w & 0xF0F == 0x101)
    s.eval(w, 1)
    s.eval(w, 5)


def _two_variables(s):
    x, y = _bvs("two_x", 32), _bvs("two_y", 32)
    s.add(x ^ y == 0x1234, claripy.ULT(x, 0x100))
    s.eval(x + y, 1)
    s.eval(x * 3 + y, 1)
    s.eval((x & 0xFF) | (y << 8), 3)
    s.batch_eval([x, y], 5)
    s.eval(y, 1)


def _dispatcher(sel):
    ip = _bvv(0x400000, 64)
    for i in range(6):
        ip = claripy.If(sel == i, _bvv(0x401000 + 0x40 * i, 64), ip)
    return ip


def _ite_instruction_pointer(s):
    sel = _bvs("ite_sel", 8)
    ip = _dispatcher(sel)
    s.eval(ip, 1)
    s.eval(ip, 3)
    s.eval(ip, 32)
    s.unique(ip)
    s.add(claripy.ULT(sel, 3))
    s.eval(ip, 1)
    s.eval(ip, 32)
    s.eval(sel == 1, 1)
    s.eval(sel == 1, 2)


def _ite_flags(s):
    a, b = _bvs("flag_a", 32), _bvs("flag_b", 32)
    total = a + b
    cf = claripy.If(claripy.ULT(total, a), _bvv(1, 1), _bvv(0, 1))
    zf = claripy.If(total == 0, _bvv(1, 1), _bvv(0, 1))
    target = claripy.If(zf == 1, _bvv(0x1000, 64), _bvv(0x2000, 64)) + claripy.ZeroExt(63, cf)
    s.eval(target, 1)
    s.eval(target, 5)
    s.batch_eval([target, zf], 5)
    s.add(claripy.UGT(a, 0x7FFFFFFF))
    s.eval(target, 1)
    s.eval(claripy.Concat(cf, zf), 3)


def _extract_concat(s):
    x, y = _bvs("cat_x", 64), _bvs("cat_y", 64)
    e = claripy.Concat(claripy.Extract(31, 16, x), claripy.Extract(15, 0, y))
    s.add(claripy.Extract(7, 0, x) == 0x41, claripy.Extract(15, 8, y) == 0x7F)
    s.eval(e, 1)
    s.eval(e, 3)
    s.eval(x.reversed, 1)
    s.eval(claripy.ZeroExt(32, claripy.Extract(31, 0, x)) + claripy.SignExt(32, claripy.Extract(31, 0, y)), 1)
    s.eval(claripy.Extract(7, 0, x), 1)
    s.unique(claripy.Extract(7, 0, x))
    s.unique(e)


def _vm_handler(s):
    sp, vip, key = _bvs("vm_precon_sp", 64), _bvs("vm_vip", 64), _bvs("vm_key", 64)
    s.add(claripy.Extract(31, 0, sp) == 0x7FFF0000)
    s.eval(sp + 0x28, 1)
    s.eval(claripy.Extract(31, 0, sp) + 8, 1)
    s.unique(claripy.Extract(31, 0, sp) + 8)
    s.add(vip == 0x140001000)
    handler = (vip ^ key) + claripy.ZeroExt(32, claripy.Extract(31, 0, sp))
    s.eval(handler, 1)
    s.eval(handler, 3)
    s.unique(vip + 5)
    s.unique(handler)
    s.eval(claripy.Extract(31, 0, key) ^ claripy.Extract(63, 32, key), 1)


def _incremental_adds(s):
    x, y = _bvs("inc_x", 32), _bvs("inc_y", 32)
    s.add(claripy.UGT(x, 10))
    s.eval(x, 1)
    s.add(claripy.ULT(x, 1000))
    s.eval(x, 1)
    s.add(x & 1 == 1)
    s.eval(x, 1)
    s.add(x % 7 == 3)
    s.eval(x, 1)
    s.eval(x, 3)
    s.eval(x + y, 1)
    s.add(claripy.ULT(y, x))
    s.eval(y, 1)
    s.eval(x, 1)


def _branches(s):
    x, y = _bvs("br_x", 32), _bvs("br_y", 32)
    s.add(claripy.UGT(x, 0x10), claripy.ULT(x, 0x80))
    s.eval(x, 1)
    b = s.branch()
    b.add(x & 3 == 2)
    b.eval(x, 1)
    s.eval(x, 1)
    s.eval(y, 1)
    b.eval(x + y, 1)
    c = b.branch()
    c.add(y == x + 1)
    c.eval(y, 1)
    c.batch_eval([x, y], 5)
    s.batch_eval([x, y], 5)
    b.eval(x, 3)


def _warmed(s):
    x, y = _bvs("warm_x", 32), _bvs("warm_y", 32)
    s.add(claripy.UGT(x, y), y != 0)
    s.satisfiable()
    s.eval(x, 1)
    s.eval(y, 1)
    s.eval(x - y, 1)
    s.eval(x, 3)
    s.eval(x, 1)
    s.eval(x, 5)
    s.eval(y, 3)


def _batches(s):
    split = _bvs("batch_split", 8)
    ip = _dispatcher(split)
    s.batch_eval([ip, split], 5)
    table = _bvs("switch_case_table_pin", 8)
    addr = _bvv(0x500000, 64) + claripy.ZeroExt(56, table) * 8
    s.add(claripy.ULT(table, 12))
    s.batch_eval([addr, table], 8)
    a, b, c = _bvs("batch_a", 16), _bvs("batch_b", 16), _bvs("batch_c", 16)
    s.add(a + b == c, claripy.ULT(a, 3))
    s.batch_eval([a, b, c], 8)
    s.batch_eval([a, b], 5)
    s.batch_eval([a, b], 1)
    s.batch_eval([a == 1, c], 5)


def _uniqueness(s):
    x, y, z = _bvs("uniq_x", 32), _bvs("uniq_y", 32), _bvs("uniq_z", 16)
    s.add(x & 0xFF == 5, claripy.ULT(y, 6), claripy.UGT(y, 4))
    s.unique(x & 0xFF)
    s.unique(x)
    s.unique(y)
    s.unique(y + 1)
    s.unique(claripy.If(claripy.ULT(z % 10, 10), _bvv(1, 8), _bvv(0, 8)))
    s.unique(claripy.If(claripy.ULT(z % 10, 5), _bvv(1, 8), _bvv(0, 8)))
    s.unique(x + claripy.ZeroExt(16, z))


def _min_max(s):
    x, y = _bvs("mm_x", 32), _bvs("mm_y", 8)
    s.add(claripy.UGT(x, 0x100), claripy.ULT(x, 0xFFFFFFF0), x & 0xF == 3)
    for signed in (False, True):
        s.min(x, signed=signed)
        s.max(x, signed=signed)
    s.min(x * 2)
    s.max(x * 2)
    s.min(y)
    s.max(y)
    s.eval(x, 1)


def _extra_constraints(s):
    x = _bvs("extra_x", 32)
    s.add(claripy.ULT(x, 100))
    s.eval(x, 1, extra=[claripy.UGT(x, 50)])
    s.eval(x, 3, extra=[x != 0])
    s.eval(x, 1)
    s.eval(x, 3, extra=[claripy.UGT(x, 90)])


SCENARIOS = {
    "unconstrained": _unconstrained,
    "ranges": _ranges,
    "two_variables": _two_variables,
    "ite_instruction_pointer": _ite_instruction_pointer,
    "ite_flags": _ite_flags,
    "extract_concat": _extract_concat,
    "vm_handler": _vm_handler,
    "incremental_adds": _incremental_adds,
    "branches": _branches,
    "warmed": _warmed,
    "batches": _batches,
    "uniqueness": _uniqueness,
    "min_max": _min_max,
    "extra_constraints": _extra_constraints,
}

# The results of each scenario, in the order of its queries. A dict gives the result of each solver kind when the
# solver kinds disagree.
PINS = {
    "unconstrained": [
        [0],
        [0],
        [0],
        [0],
        [0],
        [0],
        [0, 2, 6],
        [0, 2, 6, 14, 30],
        [0],
        [0x5A5A5A5A, 0x5A5A5A5B, 0x5A5A5A5C],
        [False],
        [False, True],
    ],
    "ranges": [
        [0x1800],
        [0x1001, 0x1003, 0x1007],
        [0x1001, 0x1003, 0x1007, 0x100F, 0x101F],
        [6],
        [64],
        [33, 34, 2, 3, 35],
        [257],
        [257, 273, 289, 0x8121, 0x8131],
    ],
    "two_variables": [
        [0x1234],
        [0x1294],
        [0x120034, 0x120236, 0x120632],
        [[52, 0x1200], [54, 0x1202], [50, 0x1206], [58, 0x120E], [42, 0x121E]],
        [0x1204],
    ],
    "ite_instruction_pointer": [
        [0x401000],
        [0x401000, 0x400000, 0x401080],
        [0x401000, 0x400000, 0x401080, 0x401100, 0x4010C0, 0x401140, 0x401040],
        {
            "solver": [0x401000, 0x400000],
            "replacement": [0x401000, 0x400000],
            "replacement_ignore_annotations": [0x401000, 0x400000],
            "state": [],
        },
        [0x401000],
        [0x401000, 0x401080, 0x401040],
        [False],
        [False, True],
    ],
    "ite_flags": [
        [0x1000],
        [0x1000, 0x2001, 0x2000, 0x1001],
        [[0x1000, 1], [0x2001, 0], [0x2000, 0], [0x1001, 1]],
        [0x2000],
        [0, 2, 3],
    ],
    "extract_concat": [
        [0x7F00],
        [0x7F00, 0x17F01, 0x27F02],
        [0x4100000000000000],
        [0x7F41],
        [65],
        [65],
        {
            "solver": [0x7F00, 0x17F01],
            "replacement": [0x7F00, 0x17F01],
            "replacement_ignore_annotations": [0x7F00, 0x17F01],
            "state": [],
        },
    ],
    "vm_handler": [
        [0x7FFF0028],
        [0x7FFF0008],
        [0x7FFF0008],
        [0x1BFFF1000],
        [0x1BFFF1000, 0x2FFFF2001, 0x5BFFF5002],
        [0x140001005],
        {
            "solver": [0x1BFFF1000, 0xFFFFFFFF3FFEEFFF],
            "replacement": [0x1BFFF1000, 0xFFFFFFFF3FFEEFFF],
            "replacement_ignore_annotations": [0x1BFFF1000, 0xFFFFFFFF3FFEEFFF],
            "state": [],
        },
        [0],
    ],
    "incremental_adds": [
        [11],
        [11],
        [11],
        [59],
        [899, 675, 549],
        [45],
        [716],
        [899],
    ],
    "branches": [
        [24],
        [18],
        [24],
        [0],
        [18],
        [19],
        [[126, 127], [122, 123], [114, 115], [98, 99], [66, 67]],
        [[49, 0], [51, 1], [55, 257], [87, 256], [87, 288]],
        [50, 58, 90],
    ],
    "warmed": [
        [0x80000001],
        [0x20000000],
        [1],
        [3, 11, 27],
        [0x20000001],
        [3, 11, 27, 59, 123],
        [2, 8, 12],
    ],
    "batches": [
        [[0x401000, 0], [0x400000, 6], [0x400000, 134], [0x400000, 130], [0x400000, 194]],
        [
            [0x500000, 0],
            [0x500010, 2],
            [0x500030, 6],
            [0x500038, 7],
            [0x500020, 4],
            [0x500040, 8],
            [0x500008, 1],
            [0x500018, 3],
        ],
        [
            [0, 0, 0],
            [0, 4, 4],
            [0, 0x4004, 0x4004],
            [2, 0x4004, 0x4006],
            [2, 0x4204, 0x4206],
            [2, 0x4224, 0x4226],
            [0, 0x4224, 0x4224],
            [0, 0x4024, 0x4024],
        ],
        [[0, 0], [1, 0], [1, 2048], [1, 3072], [1, 0x8C00]],
        [[0, 0]],
        [[False, 0], [True, 1], [True, 3], [True, 2051], [True, 3075]],
    ],
    "uniqueness": [
        [5],
        {"solver": [5, 517], "replacement": [5, 517], "replacement_ignore_annotations": [5, 517], "state": []},
        [5],
        [6],
        [1],
        {"solver": [1, 0], "replacement": [1, 0], "replacement_ignore_annotations": [1, 0], "state": []},
        {
            "solver": [5, 0x10004],
            "replacement": [5, 0x10004],
            "replacement_ignore_annotations": [5, 0x10004],
            "state": [],
        },
    ],
    "min_max": [
        [259],
        [0xFFFFFFE3],
        [-2147483645],
        [0x7FFFFFF3],
        [6],
        [0xFFFFFFE6],
        [0],
        [255],
        [0x80000003],
    ],
    "extra_constraints": [
        [51],
        [1, 3, 35],
        [0],
        [91, 99, 97],
    ],
}

# The results that differ from `PINS` on a solver without the two flags, by the index of the query
# in its scenario. This solver reads a single value from the model of its persistent z3 solver, and it enumerates
# several values or rows on one z3 solver with a blocking clause for each row.
DEFAULT_PINS = {
    "unconstrained": {
        9: [0x5A5A5A5A, 0x5A5A5A5D, 0x5A5A5A58],
    },
    "ranges": {
        1: [0x1800, 0x1001, 0x1003],
        2: [0x1800, 0x1001, 0x1003, 0x1007, 0x100F],
        3: [70],
        4: [33],
        5: [64, 33, 34, 2, 18],
        7: [257, 273, 0x8111, 0x8151, 337],
    },
    "two_variables": {
        1: [0x127C],
        2: [0x122014, 0x120034, 0x120236],
        3: [[36, 0x1210], [52, 0x1200], [54, 0x1202], [50, 0x1206], [58, 0x120E]],
        4: [0x1210],
    },
    "ite_instruction_pointer": {
        5: [0x401000, 0x401040, 0x401080],
    },
    "ite_flags": {
        2: [[0x1000, 1], [0x2000, 0], [0x2001, 0], [0x1001, 1]],
    },
    "incremental_adds": {
        3: [899],
        4: [59, 899, 143],
        5: [899],
        6: [0],
    },
    "branches": {
        6: [[18, 19], [126, 127], [122, 123], [114, 115], [98, 99]],
        7: [[24, 0], [49, 1], [51, 2049], [55, 0x4801], [119, 2113]],
        8: [18, 50, 58],
    },
    "warmed": {
        0: [0x4000001],
        1: [0x4000000],
        3: [0x8000001, 3, 11],
        4: [0x4000001],
        5: [0x200001, 3, 11, 27, 59],
        6: [0x8000, 2, 8],
    },
    "batches": {
        0: [[0x401000, 0], [0x400000, 6], [0x400000, 134], [0x400000, 198], [0x400000, 194]],
        1: [
            [0x500000, 0],
            [0x500008, 1],
            [0x500018, 3],
            [0x500038, 7],
            [0x500030, 6],
            [0x500020, 4],
            [0x500040, 8],
            [0x500048, 9],
        ],
        2: [
            [0, 0, 0],
            [2, 0xFFFF, 1],
            [1, 0xFE00, 0xFE01],
            [1, 0xFC00, 0xFC01],
            [1, 0xFC80, 0xFC81],
            [1, 0xFC40, 0xFC41],
            [1, 0xFCC0, 0xFCC1],
            [2, 0xFCDF, 0xFCE1],
        ],
    },
    "uniqueness": {
        1: [5, 261],
    },
    "extra_constraints": {
        1: [64, 1, 3],
        3: [91, 95, 92],
    },
}

# The queries that we do not pin on a solver without the two flags. The rows of these batches differ from run to run.
UNPINNED_DEFAULT = {"batches": {3, 5}}

_project = None


def _recorder(kind: str, log: list, fresh: bool, packed: bool) -> _Recorder:
    global _project  # pylint:disable=global-statement
    flags = {"fresh_solver_for_single_eval": fresh, "packed_batch_eval": packed}
    if kind == "solver":
        return _ClaripyRecorder(claripy.Solver(**flags), log)
    if kind == "replacement":
        return _ClaripyRecorder(claripy.SolverReplacement(auto_replace=False, **flags), log)
    if kind == "replacement_ignore_annotations":
        solver = claripy.SolverReplacement(auto_replace=False, ignore_annotations=True, **flags)
        return _ClaripyRecorder(solver, log)
    assert fresh and packed
    # the state that VM deobfuscation creates
    if _project is None:
        _project = angr.load_shellcode(b"\xc3", arch="amd64")
    options = {angr.sim_options.REPLACEMENT_SOLVER, angr.sim_options.DO_CCALLS}
    state = _project.factory.blank_state(add_options=options | vm_deobfuscation_state_options(_project))
    return _StateRecorder(state, log)


def run_scenario(name: str, kind: str, mode: str = "fresh") -> list:
    """
    Run a scenario on a new solver. Returns the recorded queries.

    :param mode: "fresh" for a solver with the `fresh_solver_for_single_eval` and `packed_batch_eval` flags,
                 "default" for a solver without the two flags, "scoped" for a solver without the two flags that
                 runs under `claripy.fresh_solver_for_single_eval` and `claripy.packed_batch_eval`, and
                 "fresh_only" and "packed_only" for a solver with one of the two flags.
    """
    log: list = []
    recorder = _recorder(kind, log, mode in ("fresh", "fresh_only"), mode in ("fresh", "packed_only"))
    if mode == "scoped":
        with claripy.fresh_solver_for_single_eval(), claripy.packed_batch_eval():
            SCENARIOS[name](recorder)
    else:
        SCENARIOS[name](recorder)
    return log


def _invalid_rows(constraints, exprs, limit, rows) -> list[str]:
    problems = []
    if len(rows) > limit or len(set(rows)) != len(rows):
        problems.append(f"{rows} of {exprs} has too many or repeated values")
    for row in rows:
        checker = claripy.Solver()
        checker.add(constraints)
        for e, value in zip(exprs, row, strict=True):
            if isinstance(value, bool):
                checker.add(e if value else claripy.Not(e))
            else:
                checker.add(e == value)
        if not checker.satisfiable():
            problems.append(f"{row} is not a solution of {exprs}")
    return problems


def record(kind: str, mode: str = "fresh") -> dict:
    """
    Run every scenario on the given solver kind. We check the values after the last scenario, because the checks are
    solver queries too.
    """
    logs = {name: run_scenario(name, kind, mode) for name in SCENARIOS}
    results = {
        name: [[row[0] for row in rows] if len(exprs) == 1 else rows for _, exprs, _, rows in log]
        for name, log in logs.items()
    }
    invalid = [problem for log in logs.values() for query in log for problem in _invalid_rows(*query)]
    return {"results": results, "invalid": invalid}


class TestSolverModelPins(unittest.TestCase):
    def _check_kind(self, kind, mode="fresh"):
        proc = subprocess.run(
            [sys.executable, __file__, "--record", kind, mode], capture_output=True, text=True, check=True, timeout=120
        )
        recorded = json.loads(proc.stdout.splitlines()[-1])
        self.assertEqual(recorded["invalid"], [])
        self.assertEqual(set(recorded["results"]), set(PINS))
        # we only pin the values of solvers with both flags and of solvers without the two flags
        if z3.get_version_string() != PINNED_Z3_VERSION or mode in ("fresh_only", "packed_only"):
            return
        self.assertEqual(set(recorded["results"]), set(PINS))
        for name, results in recorded["results"].items():
            self.assertEqual(len(results), len(PINS[name]), name)
            for i, (result, pin) in enumerate(zip(results, PINS[name], strict=True)):
                expected = pin[kind] if isinstance(pin, dict) else pin
                if mode == "default" and i in UNPINNED_DEFAULT.get(name, ()):
                    continue
                if mode == "default" and i in DEFAULT_PINS.get(name, {}):
                    self.assertNotEqual(DEFAULT_PINS[name][i], expected, f"query {i} of {name}")
                    expected = DEFAULT_PINS[name][i]
                self.assertEqual(result, json.loads(json.dumps(expected)), f"query {i} of {name}")

    def test_solver(self):
        self._check_kind("solver")

    def test_replacement(self):
        self._check_kind("replacement")

    def test_replacement_ignore_annotations(self):
        self._check_kind("replacement_ignore_annotations")

    def test_state(self):
        self._check_kind("state")

    def test_solver_default(self):
        self._check_kind("solver", "default")

    def test_replacement_default(self):
        self._check_kind("replacement", "default")

    def test_replacement_ignore_annotations_default(self):
        self._check_kind("replacement_ignore_annotations", "default")

    def test_solver_scoped(self):
        self._check_kind("solver", "scoped")

    def test_solver_fresh_only(self):
        self._check_kind("solver", "fresh_only")

    def test_solver_packed_only(self):
        self._check_kind("solver", "packed_only")

    def test_replacement_fresh_only(self):
        self._check_kind("replacement", "fresh_only")

    def test_replacement_packed_only(self):
        self._check_kind("replacement", "packed_only")

    def test_default_pins_of_single_values(self):
        single = {
            name: [
                i
                for i, (_, exprs, limit, _) in enumerate(run_scenario(name, "solver"))
                if (len(exprs), limit) == (1, 1)
            ]
            for name in DEFAULT_PINS
        }
        differing = sum(len(set(DEFAULT_PINS[name]) & set(indices)) for name, indices in single.items())
        self.assertEqual(differing, 10)
        self.assertEqual(sum(len(pins) for pins in DEFAULT_PINS.values()), 32)


if __name__ == "__main__":
    if len(sys.argv) in (3, 4) and sys.argv[1] == "--record":
        print(json.dumps(record(*sys.argv[2:])))
    else:
        unittest.main()
