from __future__ import annotations

import angr
from angr import claripy
from angr.state_plugins.globals import SimStateGlobals


def mutate_dict(state, KEY):
    d = dict(state.globals.get(KEY, {}))
    state.globals[KEY] = d
    return d


def has_index(state, idx, KEY):
    if KEY not in state.globals:
        return False
    return idx in state.globals[KEY]


class TlsAlloc(angr.SimProcedure):
    KEY = "win32_tls"

    def run(self):
        d = mutate_dict(self.state, self.KEY)
        new_key = len(d) + 1
        d[new_key] = claripy.BVV(0, self.state.arch.bits)
        return new_key


class TlsSetValue(angr.SimProcedure):
    KEY = "win32_tls"

    def run(self, index, value):
        conc_indexes = self.state.solver.eval_upto(index, 2)
        if len(conc_indexes) != 1:
            raise angr.errors.SimValueError("Can't handle symbolic index in TlsSetValue/FlsSetValue")
        conc_index = conc_indexes[0]

        if not has_index(self.state, conc_index, self.KEY):
            return 0

        mutate_dict(self.state, self.KEY)[conc_index] = value
        return 1


class TlsGetValue(angr.SimProcedure):
    KEY = "win32_tls"

    def run(self, index):
        conc_indexes = self.state.solver.eval_upto(index, 2)
        if len(conc_indexes) != 1:
            raise angr.errors.SimValueError("Can't handle symbolic index in TlsGetValue/FlsGetValue")
        conc_index = conc_indexes[0]

        if not has_index(self.state, conc_index, self.KEY):
            return 0

        return self.state.globals[self.KEY][conc_index]


class TlsFree(angr.SimProcedure):
    KEY = "win32_tls"
    SETTER = TlsSetValue

    def run(self, index):
        set_val = self.inline_call(self.SETTER, index, claripy.BVV(0, self.state.arch.bits))
        return set_val.ret_expr


class FlsAlloc(TlsAlloc):
    KEY = "win32_fls"
    CALLBACK_KEY = "win32_fls_callbacks"

    def run(self, callback):
        if isinstance(callback, int):
            callback = claripy.BVV(callback, self.state.arch.bits)

        index = super().run()
        mutate_dict(self.state, self.CALLBACK_KEY)[index] = callback
        return index


class FlsGetValue(TlsGetValue):
    KEY = "win32_fls"


class FlsSetValue(TlsSetValue):
    KEY = "win32_fls"


class FlsFree(TlsFree):
    KEY = "win32_fls"
    CALLBACK_KEY = "win32_fls_callbacks"
    SETTER = FlsSetValue

    def run(self, index):
        conc_indexes = self.state.solver.eval_upto(index, 2)
        if len(conc_indexes) != 1:
            raise angr.errors.SimValueError("Can't handle symbolic index in FlsFree")
        conc_index = conc_indexes[0]

        globals_ = self.state.globals
        assert isinstance(globals_, SimStateGlobals)

        fls_values = globals_.get(self.KEY) or {}
        value = fls_values.get(conc_index, claripy.BVV(0, self.state.arch.bits))
        callbacks = globals_.get(self.CALLBACK_KEY)
        callback = callbacks.get(conc_index) if callbacks else None

        if (
            callback is not None
            and not self.state.solver.is_true(callback == 0)
            and self.state.solver.symbolic(callback)
        ):
            raise angr.errors.SimValueError("Can't handle symbolic callback function in FlsFree")

        if callbacks and conc_index in callbacks:
            callbacks = dict(callbacks)
            callbacks.pop(conc_index)
            globals_[self.CALLBACK_KEY] = callbacks

        set_val = self.inline_call(self.SETTER, index, claripy.BVV(0, self.state.arch.bits))
        if callback is None or self.state.solver.is_true(callback == 0) or self.state.solver.is_true(value == 0):
            return set_val.ret_expr

        self.call(callback, (value,), continue_at="after_callback", prototype="void x(void *)")
        return None

    def after_callback(self, index):  # pylint:disable=unused-argument,no-self-use
        return 1
