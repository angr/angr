from __future__ import annotations

import angr
from angr.engines.failure import is_failure_jumpkind
from angr.utils.constants import DEFAULT_STATEMENT


class error(angr.SimProcedure):
    # pylint:disable=arguments-differ,missing-class-docstring

    NO_RET = None
    DYNAMIC_RET = True

    def run(self, status, errnum, fmt):  # pylint:disable=unused-argument
        fd = self.state.posix.get_fd(1)
        fprintf = angr.SIM_PROCEDURES["libc"]["fprintf"]
        self.inline_call(fprintf, fd, fmt)  # FIXME: This will not properly replace format strings

        if status.concrete and self.state.solver.eval(status) != 0:
            self.exit(status)

    def dynamic_returns(self, blocks, **kwargs) -> bool | None:
        # the caller (CFG recovery) sets self.project before calling this method
        assert self.project is not None
        # Execute those blocks with a blank state, and then dump the arguments
        blank_state = angr.SimState(
            project=self.project,
            mode="fastpath",
            cle_memory_backer=self.project.loader.memory,
            add_options={
                angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS,
            },
        )
        # Execute each block and continue from the successor that follows the path to the call: the one at the next
        # block, and after the last block, the call itself (the default exit). A blank state takes every guarded exit,
        # so this is often not the first successor. Fault and syscall successors are never continued from: the engine
        # refuses to step past a fault exit (VEX emits them ahead of the branch for an aligned SSE access or a segment
        # override), and from a syscall exit it runs the syscall instead of the next block.
        state = blank_state
        for idx, b in enumerate(blocks):
            successors = self.project.factory.default_engine.process(state, irsb=b, force_addr=b.addr)
            candidates = [
                succ
                for succ in successors.all_successors
                if not is_failure_jumpkind(succ.history.jumpkind)
                and not (succ.history.jumpkind or "").startswith("Ijk_Sys")
            ]
            if not candidates:
                break
            if idx < len(blocks) - 1:
                following = (s for s in candidates if s.ip.concrete and s.ip.concrete_value == blocks[idx + 1].addr)
            else:
                following = (
                    s
                    for s in candidates
                    if s.scratch.exit_stmt_idx == DEFAULT_STATEMENT and s.history.jumpkind == b.jumpkind
                )
            state = next(following, candidates[0])

        # take a look at the first argument (status)
        cc = angr.default_cc(
            self.arch.name, platform=self.project.simos.name if self.project.simos is not None else None
        )(self.arch)
        ty = angr.sim_type.parse_signature("void x(int, int, char*)").with_arch(self.arch)
        args = cc.get_args(state, ty)
        # Return None if we can't determine the status
        if not args[0].concrete:
            return None
        return state.solver.eval(args[0]) == 0
