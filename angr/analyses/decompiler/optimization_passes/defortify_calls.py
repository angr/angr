from __future__ import annotations

from angr.ailment.block_walker import AILBlockRewriter
from angr.ailment.expression import Call, Const, Convert, Expression, Extract, Symbol
from angr.ailment.utils import is_lsb_extract
from angr.analyses.decompiler.variable_map import variable_map_of
from angr.procedures.definitions import SIM_LIBRARIES
from angr.sim_type import SimTypeFunction

from .optimization_pass import OptimizationPass, OptimizationPassStage

# _FORTIFY_SOURCE function: (plain function, number of fixed arguments, the fixed arguments that the plain function
# takes). Variadic arguments follow the fixed ones and are kept.
DEFORTIFIED_CALLS: dict[str, tuple[str, int, tuple[int, ...]]] = {
    "__printf_chk": ("printf", 2, (1,)),
    "__fprintf_chk": ("fprintf", 3, (0, 2)),
    "__sprintf_chk": ("sprintf", 4, (0, 3)),
    "__snprintf_chk": ("snprintf", 5, (0, 1, 4)),
    "__asprintf_chk": ("asprintf", 3, (0, 2)),
    "__syslog_chk": ("syslog", 3, (0, 2)),
    "__vprintf_chk": ("vprintf", 3, (1, 2)),
    "__vfprintf_chk": ("vfprintf", 4, (0, 2, 3)),
    "__vsprintf_chk": ("vsprintf", 5, (0, 3, 4)),
    "__vsnprintf_chk": ("vsnprintf", 6, (0, 1, 4, 5)),
    "__vasprintf_chk": ("vasprintf", 4, (0, 2, 3)),
    "__vsyslog_chk": ("vsyslog", 4, (0, 2, 3)),
    "__memcpy_chk": ("memcpy", 4, (0, 1, 2)),
    "__memmove_chk": ("memmove", 4, (0, 1, 2)),
    "__mempcpy_chk": ("mempcpy", 4, (0, 1, 2)),
    "__memset_chk": ("memset", 4, (0, 1, 2)),
    "__strcpy_chk": ("strcpy", 3, (0, 1)),
    "__stpcpy_chk": ("stpcpy", 3, (0, 1)),
    "__strncpy_chk": ("strncpy", 4, (0, 1, 2)),
    "__stpncpy_chk": ("stpncpy", 4, (0, 1, 2)),
    "__strcat_chk": ("strcat", 3, (0, 1)),
    "__strncat_chk": ("strncat", 4, (0, 1, 2)),
    "__read_chk": ("read", 4, (0, 1, 2)),
    "__pread_chk": ("pread", 5, (0, 1, 2, 3)),
    "__pread64_chk": ("pread64", 5, (0, 1, 2, 3)),
    "__recv_chk": ("recv", 5, (0, 1, 2, 4)),
    "__recvfrom_chk": ("recvfrom", 7, (0, 1, 2, 4, 5, 6)),
    "__readlink_chk": ("readlink", 4, (0, 1, 2)),
    "__getcwd_chk": ("getcwd", 3, (0, 1)),
    "__fgets_chk": ("fgets", 4, (0, 2, 3)),
    "__fgets_unlocked_chk": ("fgets_unlocked", 4, (0, 2, 3)),
    "__fread_chk": ("fread", 5, (0, 2, 3, 4)),
    "__fread_unlocked_chk": ("fread_unlocked", 5, (0, 2, 3, 4)),
    "__realpath_chk": ("realpath", 3, (0, 1)),
    "__gethostname_chk": ("gethostname", 3, (0, 1)),
    "__ttyname_r_chk": ("ttyname_r", 4, (0, 1, 2)),
    "__confstr_chk": ("confstr", 4, (0, 1, 2)),
    "__getgroups_chk": ("getgroups", 3, (0, 1)),
    "__explicit_bzero_chk": ("explicit_bzero", 3, (0, 1)),
}


class DefortifyCalls(OptimizationPass):
    """
    Rewrite calls to the checking functions of _FORTIFY_SOURCE into calls to the functions that the source code calls,
    e.g., `__printf_chk(1, fmt, ...)` into `printf(fmt, ...)`.
    """

    ARCHES = None
    PLATFORMS = None
    # the variadic arguments of printf-like calls are known by now
    STAGE = OptimizationPassStage.BEFORE_VARIABLE_RECOVERY
    NAME = "Rewrite _FORTIFY_SOURCE calls into the plain library calls"
    DESCRIPTION = (__doc__ or "").strip()

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.analyze()

    def _check(self):
        return True, None

    def _analyze(self, cache=None):
        rewriter = AILBlockRewriter()
        rewriter.expr_handlers[Call] = self._handle_Call
        changed = False
        for block in list(self._graph):
            new_block = rewriter.walk(block.copy())
            if new_block.statements != block.statements:
                self._update_block(block, new_block)
                changed = True
        if changed:
            self.out_graph = self._graph

    def _handle_Call(self, expr_idx, expr: Call, stmt_idx, stmt, block):  # pylint:disable=unused-argument
        if not (
            isinstance(expr.target, Const)
            and isinstance(expr.target.value, int)
            and expr.args is not None
            and self.project.kb.functions.contains_addr(expr.target.value)
        ):
            return expr
        func = self.project.kb.functions[expr.target.value]
        if func.name not in DEFORTIFIED_CALLS:
            return expr
        plain_name, fixed_args, kept_args = DEFORTIFIED_CALLS[func.name]
        prototype = self._plain_prototype(plain_name)
        if prototype is None:
            return expr
        nargs = len(expr.args)
        if nargs < fixed_args or (not prototype.variadic and nargs != fixed_args):
            return expr

        args = []
        for param_ty, i in zip(prototype.args, kept_args):
            arg = self._widened_arg(expr.args[i], param_ty.with_arch(self.project.arch).size)
            if arg is None:
                return expr
            args.append(arg)
        args += expr.args[fixed_args:]
        call = Call(self.manager.next_atom(), Symbol(None, plain_name), args=args, bits=expr.bits, **expr.tags)
        variable_map_of(self.manager).set_prototype(call, prototype)
        return call

    @staticmethod
    def _widened_arg(arg: Expression, param_bits: int | None) -> Expression | None:
        """
        Return the argument as an expression of the parameter size. Arguments may have been truncated according to a
        wrong prototype of the checking function, while the register holds the full value.
        """
        if param_bits is None or arg.bits == param_bits:
            return arg
        if arg.bits < param_bits:
            if isinstance(arg, Extract) and is_lsb_extract(arg) and arg.base.bits == param_bits:
                return arg.base
            if (
                isinstance(arg, Convert)
                and arg.from_type == arg.to_type == Convert.TYPE_INT
                and arg.from_bits == param_bits
            ):
                return arg.operand
        return None

    def _plain_prototype(self, name: str) -> SimTypeFunction | None:
        return SIM_LIBRARIES["libc.so"][0].get_prototype(name, arch=self.project.arch)
