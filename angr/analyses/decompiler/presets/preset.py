from __future__ import annotations

from collections.abc import Callable
from typing import Any

from archinfo import Arch

from angr.analyses.decompiler.optimization_passes.optimization_pass import BaseOptimizationPass


class DecompilationPreset:
    """
    A DecompilationPreset provides a preconfigured set of optimizations and configurations for the Decompiler analysis.
    """

    def __init__(self, name: str, opt_passes: list[type[BaseOptimizationPass]]):
        self.name = name
        self.opt_passes = opt_passes

    def with_required_passes(self, passes: list[type[BaseOptimizationPass]]) -> list[type[BaseOptimizationPass]]:
        """
        Add the optimization passes that this preset requires to a list of optimization passes that does not come
        from this preset.

        :param passes:  The optimization passes that the caller specified, or the ones of the basic preset when the
                        Decompiler retries a failed decompilation.
        :return:        The optimization passes to run.
        """
        return passes

    def get_late_ssa_hook(self) -> Callable[[Any], None] | None:
        """
        Get the function that Clinic calls with itself at the end of the simplifications of the full SSA form, right
        after Clinic collects the first dephi mapping.

        :return: The function, or None if this preset does not have one.
        """
        return None

    def get_default_options(self, project) -> list[tuple[str, Any]]:  # pylint:disable=unused-argument
        """
        Get the values that this preset gives to decompilation options. The options of the caller take precedence.

        :param project: The project of the function to decompile.
        :return:        A list of (option param, value) tuples.
        """
        return []

    def get_peephole_optimizations(self) -> list[type] | None:
        """
        Get the peephole optimizations that the Decompiler uses when the caller does not specify any.

        :return: A list of peephole optimizations, or None to use the default peephole optimizations.
        """
        return None

    def get_pass_peephole_optimizations(self) -> list[type] | None:
        """
        Get the peephole optimizations of the optimization passes that Clinic runs.

        :return: A list of peephole optimizations, or None to use the default peephole optimizations.
        """
        return None

    def get_optimization_passes(self, arch: Arch | str, platform: str | None, additional_opts=None, disable_opts=None):
        if isinstance(arch, Arch):
            arch = arch.name

        if platform is not None:
            platform = platform.lower()
        if platform == "win32":
            platform = "windows"  # sigh

        passes = []
        additional_opts = additional_opts or []
        disable_opts = disable_opts or []
        for pass_ in self.opt_passes + additional_opts:
            if pass_ in disable_opts:
                continue
            if (pass_.ARCHES is None or arch in pass_.ARCHES) and (
                pass_.PLATFORMS is None or platform is None or platform in pass_.PLATFORMS
            ):
                passes.append(pass_)

        return passes
