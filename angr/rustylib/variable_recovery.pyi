from typing import Any

from angr.ailment import Block

def run(
    support: Any,
    blocks: list[Block],
    successors: list[list[int]],
    flags: list[tuple[bool, bool]],
    config: tuple[int, int, int, int, int | None, int | None, int | None, bool, bool, int, int],
    initial_registers: list[tuple[int, int, int, int]],
    return_address: tuple[Any, int] | None,
    arguments: list[tuple[int, Any, int, int, int]],
    func_ret_var: Any | None,
    vvar_to_vvar: dict[int, int],
    type_hints: list[tuple[int, Any]],
    stack_region_vars: list[tuple[int, Any, int]],
    counters: tuple[int, int, int],
    tv_counter: int,
    records: list[tuple[int, int, int | None, Any, int | None]],
) -> tuple[Any, ...]:
    """
    Run the native engine of VariableRecoverySSA on the blocks of a function.

    :param support: A `NativeEngineSupport`, which gives access to the variable managers, the loader and the prototypes.
    :param blocks: The blocks in the order in which the engine processes the blocks.
    :param successors: The indices of the successors of each node of the graph. The blocks come first.
    :param flags: For each block, whether VariableRecoveryFast visited the block twice, and whether the function entry
        reaches the block.
    :param records: The variables that the variable manager of the function already has at statements. Each record has
        the index of the block, the index of the statement, the hash of the atom, the variable and the offset.
    :return: The encoded type variables and type constraints for `NativeEngineSupport.apply_results`.
    """
