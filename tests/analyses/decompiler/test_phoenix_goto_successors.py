#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

import angr
from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


def _missing_blocks(dec, func):
    # blocks with real instructions that the output does not reach. jump-only and nop blocks are removed by the
    # decompiler and are expected to be missing.
    covered = set()
    for element in dec.codegen.map_pos_to_addr.values():
        tags = getattr(element.obj, "tags", None)
        if tags and tags.get("ins_addr") is not None:
            covered.add(tags["ins_addr"])
    missing = []
    for block in func.blocks:
        if set(block.instruction_addrs) & covered:
            continue
        if all(insn.mnemonic in ("jmp", "nop") for insn in block.capstone.insns):
            continue
        missing.append(block)
    return missing


def _brace_block_after(lines: list[str], i: int) -> list[str]:
    # the lines inside the braces that open on the line after lines[i]; the decompiler puts every brace on its own line,
    # and a do-while's closing line starts with its brace
    assert lines[i + 1].strip() == "{"
    depth = 0
    for j in range(i + 1, len(lines)):
        stripped = lines[j].strip()
        if stripped == "{":
            depth += 1
        elif stripped.startswith("}"):
            depth -= 1
            if depth == 0:
                return lines[i + 2 : j]
    raise AssertionError(f"no closing brace for line {i}")


_JUMP_STATEMENT = re.compile(r"^(continue;|break;|goto \w+;|return\b.*;)$")


def _brace_block_open(lines: list[str], close: int) -> int:
    # the line of the brace that the brace on lines[close] closes
    depth = 0
    for j in range(close, -1, -1):
        stripped = lines[j].strip()
        if stripped.startswith("}"):
            depth += 1
        elif stripped == "{":
            depth -= 1
            if depth == 0:
                return j
    raise AssertionError(f"no opening brace for line {close}")


def _statements_after_if_else_that_always_jumps(lines: list[str]) -> list[int]:
    # lines that directly follow an if/else whose two arms both end in a jump, a return, a break or a continue; no
    # path reaches them from that if/else
    found = []
    for i in range(3, len(lines)):
        stripped = lines[i].strip()
        indent = lines[i][: len(lines[i]) - len(lines[i].lstrip())]
        if not stripped or stripped.startswith("}") or lines[i - 1] != indent + "}":
            continue
        else_open = _brace_block_open(lines, i - 1)
        if lines[else_open - 1] != indent + "else" or lines[else_open - 2] != indent + "}":
            continue
        if _JUMP_STATEMENT.match(lines[i - 2].strip()) and _JUMP_STATEMENT.match(lines[else_open - 3].strip()):
            found.append(i)
    return found


class TestPhoenixGotoSuccessors(unittest.TestCase):
    """
    bzip2's BZ2_decompress is a resumable state machine: a switch whose cases jump into loops that other cases
    share, and loops that leave through gotos to a shared error block. Things that used to break it: a region's
    finalize() re-established the edge for a loop exit that cyclic refinement had already turned into a goto; the
    jump-table dispatch kept structural edges to case labels buried inside loops (goto-only cases), which misled
    last-resort refinement and left the switch with one successor per such label; cyclic refinement picked the
    shared error block as a loop successor by address and cut off the loop nest that followed; and a while loop
    whose successor RegionIdentifier had absorbed into the loop region was not recognized as a while loop. The
    output then kept a fraction of the function.
    """

    def _decompile_bzip2_decompress(self, binary_name: str):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", binary_name)
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        func = proj.kb.functions.function(name="BZ2_decompress")
        assert func is not None

        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert not dec.structuring_failures

        # every block with real instructions must be reachable from the output. the blocks left out are jump-only
        # and nop blocks plus the stack-protector check, which the decompiler removes.
        covered = set()
        for element in dec.codegen.map_pos_to_addr.values():
            tags = getattr(element.obj, "tags", None)
            if tags and tags.get("ins_addr") is not None:
                covered.add(tags["ins_addr"])
        blocks = list(func.blocks)
        missing = [b for b in blocks if not (set(b.instruction_addrs) & covered)]
        return dec.codegen.text, len(blocks), missing

    def test_bzip2_o2_decompress_structures_completely(self):
        text, nblocks, missing = self._decompile_bzip2_decompress("decbench_bzip2_O2_noinline")
        assert nblocks > 450
        assert len(missing) <= 30, [hex(b.addr) for b in missing]
        assert text.count("case ") >= 40
        # the GET_BITS loops are emitted as while or for loops
        assert len(re.findall(r"\b(while|for) \(", text)) >= 60
        # a case label inside a loop body (BZ_X_MAPPING_2) is an abnormal entry of that loop: the case is a goto to
        # the label, and the label block stays in the loop
        assert re.search(r"case \d+:\s*goto LABEL_40b920;", text)
        assert re.search(r"v\d+ = 0;\s*LABEL_40b920:", text)
        # the coding-tables nest (BZ_X_CODING_1..3 enter the bodies of three nested loops): its loop regions dissolve
        # into the root, where the abnormal entries must still become gotos so that the nest structures as loops
        assert re.search(
            r"case 33:\s*goto LABEL_40b770;\s*case 34:\s*goto LABEL_40b268;\s*case 35:[^}]*?goto LABEL_40b1eb;", text
        )
        assert not re.search(r"goto LABEL_40b(2ec|255|2fb);", text)

    def test_bzip2_o0_decompress_structures_completely(self):
        text, nblocks, missing = self._decompile_bzip2_decompress("decbench_bzip2_O0")
        assert nblocks > 500
        assert len(missing) <= 35, [hex(b.addr) for b in missing]
        assert text.count("case ") >= 40
        assert len(re.findall(r"\b(while|for) \(", text)) >= 60

    def test_bzip2_o0_unrle_fast_loop_exit_is_the_only_entry_of_its_target(self):
        # unRLE_obuf_to_output_FAST: an inner while(1) loop with two exits, "goto return_notr" from the loop head
        # (return_notr is shared with two other exits of the enclosing loop) and "break" to the code that follows
        # the loop, whose only entry is that break. Cyclic refinement used to take the head's exit as the loop
        # successor and turn the break into a goto, orphaning its target in the enclosing region; the region then
        # bailed, dissolved, and the function lost the inner loop and everything behind it (59 of 91 blocks). The
        # sole-entry target must become the loop successor instead.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "decbench_bzip2_O0")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x407AAD, run_ccc=False)
        func = cfg.functions.function(name="unRLE_obuf_to_output_FAST")
        assert func is not None and func.addr == 0x407AAD

        dec = proj.analyses.Decompiler(func, cfg=proj.kb.cfgs["CFGFast"])
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert not dec.structuring_failures

        assert len(list(func.blocks)) == 91
        missing = _missing_blocks(dec, func)
        assert not missing, [hex(b.addr) for b in missing]

        text = dec.codegen.text
        # the inner loop keeps its break; the exits to return_notr are gotos, and so is the jump past the
        # run-finishing code into the middle of the loop body (IDA emits that one as a goto as well)
        assert text.count("while (1)") >= 3
        assert "break;" in text
        assert text.count("goto ") <= 5

    def test_rust_fmt_loop_exits_into_a_shared_tail(self):
        # Several loops of this function exit to one shared block, 0x51e96d, and refining each loop turns its exits
        # there into gotos. When the last loop is refined, its two exits are the block's only entries left, so they
        # must not both become gotos: the block would have no way in and structuring of the function would fail.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "fmt_rust")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x51E260, run_ccc=False)
        func = cfg.functions[0x51E260]

        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert not dec.structuring_failures

        # The blocks that remain uncovered are the jump-table dispatch and `test rax, rax; je` checks.
        missing = {b.addr for b in _missing_blocks(dec, func)}
        assert 0x51E96D not in missing

    def test_bzip2_o2_handle_compress_nested_loop_heads(self):
        # handle_compress is a while(1) whose body jump-threads "s->state = 1" straight into the state-1 branch, so
        # the region has a second loop head in the middle of the outer loop. cyclic refinement of that inner head
        # used every node reachable from it as the loop body, which took the outer head's entry edge for a continue
        # edge and virtualized it; the main path then dangled and the function lost its return and call blocks.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "decbench_bzip2_O2_noinline")
        proj, cfg = load_project_with_scoped_cfg(
            bin_path, 0x406600, expand_call_tree=False, run_ccc=False, window=0x200
        )
        func = proj.kb.functions.get_by_addr(0x406600)
        assert func.name.startswith("handle_compress")

        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert not dec.structuring_failures

        covered = set()
        for element in dec.codegen.map_pos_to_addr.values():
            tags = getattr(element.obj, "tags", None)
            if tags and tags.get("ins_addr") is not None:
                covered.add(tags["ins_addr"])
        # the return block and the copy_output_until_stop call block that the inner loop head starts with
        assert 0x40668D in covered
        assert 0x40662D in covered

        text = dec.codegen.text
        assert "copy_output_until_stop" in text
        assert "copy_input_until_stop" in text
        assert text.count("while (1)") >= 1
        # the goto into the jump-threaded state-2 branch plus at most two into the shared return block
        assert text.count("goto ") <= 3

    def test_binutils_ld_one_armed_if_and_fall_through_to_the_same_block(self):
        # The reloc loop at 0x6622cc divides each reloc's size by two entry sizes. When the size divides by both,
        # 0x662302 (test r13, r13; je 0x6622c0) goes on to the next reloc. Structuring turned 0x662302 into a
        # one-armed if whose arm ends in a goto to 0x6622c0 while the path around the arm reached 0x6622c0 through
        # an edge. Last-resort refinement removed that edge without a goto, because the jump it found was the one in
        # the arm, so the path ran into the "more than one size" check below it, and the output merged the two
        # tests into `if (!(size % field_4) && v25)`.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "binutils_ld_bfd_O2")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x661D60, expand_call_tree=False, run_ccc=False)
        func = cfg.functions[0x661D60]

        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert not dec.structuring_failures

        text = dec.codegen.text
        lines = text.splitlines()
        # both reloc loops test `size % entry_size == 0` on its own, and when it holds the path must not run into the
        # code after the if: the if has an else, or its arm ends in a jump
        size_tests = [i for i, line in enumerate(lines) if re.match(r"^\s*if \(!\(\S+ % \S+\)\)$", line)]
        assert len(size_tests) >= 2
        assert not re.search(r"if \(!\(\S+ % \S+\) && ", text)
        for i in size_tests:
            indent = lines[i][: len(lines[i]) - len(lines[i].lstrip())]
            assert lines[i + 1] == indent + "{"
            end = lines.index(indent + "}", i + 2)
            jumps = tuple(indent + "    " + kw for kw in ("goto ", "continue;", "break;", "return"))
            assert lines[end + 1].strip().startswith("else") or lines[end - 1].startswith(jumps)

    def test_bash_rl_unbind_function_in_map_moves_to_the_next_entry(self):
        # rl_unbind_function_in_map walks a keymap. For an entry of type 0 (a function) it clears the entry when the
        # function matches; either way it moves to the next entry (0x4d705b: je 0x4d70a0, falling through to
        # 0x4d705d: add rbx, 0x10). Structuring made the match test a one-armed if whose arm ends in a goto to
        # 0x4d705d, and removed the fall-through edge to the same block without a goto, so a function that does not
        # match went back to the loop head without moving on: an infinite loop the machine code does not have.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "decbench_bash_O2_noinline")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x4D7030, expand_call_tree=False, run_ccc=False)
        func = cfg.functions[0x4D7030]
        assert func.name == "rl_unbind_function_in_map"

        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert not dec.structuring_failures

        lines = dec.codegen.text.splitlines()
        # the branch for entries of type 0 must move on to the next entry on every path: it advances the cursor itself
        # or ends in a jump
        type0_test = re.compile(r"^\s*if \(!\*\(\(char \*\)(\w+) - 8\)\)$")
        type0 = [i for i, line in enumerate(lines) if type0_test.match(line)]
        assert len(type0) == 1
        i = type0[0]
        m = type0_test.match(lines[i])
        assert m is not None
        cursor = m.group(1)
        indent = lines[i][: len(lines[i]) - len(lines[i].lstrip())]
        assert lines[i + 1] == indent + "{"
        end = lines.index(indent + "}", i + 2)
        body = lines[i + 2 : end]
        jumps = tuple(indent + "    " + kw for kw in ("goto ", "continue;", "break;", "return"))
        assert indent + f"    {cursor} += 2;" in body or body[-1].startswith(jumps)

    def test_tr_get_spec_stats_char_class_adds_to_the_length(self):
        # get_spec_stats adds the length of each list item to the set's total, then checks it for overflow. For a
        # character class it counts the members and goes on to that sum on both paths: 0x4011c6 je 0x401153 for upper
        # and lower case, and 0x4011d1 jmp 0x401153 after setting has_restricted_char_class for the others.
        # Structuring made the second path a one-armed if ending in a goto to the sum and removed the first path's
        # edge without a goto, so `break;` skipped the sum. For a range, one arm ends in __assert_fail, which does not
        # return, and must not get a goto of its own.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "tr.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model, recover_variables=True)
        func = proj.kb.functions["get_spec_stats"]

        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert not dec.structuring_failures

        lines = dec.codegen.text.splitlines()
        calls = [i for i, line in enumerate(lines) if "is_char_class_member(" in line]
        assert len(calls) == 1
        start = max(i for i in range(calls[0]) if re.match(r"^\s*case \d+:$", lines[i]))
        indent = lines[start][: len(lines[start]) - len(lines[start].lstrip())]
        next_case = (indent + "case ", indent + "default:")
        end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith(next_case))
        jumps = tuple(indent + "    " + kw for kw in ("goto ", "continue;", "return"))
        assert lines[end - 1].startswith(jumps)

        # no goto right after the same goto
        repeated = [i for i, line in enumerate(lines) if line.strip().startswith("goto ") and line == lines[i - 1]]
        assert not repeated

    def test_tr_get_spec_stats_sum_goes_on_to_the_next_item(self):
        # After adding an item's length to the total and checking it for overflow (0x401153), get_spec_stats goes on
        # to the next list item at 0x401169 (mov rbp, [rbp+8]), the latch of the do-while loop over the list. Cyclic
        # refinement takes the edge 0x401153 -> 0x401169 for a continue edge, but 0x401153 falls through to the latch
        # and has no jump left to rewrite. The edge used to be removed with nothing in its place, so the sum in case 4
        # ran into `default:`, which aborts.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "tr.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model, recover_variables=True)
        func = proj.kb.functions["get_spec_stats"]

        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert not dec.structuring_failures

        lines = dec.codegen.text.splitlines()
        errors = [i for i, line in enumerate(lines) if '"too many characters in set"' in line]
        assert len(errors) == 1
        # the overflow check is a one-armed if around the error; the path past it leaves the switch on the list item
        check = max(i for i in range(errors[0]) if lines[i].lstrip().startswith("if ("))
        indent = lines[check][: len(lines[check]) - len(lines[check].lstrip())]
        assert lines[check + 1] == indent + "{"
        close = lines.index(indent + "}", check + 2)
        assert any(lines[i].lstrip().startswith("switch (") for i in range(check))
        after = lines[close + 1]
        assert after in (indent + "break;", indent + "continue;") or after.startswith(indent + "goto ")
        if after == indent + "continue;":
            # a continue goes straight to the loop condition, so the step to the next item must be in the condition
            end = next(i for i in range(close, len(lines)) if lines[i].lstrip().startswith("} while ("))
            assert lines[end - 1].strip() == "}"

    def _decompile_with_calling_conventions(
        self, bin_path: str, func: int | str, structures_completely: bool = True
    ) -> str:
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model, recover_variables=True)
        dec = proj.analyses.Decompiler(proj.kb.functions[func], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        if structures_completely:
            assert not dec.structuring_failures
        return dec.codegen.text

    def _decompile_zlib_minigzip(self, func_addr: int) -> str:
        bin_path = os.path.join(test_location, "x86_64", "decbench", "zlib_minigzip_O0_stripped")
        return self._decompile_with_calling_conventions(bin_path, func_addr)

    def test_zlib_inflate_flags_goes_on_to_the_time_field(self):
        # In inflate, the FLAGS state ends by setting the mode to 16182 (TIME) and jumping to 0x40ba7a, the head of
        # TIME's NEEDBITS(32) loop. Structuring that loop dropped its head block together with the block's label, so no
        # node had the address 0x40ba7a any more, GotoSimplifier deleted the goto as useless, and FLAGS ran into the
        # code of case 16193 (STORED) instead.
        text = self._decompile_zlib_minigzip(0x40B568)
        lines = text.splitlines()
        stores = [i for i, line in enumerate(lines) if line.strip().endswith(" = 16182;")]
        assert len(stores) == 1
        assert lines[stores[0] + 1].strip() == "goto LABEL_40ba7a;"
        assert sum(1 for line in lines if line.strip() == "LABEL_40ba7a:") == 1

    def test_zlib_minigzip_write_loop_head_keeps_its_label(self):
        # Paths of the loop at 0x4042ba go to 0x404390, the head of the loop that writes out the buffer. When they
        # become gotos, they need the label of that head, which structuring the write loop used to drop; the goto was
        # then printed with a label that the function does not define.
        text = self._decompile_zlib_minigzip(0x404176)
        targets = set(re.findall(r"goto (LABEL_\w+);", text))
        labels = set(re.findall(r"^\s*(LABEL_\w+):", text, re.MULTILINE))
        assert targets <= labels, targets - labels

    def test_tac_parse_bracket_element_skips_every_weof_entry(self):
        # The inlined re_string_char_size_at counts the WEOF entries after a multibyte character:
        # `for (byte_idx = 1; idx + byte_idx < valid_len; ++byte_idx) if (wcs[idx + byte_idx] != WEOF) break;`, with
        # the increment at 0x40f806 (`add rdi,1`). The loop head's phi was the only other use of the incremented value,
        # and the structurer dropped that phi with the head block, so expression folding moved the increment into the
        # exit test (`if (v4 == v6 + 1)`) and the loop never advanced.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "tac")
        lines = self._decompile_with_calling_conventions(bin_path, "parse_bracket_element").splitlines()
        loops = [
            i for i, line in enumerate(lines) if re.search(r"^\s*while \(.*\[(\w+) \+ \w+\] == 0xffffffff\)$", line)
        ]
        assert len(loops) == 2
        for i in loops:
            m = re.search(r"\[(\w+) \+ \w+\] == 0xffffffff\)$", lines[i])
            assert m is not None
            counter = m.group(1)
            body = _brace_block_after(lines, i)
            # the counter must go up inside the loop; assigning it the bound on the way out does not count
            increments = (f"{counter} += 1;", f"{counter} = {counter} + 1;", f"++{counter};", f"{counter}++;")
            assert any(line.strip() in increments for line in body), (counter, body)

    def test_tac_parse_branch_postorder_walk_reads_the_right_child(self):
        # parse_branch frees a tree it gives up on with two inlined postorder() walks. Each is printed as
        # `for (v = node->right; !v; node = parent) { do { ...free node...; } while (parent->right == node); }`, and
        # the loop must load the parent's right child into v before it tests v again. When the do-while's latch is
        # moved into its condition, the load is a phi source whose phi the structurer dropped with the for loop's head
        # block; expression folding then removed the assignment and the walk never descended into a right subtree.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "tac")
        lines = self._decompile_with_calling_conventions(bin_path, "parse_branch").splitlines()
        walks = [i for i, line in enumerate(lines) if re.match(r"\s*for \((\w+) = [^;]+; !\1; ", line)]
        assert walks
        for i in walks:
            m = re.match(r"\s*for \((\w+) = ", lines[i])
            assert m is not None
            var = m.group(1)
            body = _brace_block_after(lines, i)
            assert any(re.search(rf"(^\s*|\(){var} = ", line) for line in body), (var, body)

    def test_fmt_continue_only_where_a_path_reaches_it(self):
        # In fmt's main loop, the case that ends at 0x403a60 is an if/else whose arms leave through a goto and a
        # break. Cyclic refinement ended that case with an explicit continue for its edge to the loop head, which no
        # path could reach once both arms had jumped away.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "fmt")
        # one region of this function fails to structure, on master as well
        lines = self._decompile_with_calling_conventions(bin_path, 0x403790, structures_completely=False).splitlines()
        assert any(line.strip() == "LABEL_403a60:" for line in lines)
        dead = _statements_after_if_else_that_always_jumps(lines)
        assert not dead, [lines[i - 3 : i + 1] for i in dead]

    def test_tar_build_wcs_upper_buffer_first_loop_returns(self):
        # gnulib's build_wcs_upper_buffer has two loops. Both ways out of the first one (its test at 0x44ffdf, and the
        # break when mbrtowc returns -2) reach 0x44ffe8, which stores the byte index in valid_len and valid_raw_len
        # and returns. The only way from the first loop into the second, whose head is 0x44fd52, is a goto into the
        # second loop's body (`goto offsets_needed`, 0x44fda9). Once that goto was made, the region overlay still
        # connected the first loop to the second loop's head, and last-resort refinement turned that edge into a goto
        # to the head at the end of the first loop, which sent both exits into the second loop.
        bin_path = os.path.join(test_location, "x86_64", "decbench_tar_O2_noinline_stripped")
        lines = self._decompile_with_calling_conventions(bin_path, 0x44FD00).splitlines()
        goto = next(i for i, line in enumerate(lines) if line.strip() == "goto LABEL_44fda9;")
        # the first loop is the do-while whose body holds that goto
        end = next(
            i
            for i in range(goto, len(lines))
            if lines[i].lstrip().startswith("} while (") and _brace_block_open(lines, i) < goto
        )
        after = [line.strip() for line in lines[end + 1 :] if line.strip() != "}"][:3]
        m = re.fullmatch(r"(\w+)->field_30 = (\w+);", after[0])
        assert m is not None, after
        assert after[1:] == [f"{m.group(1)}->field_38 = {m.group(2)};", "return 0;"], after

    def test_cat_main_keeps_the_code_after_option_parsing(self):
        # in cat's main, the region at 0x4014ff reaches the loop after it (head 0x4015a0, the loop over the input
        # files) only through three edges into the loop's body, to 0x401586, 0x4016ab and 0x4016c2, and all three
        # become gotos. Nothing else in the enclosing region enters that loop, so the region overlay must still connect
        # the region to it: without that edge the loop has no predecessor, main fails to structure, and the code after
        # option parsing is lost.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "cat.o")
        text = self._decompile_with_calling_conventions(bin_path, 0x401320)
        assert "simple_cat(" in text
        assert "copy_cat()" in text

    def test_redis_rewrite_sorted_set_object_cases_do_not_fall_through(self):
        # rewriteSortedSetObject switches on the sorted set's encoding, with one case for listpacks (176) and one for
        # skiplists (112). Both reach 0x73ba32 (return 1) when they finish. That block is inside the switch's region,
        # but it is neither a case entry nor the block the switch was structured to fall out to, so no jump was added
        # at the end of either case: the listpack case ran on into the skiplist case, and the skiplist case ran on
        # into the default case's panic.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "redis_server_O2")
        proj = angr.Project(bin_path, auto_load_libs=False)
        func_addr = 0x73B8C0
        # a CFG over this function alone shows the defect in a few seconds
        cfg = proj.analyses.CFGFast(
            normalize=True, regions=[(func_addr, func_addr + 0x500)], function_starts=[func_addr]
        )
        proj.analyses.CompleteCallingConventions(analyze_callsites=True)
        dec = proj.analyses.Decompiler(proj.kb.functions[func_addr], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert not dec.structuring_failures
        lines = dec.codegen.text.splitlines()
        case112 = next(i for i, line in enumerate(lines) if line.strip() == "case 112:")
        indent = lines[case112][: len(lines[case112]) - len(lines[case112].lstrip())]
        default = next(i for i in range(case112, len(lines)) if lines[i] == indent + "default:")
        assert lines[case112 - 1].strip() == "break;", lines[case112 - 4 : case112 + 1]
        assert lines[default - 1].strip() == "break;", lines[default - 4 : default + 1]

    def test_dir_strftime_empty_field_goes_on_to_the_next_character(self):
        # in dir's strftime core (0x411700), the case before `case 80:` ends in an if whose arm for n == 0 goes on to
        # 0x4117e8, the next character of the format. Like 0x73ba32 in the redis test above, that block is inside the
        # switch's region but is neither a case entry nor the switch's successor, so the n == 0 path ran into the code of
        # `case 80:`.
        bin_path = os.path.join(test_location, "x86_64", "decbench_coreutils_dir_O2_noinline_stripped")
        lines = [line.strip() for line in self._decompile_with_calling_conventions(bin_path, 0x411700).splitlines()]
        case80 = lines.index("case 80:")
        assert lines[case80 - 1] == "goto LABEL_4117e8;", lines[case80 - 4 : case80 + 1]

    def test_numfmt_main_adds_no_jump_after_an_error_that_does_not_return(self):
        # in numfmt's main, the --field case (136) calls error(1, ...) at 0x404976 when fields were already given, and
        # otherwise goes back to the getopt loop. error() returns only for a zero status, and the CFG has no return
        # from that call. The case's only successor is the loop head, so the rule in the test above, which ends such a
        # case with a jump to its only successor, must not count the error path as falling off the case's end:
        # it did, and the case ended with a second continue after the first.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "numfmt.o")
        lines = [line.strip() for line in self._decompile_with_calling_conventions(bin_path, 0x404570).splitlines()]
        assert "case 136:" in lines
        doubled = [i for i in range(1, len(lines)) if lines[i - 1] == lines[i] == "continue;"]
        assert not doubled, [lines[i - 4 : i + 1] for i in doubled]

    def test_df_main_adds_no_jump_after_a_usage_that_does_not_return(self):
        # in df's main, the cases for -P (80), -T (84) and -i (105) set their flag and go back to the getopt loop at
        # 0x403ae8, or, when header_mode is 4 (--output was given), report the conflict with error() and call usage(1)
        # at 0x4040c4, which does not return. 0x403ae8 lies outside the region the switch is structured in, so each
        # case is made to end with a jump to it, and that jump must only be added when a path can go on past the case's
        # end: the usage path cannot, and counting it put a second, unreachable break after each of the three cases.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "df.o")
        lines = [line.strip() for line in self._decompile_with_calling_conventions(bin_path, 0x403A00).splitlines()]
        for case in ("case 80:", "case 84:", "case 105:"):
            assert case in lines
        doubled = [i for i in range(1, len(lines)) if lines[i - 1] == lines[i] and lines[i] in ("break;", "continue;")]
        assert not doubled, [lines[i - 4 : i + 1] for i in doubled]

    def test_binutils_ld_relocate_section_break_out_of_an_inner_switch_ends_the_case(self):
        # in elf_x86_64_relocate_section (0x5bb7d0), one case of the switch whose default is at 0x5bbab0 ends in a
        # switch of its own. Every break out of that inner switch goes to 0x5bc05e, the reloc loop's advance (0x5be022,
        # 0x5be893, 0x5bede3, 0x5bcc6f: jmp 0x5bc05e), which is the outer case's only successor; the inner switch's
        # other cases end in gotos or in calls that do not return. The rule in the numfmt test above must count those
        # breaks as going on past the case, or the case runs on into the outer default.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "binutils_ld_bfd_O2")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x5BB7D0, window=0x4000, run_ccc=False)
        dec = proj.analyses.Decompiler(cfg.functions[0x5BB7D0], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert not dec.structuring_failures
        lines = dec.codegen.text.splitlines()
        label = next(i for i, line in enumerate(lines) if line.strip() == "LABEL_5bbab0:")
        assert lines[label - 1].strip() == "default:", lines[label - 4 : label + 1]
        assert lines[label - 2].strip() == "break;", lines[label - 5 : label + 1]


if __name__ == "__main__":
    unittest.main()
