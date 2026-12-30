#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import os
import re
import unittest

from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


def _decompile(binary: str, func_addr: int) -> str:
    bin_path = os.path.join(test_location, "x86_64", "decompiler", binary)
    proj, cfg = load_project_with_scoped_cfg(
        bin_path, func_addr, include_plt=True, project_kwargs={"auto_load_libs": False}
    )
    dec = proj.analyses.Decompiler(proj.kb.functions[func_addr], cfg=cfg.model)
    assert dec.codegen is not None and dec.codegen.text is not None
    print_decompilation_result(dec)
    return dec.codegen.text


class TestPhoenixLoopExitGoto(unittest.TestCase):
    """
    Cyclic refinement turns a loop exit that does not go to the loop successor into a goto. The exit must keep its
    jump even when the code it leaves from falls through to the target.
    """

    def test_gnutls_cli_reauth_loop_leaves_on_nonnegative_result(self):
        # do { ret = gnutls_reauth(session, 0); } while (ret < 0 && !gnutls_error_is_fatal(ret)); a positive ret
        # leaves the loop (0x40d4c4) for the "Re-auth failed" report. that exit used to be dropped, so the loop
        # called gnutls_error_is_fatal() and retried instead.
        text = _decompile("decbench_gnutls_cli_O2_noinline", 0x40D470)
        m = re.search(r"gnutls_reauth\(.*?gnutls_error_is_fatal\(", text, re.DOTALL)
        assert m is not None
        assert re.search(r"\b(goto|break)\b", m.group(0))

    def test_bzip2_unrle_copy_loop_keeps_exit_to_crc_update(self):
        # the copy loop's normal exit (0x406280 `je 0x406530`) goes on at 0x406530, which writes the byte and updates
        # the crc. jumps that already name their target stay as they are, so both gotos to 0x406530 remain and the
        # loop does not fall through to 0x406167 instead.
        text = _decompile("decbench_bzip2_O2_noinline", 0x405F80)
        assert len(re.findall(r"goto LABEL_406530;", text)) == 2

    def test_dd_skip_no_second_goto_to_loop_exit(self):
        # the loop exit 0x402eee -> 0x402f41 follows `if (!a0) { ...; quit(); }`. quit() does not return, and the
        # other branch already ends in a jump to 0x402f41, so the source stays as it is and no second goto is added.
        text = _decompile("dd.o", 0x402CD0)
        assert re.search(r"goto (\w+);\s*goto \1;", text) is None


if __name__ == "__main__":
    unittest.main()
