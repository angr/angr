# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import os
from unittest import TestCase, main

import angr
from angr.analyses.decompiler.presets import DECOMPILATION_PRESETS
from angr.sim_type import parse_signature
from tests.common import complete_calling_conventions_for

binaries_base = os.path.join(
    os.path.dirname(os.path.realpath(str(__file__))),
    "..",
    "..",
    "..",
    "binaries",
    "tests",
)


class TestStringObfFinder(TestCase):
    def test_netfilter_b64(self):
        bin_path = os.path.join(binaries_base, "x86_64", "netfilter_b64.sys")

        proj = angr.Project(bin_path, auto_load_libs=False)
        _ = proj.analyses.CFG(force_smart_scan=False, normalize=True, show_progressbar=True)

        # sadly we do not yet have function prototypes for Windows kernel
        # gotta manually specify prototypes for a few Windows kernel APIs
        proj.kb.functions["PsLookupProcessByProcessId"].prototype = parse_signature(
            "int PsLookupProcessByProcessId(uint64_t a, uint64_t b);"
        ).with_arch(proj.arch)

        # ensure we correctly recognize security_check_cookie
        assert proj.kb.functions[0x1400070B0].name == "_security_check_cookie"

        proj.analyses.CompleteCallingConventions(recover_variables=True)

        type1_deobfuscator = proj.kb.functions[0x140001A90]
        type2_deobfuscator = proj.kb.functions[0x140001A18]

        # it will update kb.obfuscations; decompiler_kwargs must reach every internal Decompiler run so the
        # finder does not add default-preset cache entries next to malware-preset ones (issue #8080)
        _ = proj.analyses.Decompiler(type1_deobfuscator, preset="malware", fail_fast=True)
        _ = proj.analyses.StringObfuscationFinder(
            functions=[type1_deobfuscator, type2_deobfuscator],
            decompiler_kwargs={"preset": "malware"},
            fail_fast=True,
        )
        malware_passes = DECOMPILATION_PRESETS["malware"].get_optimization_passes(proj.arch, proj.simos.name)
        default_passes = DECOMPILATION_PRESETS["default"].get_optimization_passes(proj.arch, proj.simos.name)
        cached_passes = [
            proj.kb.decompilations.cached[key].parameters.get("optimization_passes")
            for key in list(proj.kb.decompilations.cached)
        ]
        assert malware_passes in cached_passes
        assert default_passes not in cached_passes
        assert proj.kb.obfuscations.type1_deobfuscated_strings
        assert proj.kb.obfuscations.type2_deobfuscated_strings

        dec = proj.analyses.Decompiler(proj.kb.functions[0x140005174])
        assert dec.codegen is not None and dec.codegen.text is not None
        # print(dec.codegen.text)
        assert '"explorer.exe"' in dec.codegen.text

        dec = proj.analyses.Decompiler(proj.kb.functions[0x140003504])
        assert dec.codegen is not None and dec.codegen.text is not None
        # print(dec.codegen.text)
        assert '"AutoConfigURL"' in dec.codegen.text

        dec = proj.analyses.Decompiler(proj.kb.functions[0x140006208])
        assert dec.codegen is not None and dec.codegen.text is not None
        # print(dec.codegen.text)
        assert '" HTTP/1.1\\r\\nHost: "' in dec.codegen.text

        dec = proj.analyses.Decompiler(proj.kb.functions[0x1400035A0])
        assert dec.codegen is not None and dec.codegen.text is not None
        # print(dec.codegen.text)
        assert "\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Internet Settings" in dec.codegen.text

    def test_reserved_decompiler_kwargs_are_rejected(self):
        # func, cfg, and fail_fast are set by the finder itself, so passing them
        # through decompiler_kwargs would collide with its Decompiler calls
        bin_path = os.path.join(binaries_base, "x86_64", "netfilter_b64.sys")
        proj = angr.Project(bin_path, auto_load_libs=False)

        for reserved in ("func", "cfg", "fail_fast"):
            with (
                self.subTest(reserved=reserved),
                self.assertRaisesRegex(
                    TypeError, f"StringObfuscationFinder sets the Decompiler argument '{reserved}' itself"
                ),
            ):
                proj.analyses.StringObfuscationFinder(decompiler_kwargs={reserved: None})

    def test_find_obfuscated_strings_543991(self):
        bin_path = os.path.join(
            binaries_base, "x86_64", "windows", "543991ca8d1c65113dff039b85ae3f9a87f503daec30f46929fd454bc57e5a91.sys"
        )

        proj = angr.Project(bin_path, auto_load_libs=False)
        _ = proj.analyses.CFG(force_smart_scan=False, normalize=True, show_progressbar=False)

        proj.analyses.CompleteCallingConventions(recover_variables=True)
        finder = proj.analyses.StringObfuscationFinder(fail_fast=True)

        assert not finder.type1_candidates
        assert not finder.type2_candidates
        assert not finder.type3_candidates

    def test_find_obfuscated_strings_28ce9d(self):
        # - type 3 string obfuscation
        bin_path = os.path.join(
            binaries_base, "x86_64", "windows", "28ce9dfc983d8489242743635c792d3fc53a45c96316b5854301f6fa514df55e.sys"
        )

        proj = angr.Project(bin_path, auto_load_libs=False)
        _ = proj.analyses.CFG(force_smart_scan=False, normalize=True, show_progressbar=False)
        proj.analyses.CompleteCallingConventions(recover_variables=True)

        obfuscated_func = proj.kb.functions[0x140004790]
        deobfuscator_func = proj.kb.functions[0x140013718]
        _ = proj.analyses.StringObfuscationFinder(functions=[obfuscated_func, deobfuscator_func], fail_fast=True)

        dec = proj.analyses.Decompiler(obfuscated_func)
        assert dec.codegen is not None and dec.codegen.text is not None
        # print(dec.codegen.text)
        assert "socket create false\\n" in dec.codegen.text
        assert "connet false\\n" in dec.codegen.text
        assert "message Size err\\n" in dec.codegen.text

    def test_find_obfuscated_strings_dd5640(self):
        # - type 3 string obfuscation
        bin_path = os.path.join(
            binaries_base, "x86_64", "windows", "dd56403d14ffe220a645a964a19f8b488e200b84ae5a414b0c020b561ae40880.sys"
        )

        # keeping the whole CFG resident is cheaper than spilling it: this driver recovers 8160 CFG nodes while the
        # file-size-derived default cache limit only holds 1560
        proj = angr.Project(bin_path, auto_load_libs=False, cache_limits={"functions": None, "cfg_nodes": None})
        _ = proj.analyses.CFG(force_smart_scan=False, normalize=True, show_progressbar=False)
        # the CFG must stay whole-binary (the finder looks for the deobfuscator's call sites anywhere), but prototype
        # recovery only has to cover what the two analysed functions reach: 119 of 870 functions
        complete_calling_conventions_for(proj, [0x1400017E8, 0x140027384], recover_variables=True)

        obfuscated_func = proj.kb.functions[0x1400017E8]
        deobfuscator_func = proj.kb.functions[0x140027384]
        _ = proj.analyses.StringObfuscationFinder(functions=[deobfuscator_func, obfuscated_func], fail_fast=True)

        dec = proj.analyses.Decompiler(obfuscated_func, options=[("display_notes", True)])
        assert dec.codegen is not None and dec.codegen.text is not None
        # print(dec.codegen.text)
        assert "IsWhitelist->RvStrJson=%s\\\\n" in dec.codegen.text
        assert "0xda" not in dec.codegen.text and "218" not in dec.codegen.text


if __name__ == "__main__":
    main()
