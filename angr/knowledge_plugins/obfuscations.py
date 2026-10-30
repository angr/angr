from __future__ import annotations

from .plugin import KnowledgeBasePlugin


class Obfuscations(KnowledgeBasePlugin):
    """
    Store discovered information and artifacts about (string) obfuscation techniques in the project.
    """

    def __init__(self, kb):
        super().__init__(kb)

        self.obfuscated_strings_analyzed: bool = False
        self.type1_deobfuscated_strings: dict[int, bytes] = {}
        self.type1_string_loader_candidates: set[int] = set()
        self.type2_deobfuscated_strings: dict[int, bytes] = {}
        self.type2_string_loader_candidates: set[int] = set()
        # from the address of the call instruction to the actual string
        self.type3_deobfuscated_strings: dict[int, bytes] = {}

        self.obfuscated_apis_analyzed: bool = False
        self.type1_deobfuscated_apis: dict[int, tuple[str, str]] = {}
        self.type2_deobfuscated_apis: dict[int, str] = {}
        self.type3_deobfuscated_apis: dict[int, tuple[str, str]] = {}

        # The results of VMProtectedFunctions. The key is the address of the VM entry stub.
        self.vm_protected_functions: dict = {}

    def copy(self):
        o = Obfuscations(self._kb)
        o.obfuscated_strings_analyzed = self.obfuscated_strings_analyzed
        o.type1_deobfuscated_strings = dict(self.type1_deobfuscated_strings)
        o.type1_string_loader_candidates = self.type1_string_loader_candidates.copy()
        o.type2_deobfuscated_strings = dict(self.type2_deobfuscated_strings)
        o.type2_string_loader_candidates = self.type2_string_loader_candidates.copy()
        o.type3_deobfuscated_strings = self.type3_deobfuscated_strings.copy()

        o.obfuscated_apis_analyzed = self.obfuscated_apis_analyzed
        o.type1_deobfuscated_apis = self.type1_deobfuscated_apis.copy()
        o.type2_deobfuscated_apis = self.type2_deobfuscated_apis.copy()
        o.type3_deobfuscated_apis = self.type3_deobfuscated_apis.copy()
        o.vm_protected_functions = dict(self.vm_protected_functions)
        return o


KnowledgeBasePlugin.register_default("obfuscations", Obfuscations)
