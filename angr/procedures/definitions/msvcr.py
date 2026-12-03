# Microsoft Visual C/C++ Runtime
from __future__ import annotations

from angr.calling_conventions import SimCCMicrosoftAMD64
from angr.procedures.procedure_dict import SIM_PROCEDURES as P

from . import SimLibrary

libc = SimLibrary()
libc.set_library_names(
    "msvcrt.dll",
    "msvcr71.dll",
    "msvcr80.dll",
    "msvcr90.dll",
    "msvcr100.dll",
    "msvcr110.dll",
    "msvcrt20.dll",
    "msvcrt40.dll",
    "msvcr120.dll",
)
libc.add_all_from_dict(P["libc"])
libc.add_all_from_dict(P["msvcr"])  # overwrite any that are also defined in libc
libc.set_non_returning("_exit", "abort", "exit", "_invoke_watson")

libc.add_alias("_initterm", "_initterm_e")

libc.set_default_cc("AMD64", SimCCMicrosoftAMD64)


def publish_procedure_prototypes() -> None:
    """
    Set the prototype of each SimProcedure as the library prototype, so that callers of msvcrt
    functions get argument and return atoms without a signature from a header.

    The VM deobfuscator calls this function. We do not do this at import time because library
    prototypes are global to the process.
    """
    c_decls = _c_library_declarations()
    for name, procedure in libc.procedures.items():
        if procedure.prototype is not None:
            libc.set_prototype(name, _variadic_declaration(name, procedure, c_decls) or procedure.prototype)


def _c_library_declarations():
    from . import SIM_LIBRARIES  # pylint:disable=import-outside-toplevel

    libs = SIM_LIBRARIES.get("libc.so.6")
    return libs[0] if libs else None


def _variadic_declaration(name: str, procedure, c_decls):
    """
    Get the C declaration of a variadic procedure such as printf, sprintf and scanf.
    The prototype that a SimProcedure derives from `run()` only has the fixed arguments.
    """
    if c_decls is None or not procedure.ARGS_MISMATCH or not c_decls.has_prototype(name):
        return None
    decl = c_decls.get_prototype(name)
    if decl is None or not decl.variadic or len(decl.args) != len(procedure.prototype.args):
        return None
    return decl
