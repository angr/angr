from collections.abc import Sequence
from typing import Literal

# A named type with its label and whether the type is declared with the `struct` keyword
type CppNamedType = tuple[Literal[0], str, bool]
type CppPointerType = tuple[Literal[1], CppType]
type CppReferenceType = tuple[Literal[2], CppType]
# An array type with its element type and the text of its length
type CppArrayType = tuple[Literal[3], CppType, str | None]
# A function type with its return type, parameter types, parameter names, calling convention, and variadic flag
type CppFunctionType = tuple[Literal[4], CppType, tuple[CppType, ...], tuple[str, ...] | None, str | None, bool]
type CppType = CppNamedType | CppPointerType | CppReferenceType | CppArrayType | CppFunctionType

# is_static, is_virtual, is_thunk, is_const, and the suffix of a compiler-generated clone
type CppPrototypeExtra = tuple[bool, bool, bool, bool, str | None]
# is_method, name, argument types, argument names, return type, calling convention, ctor, dtor, variadic, extra
type CppPrototype = tuple[
    bool, str, tuple[CppType, ...], tuple[str, ...], CppType | None, str | None, bool, bool, bool, CppPrototypeExtra
]
# ret_specified, prototypes, unsupported, extended
type ParsedCppDecl = tuple[bool, tuple[CppPrototype, ...] | None, bool, bool]

def parse_decl(decl: str, extended: bool = False) -> ParsedCppDecl:
    """
    Parse a C++ function declaration.

    :param decl:        A demangled function name or a function declaration.
    :param extended:    True to also parse names that only demanglers print, such as thunks and deleting destructors.
    :return:            A tuple of four values. `ret_specified` is True if the declaration states its return type,
                        or the function is a constructor or a destructor. `prototypes` is None if the declaration
                        cannot be parsed.
                        `unsupported` is True if the declaration uses a C++ construct that this parser does not
                        support. `extended` is True if the declaration only parses with the extended grammar.
    """

def parse_decls(decls: Sequence[str], extended: bool = False) -> list[ParsedCppDecl]:
    """
    Parse C++ function declarations with the GIL released.
    """
