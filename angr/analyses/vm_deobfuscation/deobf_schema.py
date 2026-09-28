"""
Shared vocabulary for the dump format of deobfuscated graphs.

This module does not import angr, pyvex or PUSHAN, so that we can copy it into another angr tree next to
`deobf_reader`.

The format is gzipped JSON.

Node addresses are arbitrary-precision integers, because PUSHAN encodes a whole `BlockID` into an address of
90 to 160 bits. JSON numbers are doubles in most parsers, so we write every integer that could be an address
or a constant as a decimal string.

`tyenv.types` may contain the sentinel string `"tmp removed"` where a temporary was deleted.
The sentinel string is not a valid `Ity_*`, and we must keep it verbatim.
"""

FORMAT_VERSION = 1

# the writer refuses to emit anything outside these tables
STATEMENT_TAGS = frozenset(
    {
        "NoOp",
        "IMark",
        "AbiHint",
        "Put",
        "PutI",
        "WrTmp",
        "Store",
        "StoreG",
        "LoadG",
        "CAS",
        "LLSC",
        "MBE",
        "Dirty",
        "Exit",
    }
)

EXPRESSION_TAGS = frozenset(
    {
        "Binder",
        "VECRET",
        "GSPTR",
        "GetI",
        "RdTmp",
        "Get",
        "Qop",
        "Triop",
        "Binop",
        "Unop",
        "Load",
        "Const",
        "ITE",
        "CCall",
    }
)

# PUSHAN subclasses a few pyvex classes to carry a `block_id`. The format stores the tag of the base class and
# keeps `block_id` as optional metadata.
DATA_SENSITIVE_EXPR_CLASSES = ("DataSensitiveRdTmp",)
DATA_SENSITIVE_CONST_CLASSES = ("DataSensitiveU64", "DataSensitiveU32")

# the tyenv entry that PUSHAN writes in place of a deleted temporary
TMP_TYPE_SENTINEL = "tmp removed"

ADDR_ENCODING_RAW = "raw"


class DeobfFormatError(Exception):
    """Raised when a dump cannot be produced or consumed."""


class UnsupportedIRError(DeobfFormatError):
    """Raised when the writer meets an IR construct it has no encoding for."""


def enc_int(value):
    """Encode an integer of any size as a decimal string."""
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool):
        raise DeobfFormatError(f"expected an int, got {type(value).__name__}: {value!r}")
    return str(value)


def dec_int(value):
    """Decode what :func:`enc_int` produced."""
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        # we accept a plain JSON number so that hand-edited dumps still load
        return value
    if not isinstance(value, str):
        raise DeobfFormatError(f"expected a decimal string, got {type(value).__name__}: {value!r}")
    return int(value, 10)


def enc_bytes(value):
    """Encode a bytestring as hex. Return None for None."""
    if value is None:
        return None
    return value.hex()


def dec_bytes(value):
    if value is None:
        return None
    return bytes.fromhex(value)
