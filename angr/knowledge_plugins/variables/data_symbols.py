from __future__ import annotations

from dataclasses import dataclass
from weakref import WeakKeyDictionary

from cle import Backend, SymbolType


@dataclass(frozen=True, eq=False)
class DataSymbolTable:
    """
    The data-object symbols of a binary object.

    :ivar symbol_count: The number of all symbols of the binary object when this table was built.
    :ivar mapped_base:  The base address of the binary object when this table was built.
    :ivar symbols:      The rebased address, the size and the name of each data-object symbol, in the order of the
                        symbols of the binary object.
    """

    symbol_count: int
    mapped_base: int
    symbols: tuple[tuple[int, int, str], ...]


# A data-object symbol table must not reference its binary object, or the binary object will never be freed.
_TABLES: WeakKeyDictionary[Backend, DataSymbolTable] = WeakKeyDictionary()


def data_symbol_table(obj: Backend) -> DataSymbolTable:
    """
    Get the data-object symbols of a binary object. We only rebuild the table when the number of symbols or the base
    address of the binary object changes, so replacing a symbol or updating a symbol in place goes unnoticed.
    """
    table = _TABLES.get(obj)
    if table is None or table.symbol_count != len(obj.symbols) or table.mapped_base != obj.mapped_base:
        table = DataSymbolTable(
            len(obj.symbols),
            obj.mapped_base,
            tuple(
                (symbol.rebased_addr, symbol.size, symbol.name)
                for symbol in obj.symbols
                if symbol.type == SymbolType.TYPE_OBJECT
            ),
        )
        _TABLES[obj] = table
    return table
