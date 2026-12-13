from __future__ import annotations

import pickle

from angr.knowledge_base import KnowledgeBase
from angr.knowledge_plugins.custom_strings import CustomStrings


def test_string_ids():
    strings = CustomStrings(KnowledgeBase(None))
    assert strings.allocate(b"") == 0
    assert strings.allocate(b"a\x00b") == 1
    assert strings.allocate(b"") == 0
    assert strings.allocate(bytes([97, 0, 98])) == 1
    assert strings.allocate(b"\xff") == 2
    assert strings[1] == b"a\x00b"


def test_strings_copy_and_restore():
    strings = CustomStrings(KnowledgeBase(None))
    strings.allocate(b"shared")
    for other in (strings.copy(), pickle.loads(pickle.dumps(strings))):
        assert other.allocate(b"shared") == 0
        assert other.allocate(b"other") == 1
        assert other.allocate(b"shared") == 0
        assert len(strings.strings) == 1
    assert strings.allocate(b"original") == 1
    assert strings.allocate(b"other") == 2
