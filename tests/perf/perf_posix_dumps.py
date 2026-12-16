"""Read simulated stdout after each write, as in an exploration predicate.

    git log -n 2048 --format=%H | cut -c1-12 | python -m tests.perf.perf_posix_dumps

Feed identical input to both versions. The timer includes writes and verification.
"""

from __future__ import annotations

import sys
from time import perf_counter

import angr


def replay_output(transcript: bytes):
    state = angr.load_shellcode(b"\x90", arch="AMD64").factory.blank_state()
    fd = state.posix.get_fd(1)
    assert fd is not None
    lines = transcript.splitlines(keepends=True)
    start = perf_counter()
    previous = b""
    for line in lines:
        fd.write_data(line)
        output = state.posix.dumps(1)
        assert isinstance(output, bytes)
        assert len(output) == len(previous) + len(line)
        assert output.startswith(previous) and output.endswith(line)
        previous = output
    assert previous == transcript
    print(f"Wrote and verified {len(lines):,} successive stdout snapshots in {perf_counter() - start:.6f} s")


if __name__ == "__main__":
    replay_output(sys.stdin.buffer.read())
