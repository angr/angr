"""
A memo of the VM graph exploration that the passes of the symbolizer loop share.

Each `symbolify_exprs` pass runs CFGVMDeobfuscation again from the same start state.
Only the symbolization stores that are applied at merge points change between passes.
We replay the recorded result of a job when the result of its parent was replayed and the live symbolization stores
are equal.

The key of a job is its path from the start job.
Each record keeps the SimSuccessors of a job with pristine copies of the states.
"""

from __future__ import annotations

import copy
import logging
import os
from collections import defaultdict

from angr.engines.successors import SimSuccessors

l = logging.getLogger(name=__name__)

_LISTS = ("successors", "flat_successors", "unsat_successors", "unconstrained_successors", "all_successors")


def live_symbolizations(entries):
    """
    Return the canonical form of a list of symbolization stores, which is given in application order.
    Each symbolization store is a tuple `(kind, page, offset, size)`.
    We only keep the stores that still own at least one byte after all later stores of the same kind.
    """
    covered = defaultdict(set)
    live = []
    for kind, page, offset, size in reversed(entries):
        base = page + offset
        span = set(range(base, base + size))
        if span - covered[kind]:
            live.append((kind, page, offset, size))
        covered[kind] |= span
    live.reverse()
    return tuple(live)


def _meminfo_bytes(field):
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith(field + ":"):
                    return int(line.split()[1]) * 1024
    except OSError:
        pass
    return None


def _self_rss_bytes():
    try:
        with open("/proc/self/statm") as f:
            return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        return None


def _isolated_copy(state):
    """
    Copy a state together with the containers in `state.globals`.
    `SimState.copy` shares these containers between copies, and `_pre_job_handling` appends to them in place.
    We only copy one level of containers.
    """
    c = state.copy()
    for k, v in list(c.globals.items()):
        if isinstance(v, (list, dict, set)):
            c.globals[k] = copy.copy(v)
    return c


class MemoRecord:
    __slots__ = (
        "addr",
        "artifacts",
        "block_id",
        "description",
        "engine",
        "entry_block_id",
        "exception_info",
        "hook",
        "irsb_clone",
        "jumpkind",
        "membership",
        "no_successors",
        "processed",
        "sort",
        "states",
        "swapped_state",
        "symbolizations",
    )

    def __init__(self):
        self.entry_block_id = None
        self.block_id = None
        self.jumpkind = None
        self.hook = None
        self.symbolizations = ()
        self.states = []
        self.membership = []
        self.addr = None
        self.sort = None
        self.engine = None
        self.processed = False
        self.description = None
        self.artifacts = {}
        self.exception_info = None
        self.swapped_state = None
        # The IRSB clone that belongs to the CFGENode created from this record. The node of the next pass
        # reuses this clone.
        self.irsb_clone = None
        # `_get_simsuccessors` returned None because of an AngrError
        self.no_successors = False


class PassStats:
    __slots__ = (
        "capped",
        "final",
        "hits",
        "jobs",
        "new",
        "over_budget",
        "parent_misses",
        "records",
        "symb_misses",
        "unrecorded",
    )

    def __init__(self):
        self.jobs = 0
        self.hits = 0
        self.symb_misses = 0  # a record exists and the parent was replayed, but the inputs changed
        self.parent_misses = 0  # a record exists, but the parent was executed again
        self.new = 0  # no record for this job id
        self.records = 0
        self.unrecorded = 0  # executed but not recorded because the memory floor of the machine was reached
        self.over_budget = 0  # executed but not recorded because the memory budget of this process was reached
        self.capped = 0  # executed but not recorded because the record cap was reached
        self.final = 0  # executed but not recorded because no later pass replays the record

    @property
    def misses(self):
        return self.symb_misses + self.parent_misses + self.new

    def __repr__(self):
        return (
            f"jobs={self.jobs} hits={self.hits} re-executed: changed-inputs={self.symb_misses} "
            f"parent-changed={self.parent_misses} new={self.new}; records kept={self.records}"
            f" not recorded: cap={self.capped} budget={self.over_budget} memory floor={self.unrecorded}"
            f" final pass={self.final}"
        )


class ExplorationMemo:
    """
    The records of an exploration memo hold the successor states of one pass.

    Three limits bound the records.
    - `max_records` is the maximum number of records that exist at any time.
    - `max_growth` is the memory budget of this process. We stop recording for the rest of a pass once the RSS
      of this process has grown by this much since the memo was created.
    - `min_available` is a floor of MemAvailable for the whole machine. We stop recording once MemAvailable
      drops below this floor, and we release all records when a pass ends below this floor.
    """

    ROOT = 0
    _CHECK_EVERY = 256
    # a record takes about 250 KB on libpng-themida and about 410 KB on libpng-vmp
    DEFAULT_MAX_RECORDS = 30000
    DEFAULT_MAX_GROWTH = 16 << 30
    # the memory floor is the minimum of 32 GiB and a quarter of MemTotal
    FLOOR_CAP = 32 << 30
    FLOOR_FRACTION = 0.25

    def __init__(self, min_available=None, max_records=None, max_growth=None):
        self._key_ids = {}
        self._records = {}
        self._visited = set()
        self.stats = None
        self.history = []
        if min_available is None:
            min_available = self.default_floor(_meminfo_bytes("MemTotal"))
        self.min_available = min_available
        self.max_records = self.DEFAULT_MAX_RECORDS if max_records is None else max_records
        self.max_growth = self.DEFAULT_MAX_GROWTH if max_growth is None else max_growth
        self._read_rss = _self_rss_bytes
        self._read_available = lambda: _meminfo_bytes("MemAvailable")
        self._rss_base = self._read_rss() if self.max_growth else None
        # The reason why recording stopped in this pass. The value is None, "budget" for the growth of this
        # process, or "floor" for the memory floor of the machine.
        self._saturated = None
        self._since_check = 0
        # `recording` is False during a pass that no later pass replays
        self.recording = True

    # policy

    @classmethod
    def default_floor(cls, mem_total):
        return min(cls.FLOOR_CAP, int(mem_total * cls.FLOOR_FRACTION)) if mem_total else 0

    @staticmethod
    def wanted(max_iterations, single_replay=False):
        """
        Check whether a symbolizer loop of at most `max_iterations` passes should have a memo.
        A loop with a single pass never needs a memo.
        A loop with two passes only gets a memo when `single_replay` is set.
        """
        if max_iterations is None:
            return True
        return max_iterations > 2 or (max_iterations == 2 and single_replay)

    @staticmethod
    def records_in_pass(pass_index, max_iterations):
        """A pass only records when a later pass can replay the records."""
        return max_iterations is None or pass_index + 1 < max_iterations

    # job identity

    def child_id(self, parent_id, index):
        key = (parent_id, index)
        job_id = self._key_ids.get(key)
        if job_id is None:
            job_id = len(self._key_ids) + 1
            self._key_ids[key] = job_id
        return job_id

    # pass bookkeeping

    def begin_pass(self):
        self._visited = set()
        self.stats = PassStats()
        self._saturated = None
        self._since_check = self._CHECK_EVERY

    def end_pass(self):
        stale = [k for k in self._records if k not in self._visited]
        for k in stale:
            del self._records[k]
        available = self._read_available() if self.min_available else None
        if self._saturated == "floor" or (available is not None and available < self.min_available):
            # we release all records to leave memory for the symbolizer pass that follows
            l.warning(
                "exploration memo: below the memory floor at the end of the pass, dropping %d records",
                len(self._records),
            )
            self._records.clear()
        self.stats.records = len(self._records)
        self.history.append(self.stats)
        l.info("exploration memo: %r", self.stats)
        return self.stats

    def irsb_clone_ids(self):
        """
        Return the ids of the IRSBs that records give to the nodes of the next pass.
        Nothing else may own or edit these IRSBs.
        """
        return {id(r.irsb_clone) for r in self._records.values() if r.irsb_clone is not None}

    def pass_unchanged(self):
        """Check whether every job of the last pass replayed its recorded result."""
        return self.stats is not None and self.stats.misses == 0

    def clear(self):
        self._records.clear()
        self._key_ids.clear()
        self._visited.clear()

    # lookup / record

    def lookup(self, job_id, parent_hit, entry_block_id, block_id, jumpkind, hook, symbolizations):
        """
        Return the record to replay. Return None and count the miss when there is no record to replay.
        """
        self.stats.jobs += 1
        self._visited.add(job_id)
        # no pass replays a record after the last pass, so we release the record at lookup
        record = self._records.get(job_id) if self.recording else self._records.pop(job_id, None)
        if record is None:
            self.stats.new += 1
            return None
        if not parent_hit:
            self.stats.parent_misses += 1
            return None
        if (
            record.entry_block_id != entry_block_id
            or record.block_id != block_id
            or record.jumpkind != jumpkind
            or record.hook is not hook
            or record.symbolizations != symbolizations
        ):
            self.stats.symb_misses += 1
            return None
        self.stats.hits += 1
        return record

    def _memory_low(self):
        if self._saturated is not None:
            return True
        if not (self.min_available or self.max_growth):
            return False
        self._since_check += 1
        if self._since_check < self._CHECK_EVERY:
            return False
        self._since_check = 0
        if self.max_growth and self._rss_base is not None:
            rss = self._read_rss()
            if rss is not None and rss - self._rss_base >= self.max_growth:
                l.warning(
                    "exploration memo: RSS grew by %.1f GB (budget %.1f GB), not recording the rest of this pass",
                    (rss - self._rss_base) / 2**30,
                    self.max_growth / 2**30,
                )
                self._saturated = "budget"
                return True
        if self.min_available:
            available = self._read_available()
            if available is not None and available < self.min_available:
                l.warning(
                    "exploration memo: MemAvailable %.1f GB below %.1f GB, not recording the rest of this pass",
                    available / 2**30,
                    self.min_available / 2**30,
                )
                self._saturated = "floor"
                return True
        return False

    def record(
        self,
        job_id,
        entry_block_id,
        block_id,
        jumpkind,
        hook,
        symbolizations,
        sim_successors,
        exception_info,
        swapped_state,
    ):
        """Store the result of a job. Return the record, or None when a limit or the pass policy stopped recording."""
        if not self.recording:
            self._records.pop(job_id, None)
            self.stats.final += 1
            return None
        if job_id not in self._records and len(self._records) >= self.max_records:
            self.stats.capped += 1
            return None
        if self._memory_low():
            # the job was executed again, so we remove the stale record from an earlier pass
            self._records.pop(job_id, None)
            if self._saturated == "budget":
                self.stats.over_budget += 1
            else:
                self.stats.unrecorded += 1
            return None
        rec = MemoRecord()
        rec.entry_block_id = entry_block_id
        rec.block_id = block_id
        rec.jumpkind = jumpkind
        rec.hook = hook
        rec.symbolizations = symbolizations
        # we drop the traceback because its frames keep the states of the step alive
        rec.exception_info = None if exception_info is None else (exception_info[0], exception_info[1], None)
        rec.swapped_state = _isolated_copy(swapped_state) if swapped_state is not None else None
        self._records[job_id] = rec
        if sim_successors is None:
            rec.no_successors = True
            return rec
        rec.addr = sim_successors.addr
        rec.sort = sim_successors.sort
        rec.engine = sim_successors.engine
        rec.processed = sim_successors.processed
        rec.description = sim_successors.description
        rec.artifacts = dict(sim_successors.artifacts)
        # we keep one pristine copy of each distinct state and record the lists and positions of the state
        index_of = {}
        for name in _LISTS:
            for pos, state in enumerate(getattr(sim_successors, name)):
                idx = index_of.get(id(state))
                if idx is None:
                    idx = len(rec.states)
                    index_of[id(state)] = idx
                    rec.states.append(_isolated_copy(state))
                rec.membership.append((name, pos, idx))
        return rec

    @staticmethod
    def replay(record):
        """Rebuild the SimSuccessors from the record with fresh copies of the pristine states."""
        swapped = _isolated_copy(record.swapped_state) if record.swapped_state is not None else None
        if record.no_successors:
            return None, record.exception_info, swapped
        succ = SimSuccessors(record.addr, None)
        succ.sort = record.sort
        succ.engine = record.engine
        succ.processed = record.processed
        succ.description = record.description
        succ.artifacts = dict(record.artifacts)
        copies = [_isolated_copy(s) for s in record.states]
        lists = {name: [] for name in _LISTS}
        for name, pos, idx in record.membership:
            assert len(lists[name]) == pos
            lists[name].append(copies[idx])
        for name in _LISTS:
            setattr(succ, name, lists[name])
        return succ, record.exception_info, swapped
