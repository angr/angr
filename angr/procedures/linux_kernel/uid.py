from __future__ import annotations

import angr


class getuid(angr.SimProcedure):
    def run(self):
        return self.state.posix.uid


class getgid(angr.SimProcedure):
    def run(self):
        return self.state.posix.gid


class getresgid(angr.SimProcedure):
    def run(self, rgid_addr, egid_addr, sgid_addr):
        # gid_t is 32 bits wide and stored in the target's byte order
        for addr in (rgid_addr, egid_addr, sgid_addr):
            self.state.mem[addr].uint32_t = self.state.posix.gid
        return 0


class getresuid(angr.SimProcedure):
    def run(self, ruid_addr, euid_addr, suid_addr):
        # uid_t is 32 bits wide and stored in the target's byte order
        for addr in (ruid_addr, euid_addr, suid_addr):
            self.state.mem[addr].uint32_t = self.state.posix.uid
        return 0
