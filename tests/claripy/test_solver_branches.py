from __future__ import annotations

from angr import claripy


def test_sibling_branches_and_private_models():
    x, y = (claripy.BVS(name, 8) for name in ("x", "y"))
    for make in (claripy.Solver, claripy.SolverCacheless, claripy.SolverComposite):
        parent = make()
        parent.add([x + y == 7, x <= 7])
        assert parent.satisfiable()
        branches = []
        for i in (0, 3, 1, 7, 4):
            s = parent.branch()
            s.add([x >= i, y >= 7 - i])
            assert s.satisfiable()
            failed = s.branch()
            failed.add(x != i)
            assert not failed.satisfiable()
            branches.append((s, i))
        for s, i in reversed(branches):
            assert s.batch_eval([x, y], 2) == [(i, 7 - i)]
            assert not s.satisfiable(extra_constraints=[x != i])
            assert s.satisfiable()
        assert len(parent.eval(x, 9)) == 8


def test_interleaved_branch_families():
    x, y = (claripy.BVS(name, 8) for name in ("x", "y"))
    roots = []
    for total in (15, 23):
        root = claripy.SolverCacheless()
        root.add([x < 10, x + y == total])
        assert root.satisfiable()
        roots.append(root)

    # Both families share a first assertion. Their remaining prefixes
    # disagree, even at the same depth and with the same final assumption.
    paths = []
    for root in roots:
        child = root.branch()
        child.add([x == 7, y == 8])
        paths.append(child)
    for _ in range(3):
        assert paths[0].satisfiable()
        assert not paths[1].satisfiable()
    assert paths[0].batch_eval([x, y], 1) == [(7, 8)]
    assert roots[1].satisfiable(extra_constraints=[x == 7, y == 16])
