from __future__ import annotations

from angr.claripy.errors import ClaripyError
from angr.errors import SimSolverError

# The errors that evaluating an expression with a solver raises.
# - `SimSolverError` covers unsatisfiable queries, queries with the wrong number of solutions, and the Claripy errors
#   that `SimSolver` converts.
# - `ClaripyError` covers solver interrupts, which `SimSolver` does not convert, and the errors of Claripy frontends
#   that are used without `SimSolver`.
SOLVER_EVAL_ERRORS = (SimSolverError, ClaripyError)
