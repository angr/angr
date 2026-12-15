Tests
=====

## Running tests

These tests require the binaries repository, clone it in the folder where angr was cloned.

```sh
git clone https://github.com/angr/binaries
```

nose2 or pytest may be used to run tests.
Each tool can be installed with `pip`:
```sh
pip install nose2
pip install pytest
```

To run the tests with nose2, from the root of the repository, run:
```sh
nose2 -s tests
```
Or if using pytest, simply run:
```sh
pytest
```

## Benchmarking CFGFast

Run this opt-in benchmark from the repository root. With no arguments it analyzes the x86-64
`libc.so.6`, `libm.so.6`, `libstdc++.so.6`, and `msvcr120.dll` fixtures from angr/binaries.
You can also pass individual fixture names or paths to other libraries.

```sh
python -m tests.perf.perf_cfgfast
python -m tests.perf.perf_cfgfast --repeat 3 libc.so.6 libm.so.6
```

Each sample uses a fresh project with `auto_load_libs=False`. The timer covers only the default
`project.analyses.CFGFast()` call. Repeated runs report the median time and check that block
ownership, edges, and function addresses are stable. Compare the printed SHA-256 fingerprints
when benchmarking the same binaries on different revisions.

## Writing new tests

New tests should be written using unittest, part of Python's standard library.
For more information about unittest, see https://docs.python.org/3/library/unittest.html.
While we prefer nose2 and pytest for running tests, avoid using nose2 or pytest
features in tests themselves, to avoid dependency on a specific runner.
