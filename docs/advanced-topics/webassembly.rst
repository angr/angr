WebAssembly and browsers
========================

angr runs in browsers and other WebAssembly hosts on `Pyodide <https://pyodide.org>`_. VEX and P-Code lifting,
symbolic execution with Z3, CFG recovery, and the decompiler all work there.

Some features need facilities that Pyodide does not provide:

- Unicorn, Icicle, the fuzzer, and the unpackers that run on them are not available.
- angr does not spill data to LMDB. Functions, CFGs, and decompilation results stay in memory, so large binaries may
  exceed the 4 GB of memory that WebAssembly can address.
- ``MemoryWatcher`` is not available, because psutil does not support Emscripten.
- There are no subprocesses. Analyses with a ``workers`` argument must run with ``workers=0``.

The ``wasm`` directory of the angr repository has a script that builds the wheels and an example page that analyzes a
binary in a web worker. The binary does not leave the browser. See ``wasm/README.md`` for the instructions.

.. note::

   ``angr.rustylib`` links against the ``libz3.so`` of the z3-solver package, so z3-solver must be installed before
   angr is imported or installed with micropip.
