WebAssembly and browsers
========================

angr runs in browsers and other WebAssembly hosts on `Pyodide <https://pyodide.org>`_. VEX and P-Code lifting,
symbolic execution with Z3, CFG recovery, and the decompiler are available.

Unavailable features
--------------------

The following features need facilities that Pyodide does not provide:

- Unicorn, Icicle, the fuzzer, and the unpackers that run on them are not available.
- angr does not spill data to LMDB. Functions, CFGs, and decompilation results stay in memory, so large binaries may
  exceed the 4 GB of memory that WebAssembly can address.
- ``MemoryWatcher`` is not available, because psutil does not support Emscripten.
- Subprocesses are not available. You must pass ``workers=0`` to analyses with a ``workers`` argument.

Installation
------------

Releases of angr and pyvex on PyPI include wheels for Pyodide. capstone, pydemumble, arpy, and mulpyplexer do not have
wheels for Pyodide on PyPI, so you need to build these wheels and serve them with your page.
``ci-image/scripts/wasm/build_wheels.sh`` in `angr/ci-settings <https://github.com/angr/ci-settings>`_ builds all wheels
that angr needs in Pyodide.

`angr-wasm-example <https://github.com/angr/angr-wasm-example>`_ is an example page. It installs the wheels with
micropip and analyzes a binary in a web worker. The binary does not leave the browser.

.. note::

   Install z3-solver before angr. ``angr.rustylib`` links against the ``libz3.so`` of the z3-solver package, and
   micropip installs all wheels of one call at the same time.
