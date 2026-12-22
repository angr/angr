# angr in WebAssembly

This directory builds angr for [Pyodide](https://pyodide.org), and has an example page that runs angr in a browser.
See `docs/advanced-topics/webassembly.rst` for the features that are not available in WebAssembly.

## Build and test

The build needs `uv`, `rustup`, and `git`. It downloads the Pyodide cross-build environment and the Emscripten SDK.

```console
$ uv sync
$ ./wasm/build_wheels.sh
$ ANGR_WASM_TEST_BINARY=/path/to/binaries/tests/x86_64/fauxware ./wasm/test_wheels.sh
```

`build_wheels.sh` writes the wheels to `wasm/dist` and the list of wheels to `wasm/manifest.json`. It builds archinfo,
cle, and pyvex from the checkouts next to the angr checkout. If a checkout does not exist, the script clones the
revision that `uv sync` installed. `test_wheels.sh` runs `smoke_test.py` with the wheels on Node.js.

These environment variables change the defaults:

| Variable | Default | Description |
| --- | --- | --- |
| `ANGR_WASM_WORKSPACE` | The parent directory of angr | The directory of the archinfo, cle, and pyvex checkouts. |
| `ANGR_WASM_SAMPLE_BINARY` | `binaries/tests/x86_64/fauxware` in the workspace | The sample binary of the example page. |
| `ANGR_WASM_VENV` | `.angr-wasm-venv` in the workspace | The Pyodide virtual environment of `test_wheels.sh`. |
| `PYODIDE_VERSION` | `314.0.8` | The Pyodide version to build for. |
| `PYODIDE_XBUILDENV_PATH` | `.pyodide-xbuildenv` in the workspace | The directory of the cross-build environment. |

## Example page

Serve this directory over HTTP, and open `index.html`.

```console
$ python -m http.server -d wasm
```

## Worker protocol

`worker.mjs` runs angr in a module worker. Symbolic execution uses a lot of CPU time, so do not run angr on the UI
thread. Every request may have an `id`, which the worker copies to the response.

- `{ type: "init", manifestUrl?: string }` loads Pyodide and installs the wheels. The result is `{ version }`.
- `{ type: "analyze", data: ArrayBuffer, cfg?: boolean }` loads a binary and returns its entry block. The result also
  has the number of CFG nodes and functions unless `cfg` is `false`.
- `{ type: "run", code: string }` runs Python code and returns the value of its last expression.

The response is `{ id, ok: true, result }` or `{ id, ok: false, error }`.
