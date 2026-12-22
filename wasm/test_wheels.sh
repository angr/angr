#!/usr/bin/env bash
# Install the wheels in wasm/dist into a Pyodide virtual environment, and run smoke_test.py there.
set -euo pipefail

angr_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workspace="${ANGR_WASM_WORKSPACE:-$(dirname "$angr_dir")}"
pyodide_version="${PYODIDE_VERSION:-314.0.8}"
xbuildenv_path="${PYODIDE_XBUILDENV_PATH:-$workspace/.pyodide-xbuildenv}"
venv_dir="${ANGR_WASM_VENV:-$workspace/.angr-wasm-venv}"

if [[ -z "${ANGR_WASM_TEST_BINARY:-}" ]]; then
    echo "Set ANGR_WASM_TEST_BINARY to the x86-64 fauxware test binary" >&2
    exit 1
fi

export PYODIDE_XBUILDENV_PATH="$xbuildenv_path"
export EMSDK_QUIET=1
# The Python of Pyodide runs on the Node.js of the Emscripten SDK
# shellcheck disable=SC1090,SC1091
source "$xbuildenv_path/$pyodide_version/emsdk/emsdk_env.sh"

pyodide=(uvx --python 3.14 --from 'pyodide-build[resolve]' pyodide)
"${pyodide[@]}" venv --clear "$venv_dir"
source "$venv_dir/bin/activate"
cd "$venv_dir"

# A browser uses the protobuf of Pyodide, which may be older than the latest protobuf on PyPI
protobuf_version="$(node -p 'JSON.parse(fs.readFileSync(process.argv[1])).packages.protobuf.version' \
    "$("${pyodide[@]}" config get dist_dir)/pyodide-lock.json")"
python -m pip install "protobuf==$protobuf_version" "$angr_dir"/wasm/dist/*.whl
python "$angr_dir/wasm/smoke_test.py"
