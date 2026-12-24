#!/usr/bin/env bash
# Build the wheels that angr needs in Pyodide into wasm/dist, and write wasm/manifest.json.
set -euo pipefail

angr_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workspace="${ANGR_WASM_WORKSPACE:-$(dirname "$angr_dir")}"
pyodide_version="${PYODIDE_VERSION:-314.0.8}"
xbuildenv_path="${PYODIDE_XBUILDENV_PATH:-$workspace/.pyodide-xbuildenv}"
out_dir="$angr_dir/wasm/dist"
build_dir="$angr_dir/wasm/.build"
log_dir="$build_dir/logs"
sample_dir="$angr_dir/wasm/samples"
source_repos=(archinfo cle pyvex)

pyodide_build=(uvx --python 3.14 --from 'pyodide-build[resolve]')
pyodide=("${pyodide_build[@]}" pyodide)
pip=(uvx --python 3.14 pip)

# Print the version that pyproject.toml pins for a dependency on Emscripten.
pinned_version() {
    uv run --no-project --with packaging python - "$angr_dir/pyproject.toml" "$1" <<'PY'
import sys
import tomllib

from packaging.requirements import Requirement

with open(sys.argv[1], "rb") as f:
    requirements = map(Requirement, tomllib.load(f)["project"]["dependencies"])
env = {"sys_platform": "emscripten", "platform_system": "Emscripten"}
(pin,) = (r for r in requirements if r.name == sys.argv[2] and (r.marker is None or r.marker.evaluate(env)))
print(str(pin.specifier).removeprefix("=="))
PY
}

# Run the given functions in parallel, and print the log of each one that fails.
run_parallel() {
    local name status=0
    local -A pids=()
    for name in "$@"; do
        "$name" >"$log_dir/$name.log" 2>&1 &
        pids[$name]=$!
    done
    for name in "$@"; do
        if ! wait "${pids[$name]}"; then
            echo "$name failed:" >&2
            cat "$log_dir/$name.log" >&2
            status=1
        fi
    done
    return "$status"
}

build_wheel() {
    "${pyodide[@]}" build "$1" --xbuildenv-path "$xbuildenv_path" --outdir "$out_dir"
}

build_pyvex() {
    git -C "$workspace/pyvex" submodule update --init --recursive
    build_wheel "$workspace/pyvex"
}

build_capstone() { build_wheel "capstone==$(pinned_version capstone)"; }
build_pydemumble() { build_wheel 'pydemumble==0.1.3'; }

build_pure_python() {
    uv build --wheel --out-dir "$out_dir" "$workspace/archinfo"
    uv build --wheel --out-dir "$out_dir" "$workspace/cle"
    "${pip[@]}" wheel --no-deps --wheel-dir "$out_dir" 'mulpyplexer==0.09' 'arpy==1.1.1'
}

download_wheels() {
    "${pip[@]}" download --no-deps --only-binary :all: --dest "$out_dir" \
        --python-version 3.14 --platform "pyemscripten_${platform_version}_wasm32" \
        "z3-solver==$(pinned_version z3-solver)" "pypcode==$(pinned_version pypcode)"
}

build_angr() {
    # We build a copy of the source tree, because the native extensions of an editable install are in the source tree
    local source_dir="$build_dir/angr"
    rm -rf "$source_dir"
    mkdir -p "$source_dir"
    git -C "$angr_dir" ls-files -z --cached --others --exclude-standard |
        tar -C "$angr_dir" --null --files-from=- --ignore-failed-read -cf - | tar -C "$source_dir" -xf -

    rm -rf "$build_dir/site-packages"
    uvx --python 3.14 python -m zipfile -e "$out_dir"/pyvex-*_wasm32.whl "$build_dir/site-packages"
    uvx --python 3.14 python -m zipfile -e "$out_dir"/z3_solver-*_wasm32.whl "$build_dir/site-packages"

    (
        cd "$source_dir"
        rustup target add wasm32-unknown-emscripten
        # CMake finds the headers of the host Python unless we give it the headers of Pyodide
        export SKBUILD_CMAKE_ARGS="-DPYVEX_DIR=$build_dir/site-packages/pyvex;-DPython_INCLUDE_DIR=$python_include_dir"
        export Z3_LIBRARY_PATH_OVERRIDE="$build_dir/site-packages/z3/lib"
        export CARGO_TARGET_DIR="$build_dir/target"
        # The protobuf of Pyodide must not be older than the protobuf that grpcio-tools generates code for, so we use the
        # oldest grpcio-tools that pyproject.toml allows.
        # An isolated build would install the host builds of pyvex and z3-solver, which we do not use
        "${pyodide_build[@]}" --with 'setuptools>=77' --with setuptools-rust --with 'scikit-build-core[setuptools]>=1.1' \
            --with 'nanobind>=3.1.0' --with 'cmake>=4' --with ninja --with 'grpcio-tools==1.80.0' \
            --with 'protobuf>=6.31.1,<7' \
            pyodide build . --xbuildenv-path "$xbuildenv_path" --no-isolation --skip-dependency-check --outdir "$out_dir"
    )
}

missing_repos=()
for repo in "${source_repos[@]}"; do
    if [[ ! -d "$workspace/$repo" ]]; then
        missing_repos+=("$repo")
    fi
done
if ((${#missing_repos[@]})); then
    uv run --project "$angr_dir" --no-sync python "$angr_dir/wasm/materialize_uv_sources.py" \
        "$workspace" "${missing_repos[@]}"
fi

mkdir -p "$out_dir" "$log_dir" "$sample_dir"
rm -f "$out_dir"/*.whl "$sample_dir/fauxware"

sample_source="${ANGR_WASM_SAMPLE_BINARY:-$workspace/binaries/tests/x86_64/fauxware}"
if [[ -f "$sample_source" ]]; then
    cp "$sample_source" "$sample_dir/fauxware"
else
    echo "Fauxware sample not found at $sample_source. The upload demo will still work." >&2
fi

export PYODIDE_XBUILDENV_PATH="$xbuildenv_path"
"${pyodide[@]}" xbuildenv install "$pyodide_version" --path "$xbuildenv_path"
emscripten_version="$("${pyodide[@]}" config get emscripten_version)"
platform_version="$("${pyodide[@]}" config get pyemscripten_platform_version)"
python_include_dir="$("${pyodide[@]}" config get python_include_dir)"
"${pyodide[@]}" xbuildenv install-emscripten --version "$emscripten_version" --path "$xbuildenv_path"
export EMSDK_QUIET=1
# shellcheck disable=SC1090,SC1091
source "$xbuildenv_path/$pyodide_version/emsdk/emsdk_env.sh"

run_parallel build_pyvex build_capstone build_pydemumble build_pure_python download_wheels
build_angr

uv run --no-project python "$angr_dir/wasm/make_manifest.py" "$pyodide_version"
