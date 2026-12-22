cmake_minimum_required(VERSION 4.0)
project(unicornlib LANGUAGES C CXX)

# angr's wheels are built for the stable ABI (py_limited_api in pyproject.toml), and so is this module.
find_package(Python 3.12 REQUIRED COMPONENTS Interpreter Development.Module Development.SABIModule)
execute_process(
    COMMAND "${Python_EXECUTABLE}" -m nanobind --cmake_dir
    OUTPUT_VARIABLE nanobind_ROOT
    OUTPUT_STRIP_TRAILING_WHITESPACE
    COMMAND_ERROR_IS_FATAL ANY
)
find_package(nanobind CONFIG REQUIRED)

# nanobind uses stdio functions without including cstdio. The libc++ of Emscripten does not include cstdio indirectly,
# so we include cstdio here.
if(EMSCRIPTEN)
    string(APPEND CMAKE_CXX_FLAGS " -include cstdio")
endif()

# unicornlib compiles against the headers and links the library of the pyvex installed for the building
# interpreter. Resolved through the imported package, so that an editable pyvex is found too.
# A cross build sets PYVEX_DIR to the pyvex package of the target instead.
if(NOT PYVEX_DIR)
    execute_process(
        COMMAND "${Python_EXECUTABLE}" -c "import pathlib, pyvex; print(pathlib.Path(pyvex.__file__).resolve().parent.as_posix())"
        OUTPUT_VARIABLE PYVEX_DIR
        OUTPUT_STRIP_TRAILING_WHITESPACE
        COMMAND_ERROR_IS_FATAL ANY
    )
endif()
if(NOT EMSCRIPTEN)
    find_library(PYVEX_LIBRARY NAMES pyvex PATHS "${PYVEX_DIR}/lib" NO_DEFAULT_PATH REQUIRED)
endif()

nanobind_add_module(unicornlib STABLE_ABI unicornlib.cpp sim_unicorn.cpp procedures.cpp unicorn_dynamic.c)
target_include_directories(unicornlib PRIVATE vendor "${PYVEX_DIR}/include")
if(EMSCRIPTEN)
    # pyvex does not ship libpyvex on Emscripten. unicornlib only needs libpyvex to run unicorn, which is not available
    # on Emscripten, so we leave `vex_lift` unresolved.
    target_link_options(unicornlib PRIVATE -Wl,--allow-undefined)
else()
    target_link_libraries(unicornlib PRIVATE "${PYVEX_LIBRARY}" ${CMAKE_DL_LIBS})
endif()
# sim_unicorn.cpp relies on assert() for its sanity checks, so keep them in optimized builds.
target_compile_options(unicornlib PRIVATE -UNDEBUG)

# Generate the type stubs out of the module that was just built, imported as angr.unicornlib so that the stubs name
# it as installed. Stub generation imports it, and it links against libpyvex, which only "import pyvex" is sure to
# have loaded on every platform.
# A cross build cannot import the module, so we do not generate the stubs in a cross build.
if(NOT CMAKE_CROSSCOMPILING)
    set(UNICORNLIB_STUB "${CMAKE_CURRENT_BINARY_DIR}/unicornlib.pyi")
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/stubgen/angr/__init__.py" "")
    add_custom_command(
        TARGET unicornlib POST_BUILD
        COMMAND "${CMAKE_COMMAND}" -E copy "$<TARGET_FILE:unicornlib>" "${CMAKE_CURRENT_BINARY_DIR}/stubgen/angr"
        COMMAND "${Python_EXECUTABLE}" -c "import pyvex; from nanobind.stubgen import main; main()"
                -q -i "${CMAKE_CURRENT_BINARY_DIR}/stubgen" -m angr.unicornlib -o "${UNICORNLIB_STUB}"
        COMMENT "Generating unicornlib.pyi"
        VERBATIM
    )
    install(FILES "${UNICORNLIB_STUB}" DESTINATION angr)
endif()

install(FILES $<TARGET_FILE:unicornlib> DESTINATION angr)
