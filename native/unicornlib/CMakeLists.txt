cmake_minimum_required(VERSION 4.0)
project(unicornlib LANGUAGES C CXX)

# unicornlib compiles against the headers and links the library of the pyvex installed for the building
# interpreter. Resolved through the imported package, so that an editable pyvex is found too.
find_package(Python REQUIRED COMPONENTS Interpreter)
execute_process(
    COMMAND "${Python_EXECUTABLE}" -c "import pathlib, pyvex; print(pathlib.Path(pyvex.__file__).resolve().parent.as_posix())"
    OUTPUT_VARIABLE PYVEX_DIR
    OUTPUT_STRIP_TRAILING_WHITESPACE
    COMMAND_ERROR_IS_FATAL ANY
)
find_library(PYVEX_LIBRARY NAMES pyvex PATHS "${PYVEX_DIR}/lib" NO_DEFAULT_PATH REQUIRED)

add_library(unicornlib SHARED sim_unicorn.cpp procedures.cpp unicorn_dynamic.c)
target_include_directories(unicornlib PRIVATE vendor "${PYVEX_DIR}/include")
target_link_libraries(unicornlib PRIVATE "${PYVEX_LIBRARY}" ${CMAKE_DL_LIBS})
# sim_unicorn.cpp relies on assert() for its sanity checks, so keep them in optimized builds.
target_compile_options(unicornlib PRIVATE -UNDEBUG)
# angr loads unicornlib.{so,dylib,dll}, with no "lib" prefix.
set_target_properties(unicornlib PROPERTIES PREFIX "")

if(MSVC)
    target_sources(unicornlib PRIVATE unicornlib.def)
endif()

install(FILES $<TARGET_FILE:unicornlib> DESTINATION angr)
