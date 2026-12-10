cmake_minimum_required(VERSION 4.0)
project(unicornlib LANGUAGES C CXX)

# PYVEX_INCLUDE_PATH and PYVEX_LIB_PATH point into an installed pyvex package; setup.py passes them.
find_library(PYVEX_LIBRARY NAMES pyvex PATHS "${PYVEX_LIB_PATH}" NO_DEFAULT_PATH REQUIRED)

add_library(unicornlib SHARED sim_unicorn.cpp procedures.cpp unicorn_dynamic.c)
target_include_directories(unicornlib PRIVATE vendor "${PYVEX_INCLUDE_PATH}")
target_link_libraries(unicornlib PRIVATE "${PYVEX_LIBRARY}" ${CMAKE_DL_LIBS})
# sim_unicorn.cpp relies on assert() for its sanity checks, so keep them in optimized builds.
target_compile_options(unicornlib PRIVATE -UNDEBUG)
# angr loads unicornlib.{so,dylib,dll}, with no "lib" prefix.
set_target_properties(unicornlib PROPERTIES PREFIX "")

if(MSVC)
    target_sources(unicornlib PRIVATE unicornlib.def)
endif()

install(FILES $<TARGET_FILE:unicornlib> DESTINATION .)
