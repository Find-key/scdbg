cmake_minimum_required(VERSION 3.16)

project(scdbg VERSION 0.1.0)

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug)
endif()

include(CTest)

option(SCDBG_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

add_executable(scdbg
    src/main.cpp
    src/breakpoint.cpp
    src/cli.cpp
    src/command.cpp
    src/context.cpp
    src/debugger.cpp
    src/debug_info.cpp
    src/unwinder.cpp
    src/expr.cpp
    src/disasm.cpp
    src/heap.cpp
    src/maps.cpp
    src/module.cpp
    src/pwn.cpp
    src/registers.cpp
    src/target.cpp
    src/theme.cpp
    src/utils.cpp
    src/vmmap.cpp
    src/symbol.cpp
    src/variables.cpp
    src/stack.cpp
)

target_compile_definitions(scdbg PRIVATE SCDBG_VERSION="${PROJECT_VERSION}")

target_include_directories(scdbg PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

# libelfin 的头文件会触发一些 -Wextra 警告，因此这里只对自己的代码开启
# 警告，但暂不启用 -Werror。
target_compile_options(scdbg PRIVATE -Wall -Wextra)

if(SCDBG_SANITIZE)
    target_compile_options(scdbg PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(scdbg PRIVATE -fsanitize=address,undefined)
endif()

add_executable(hello
    examples/hello.cpp
)
# Keep a real printf call for the documented pending-libc breakpoint example.
# GCC otherwise folds printf("literal\\n") to puts even at -O0.
target_compile_options(hello PRIVATE -g -O0 -fno-builtin-printf)

add_executable(stacktest
    examples/stacktest.cpp
)
target_compile_options(stacktest PRIVATE -g -O0)

add_library(linenoise STATIC ext/linenoise/linenoise.c)
target_include_directories(linenoise PUBLIC ext/linenoise)
target_compile_options(linenoise PRIVATE -w)
target_link_libraries(scdbg PRIVATE linenoise)

# Keep only libelfin's ELF reader; DWARF is handled by the system libdw backend.
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBDW REQUIRED IMPORTED_TARGET libdw)
add_custom_target(libelfin COMMAND make -C elf WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/ext/libelfin)
target_include_directories(scdbg SYSTEM PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/ext/libelfin
    ${CMAKE_CURRENT_SOURCE_DIR}/ext/libelfin/elf
)
target_link_libraries(scdbg PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/ext/libelfin/elf/libelf++.so
    PkgConfig::LIBDW)
add_dependencies(scdbg libelfin)

option(SCDBG_WITH_CAPSTONE "Build with Capstone disassembly" ON)
set(SCDBG_CAPSTONE_ENABLED OFF)
option(SCDBG_FETCH_CAPSTONE "Fetch Capstone when no system library is found" ON)

if(SCDBG_WITH_CAPSTONE)
    find_path(CAPSTONE_INCLUDE_DIR capstone/capstone.h)
    find_library(CAPSTONE_LIBRARY NAMES capstone)

    if(CAPSTONE_INCLUDE_DIR AND CAPSTONE_LIBRARY)
        message(STATUS "Using system Capstone: ${CAPSTONE_LIBRARY}")
        target_include_directories(scdbg SYSTEM PRIVATE ${CAPSTONE_INCLUDE_DIR})
        target_link_libraries(scdbg PRIVATE ${CAPSTONE_LIBRARY})
        target_compile_definitions(scdbg PRIVATE SCDBG_HAVE_CAPSTONE=1)
        set(SCDBG_CAPSTONE_ENABLED ON)
    elseif(SCDBG_FETCH_CAPSTONE)
        message(STATUS "Capstone not found; fetching pinned capstone 5.0.3")
        include(FetchContent)
        set(CAPSTONE_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        set(CAPSTONE_BUILD_CSTOOL OFF CACHE BOOL "" FORCE)
        FetchContent_Declare(capstone
            GIT_REPOSITORY https://github.com/capstone-engine/capstone.git
            GIT_TAG 5.0.3
        )
        FetchContent_MakeAvailable(capstone)
        target_link_libraries(scdbg PRIVATE capstone)
        target_compile_definitions(scdbg PRIVATE SCDBG_HAVE_CAPSTONE=1)
        set(SCDBG_CAPSTONE_ENABLED ON)
    else()
        message(WARNING "Capstone not found; building with raw-byte disassembly fallback")
    endif()
endif()

if(BUILD_TESTING)
    add_executable(scdbg_unit_tests
        tests/unit/test_utils.cpp
        src/cli.cpp
        src/command.cpp
        src/utils.cpp
    )
    target_include_directories(scdbg_unit_tests PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_compile_options(scdbg_unit_tests PRIVATE -Wall -Wextra)
    if(SCDBG_SANITIZE)
        target_compile_options(scdbg_unit_tests PRIVATE
            -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(scdbg_unit_tests PRIVATE -fsanitize=address,undefined)
    endif()

    add_test(NAME unit COMMAND scdbg_unit_tests)
    set_tests_properties(unit PROPERTIES ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0")

    add_executable(scdbg_unwind_tests
        tests/unit/test_unwinder.cpp src/unwinder.cpp src/registers.cpp)
    target_include_directories(scdbg_unwind_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_link_libraries(scdbg_unwind_tests PRIVATE PkgConfig::LIBDW)
    target_compile_options(scdbg_unwind_tests PRIVATE -Wall -Wextra)
    if(SCDBG_SANITIZE)
        target_compile_options(scdbg_unwind_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(scdbg_unwind_tests PRIVATE -fsanitize=address,undefined)
    endif()
    add_test(NAME unwind_edges COMMAND scdbg_unwind_tests)
    set_tests_properties(unwind_edges PROPERTIES ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0;DEBUGINFOD_URLS=")

    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        if(SCDBG_CAPSTONE_ENABLED)
            set(INTEGRATION_DISASM_ARG --require-disasm)
        else()
            set(INTEGRATION_DISASM_ARG)
        endif()
        add_test(NAME integration
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/run_tests.py
                    --scdbg $<TARGET_FILE:scdbg>
                    --cxx ${CMAKE_CXX_COMPILER}
                    ${INTEGRATION_DISASM_ARG})
        set_tests_properties(integration PROPERTIES TIMEOUT 600 ENVIRONMENT "DEBUGINFOD_URLS=")

        add_test(NAME ctrl_c
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/ctrl_c.py
                    --scdbg $<TARGET_FILE:scdbg>
                    --cxx ${CMAKE_CXX_COMPILER})
        set_tests_properties(ctrl_c PROPERTIES TIMEOUT 60 ENVIRONMENT "DEBUGINFOD_URLS=")
    else()
        message(STATUS "Python3 not found; integration tests disabled")
    endif()
endif()
