cmake_minimum_required(VERSION 3.16)

project(recycle-bin-parser
    VERSION 1.0.0
    DESCRIPTION "Cross-platform Windows Recycle Bin ($I) digital forensics parser"
    LANGUAGES C
)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(RBP_BUILD_TESTS "Build automated unit and integration tests" ON)
option(RBP_ENABLE_ASAN "Enable AddressSanitizer" OFF)
option(RBP_ENABLE_UBSAN "Enable UndefinedBehaviorSanitizer" OFF)
option(RBP_BUILD_FUZZER "Build libFuzzer target (Clang only)" OFF)
option(RBP_BUILD_STANDALONE_FUZZER "Build standalone fuzz corpus runner" ON)
option(RBP_STATIC_RUNTIME "Link C runtime statically for standalone Windows release binaries" OFF)

if(RBP_STATIC_RUNTIME AND MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

add_library(rbp_core STATIC
    src/filetime.c
    src/utf16.c
    src/parser.c
    src/scanner.c
    src/output.c
)

target_include_directories(rbp_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

function(rbp_apply_warnings target_name)
    if(WIN32)
        target_compile_definitions(${target_name} PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /W4 /WX /utf-8)
    else()
        target_compile_options(${target_name} PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Wshadow
            -Wconversion
            -Wsign-conversion
            -Wstrict-prototypes
            -Wmissing-prototypes
            -Wformat=2
            -Werror
        )
    endif()
endfunction()

function(rbp_apply_sanitizers target_name)
    if(MSVC)
        if(RBP_ENABLE_ASAN)
            target_compile_options(${target_name} PRIVATE /fsanitize=address)
        endif()
    else()
        set(san_flags "")
        if(RBP_ENABLE_ASAN)
            list(APPEND san_flags "address")
        endif()
        if(RBP_ENABLE_UBSAN)
            list(APPEND san_flags "undefined")
        endif()
        if(san_flags)
            string(JOIN "," san_str ${san_flags})
            target_compile_options(${target_name} PRIVATE -fsanitize=${san_str} -fno-omit-frame-pointer -g)
            target_link_options(${target_name} PRIVATE -fsanitize=${san_str})
        endif()
    endif()
endfunction()

rbp_apply_warnings(rbp_core)
rbp_apply_sanitizers(rbp_core)

add_executable(recycle-bin-parser
    src/main.c
)
target_link_libraries(recycle-bin-parser PRIVATE rbp_core)
if(WIN32)
    target_link_libraries(recycle-bin-parser PRIVATE shell32)
endif()
rbp_apply_warnings(recycle-bin-parser)
rbp_apply_sanitizers(recycle-bin-parser)

install(TARGETS recycle-bin-parser
    RUNTIME DESTINATION bin
)

if(RBP_BUILD_TESTS)
    enable_testing()
    add_executable(rbp_tests
        tests/test_main.c
    )
    target_link_libraries(rbp_tests PRIVATE rbp_core)
    target_compile_definitions(rbp_tests PRIVATE
        RBP_CLI_PATH="$<TARGET_FILE:recycle-bin-parser>"
        RBP_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
    )
    rbp_apply_warnings(rbp_tests)
    rbp_apply_sanitizers(rbp_tests)

    add_test(NAME rbp_unit_and_integration_tests COMMAND rbp_tests)
endif()

if(RBP_BUILD_FUZZER)
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        # Compile core parser units directly with fuzzer+asan+ubsan so libFuzzer gets full coverage feedback
        add_executable(rbp_fuzz_parser
            fuzz/fuzz_parser.c
            src/parser.c
            src/filetime.c
            src/utf16.c
        )
        target_include_directories(rbp_fuzz_parser PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
        target_compile_options(rbp_fuzz_parser PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g)
        target_link_options(rbp_fuzz_parser PRIVATE -fsanitize=fuzzer,address,undefined)
        rbp_apply_warnings(rbp_fuzz_parser)
    else()
        message(FATAL_ERROR "RBP_BUILD_FUZZER requires Clang with libFuzzer support.")
    endif()
endif()

if(RBP_BUILD_STANDALONE_FUZZER)
    add_executable(rbp_fuzz_standalone fuzz/fuzz_parser.c)
    target_compile_definitions(rbp_fuzz_standalone PRIVATE RBP_FUZZ_STANDALONE=1)
    target_link_libraries(rbp_fuzz_standalone PRIVATE rbp_core)
    rbp_apply_warnings(rbp_fuzz_standalone)
    rbp_apply_sanitizers(rbp_fuzz_standalone)
endif()
