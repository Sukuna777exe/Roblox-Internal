# file: CMakeLists.txt — rbxexec (DLL) + rbxinject (loader) + rbxtarget (offline VM harness)
# rbxexec — author: ＳＵＫＵＮＡ
cmake_minimum_required(VERSION 3.20)
project(rbxexec LANGUAGES C CXX)

# Static CRT everywhere: rbxexec.dll is manual-mapped (no LoadLibrary), so it
# must not drag MSVCP140/VCRUNTIME140/UCRT api-set modules into the target.
# /MT leaves kernel32 (and kernelbase) as the only imports, both always mapped.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

if (NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "rbxexec targets x64 only")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# MinHook advertises an old policy floor; keep modern CMake happy.
if (NOT DEFINED CMAKE_POLICY_VERSION_MINIMUM)
    set(CMAKE_POLICY_VERSION_MINIMUM 3.5)
endif()

# Every runtime artifact lands in one folder. rbxexec.dll is self-contained for
# the Luau compiler (static); the harness needs Luau.VM.dll beside the exe.
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")

include(FetchContent)
FetchContent_Declare(
    minhook
    GIT_REPOSITORY https://github.com/TsudaKageyu/minhook.git
    GIT_TAG v1.3.4
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(minhook)

# ---------------------------------------------------------------------------
# Luau 0.750
#
# Pulled as a source tarball instead of add_subdirectory: Luau's own CMake only
# supports shared builds for its C-API libraries, and the executor needs (a) a
# statically linked compiler inside rbxexec.dll and (b) a VM DLL that actually
# exports lua_* for the offline harness. Compiling the two source sets directly
# gives both without depending on Luau's export annotations.
#
# Bump LUAU_VERSION when the target engine moves: the bundled compiler emits a
# specific bytecode version and luau_load rejects mismatches.
# ---------------------------------------------------------------------------
set(LUAU_VERSION "0.750")
set(LUAU_ARCHIVE "${CMAKE_BINARY_DIR}/luau-${LUAU_VERSION}.tar.gz")
set(LUAU_SRC "${CMAKE_BINARY_DIR}/luau-${LUAU_VERSION}")

if (NOT EXISTS "${LUAU_SRC}/VM/include/lua.h")
    message(STATUS "rbxexec: downloading Luau ${LUAU_VERSION}")
    file(DOWNLOAD
        "https://github.com/luau-lang/luau/archive/refs/tags/${LUAU_VERSION}.tar.gz"
        "${LUAU_ARCHIVE}"
        TLS_VERIFY ON
        STATUS LUAU_DL_STATUS
        SHOW_PROGRESS)
    list(GET LUAU_DL_STATUS 0 LUAU_DL_CODE)
    if (NOT LUAU_DL_CODE EQUAL 0)
        list(GET LUAU_DL_STATUS 1 LUAU_DL_MSG)
        message(FATAL_ERROR "Luau download failed: ${LUAU_DL_MSG}")
    endif()
    file(ARCHIVE_EXTRACT INPUT "${LUAU_ARCHIVE}" DESTINATION "${CMAKE_BINARY_DIR}")
endif()

if (NOT EXISTS "${LUAU_SRC}/VM/include/lua.h")
    message(FATAL_ERROR "Luau sources missing at ${LUAU_SRC}")
endif()

set(LUAU_INCLUDES
    "${LUAU_SRC}/Common/include"
    "${LUAU_SRC}/Ast/include"
    "${LUAU_SRC}/Bytecode/include"
    "${LUAU_SRC}/Compiler/include"
)

# --- compiler: static, linked into the injected DLL -------------------------
add_library(rbxluau STATIC
    "${LUAU_SRC}/Common/src/BytecodeWire.cpp"
    "${LUAU_SRC}/Common/src/StringUtils.cpp"
    "${LUAU_SRC}/Common/src/TimeTrace.cpp"
    "${LUAU_SRC}/Ast/src/Allocator.cpp"
    "${LUAU_SRC}/Ast/src/Ast.cpp"
    "${LUAU_SRC}/Ast/src/Confusables.cpp"
    "${LUAU_SRC}/Ast/src/Cst.cpp"
    "${LUAU_SRC}/Ast/src/Lexer.cpp"
    "${LUAU_SRC}/Ast/src/Location.cpp"
    "${LUAU_SRC}/Ast/src/Parser.cpp"
    "${LUAU_SRC}/Ast/src/PrettyPrinter.cpp"
    "${LUAU_SRC}/Bytecode/src/BytecodeBuilder.cpp"
    "${LUAU_SRC}/Bytecode/src/BytecodeDump.cpp"
    "${LUAU_SRC}/Bytecode/src/BytecodeGraph.cpp"
    "${LUAU_SRC}/Bytecode/src/Sccp.cpp"
    "${LUAU_SRC}/Compiler/src/Compiler.cpp"
    "${LUAU_SRC}/Compiler/src/Builtins.cpp"
    "${LUAU_SRC}/Compiler/src/BuiltinFolding.cpp"
    "${LUAU_SRC}/Compiler/src/ConstantFolding.cpp"
    "${LUAU_SRC}/Compiler/src/CostModel.cpp"
    "${LUAU_SRC}/Compiler/src/TableShape.cpp"
    "${LUAU_SRC}/Compiler/src/Types.cpp"
    "${LUAU_SRC}/Compiler/src/ValueTracking.cpp"
    "${LUAU_SRC}/Compiler/src/lcode.cpp"
)
target_include_directories(rbxluau PUBLIC ${LUAU_INCLUDES})
target_compile_definitions(rbxluau PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
target_compile_options(rbxluau PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3 /MP>)

# --- VM: shared, C API exported, used by the offline harness ----------------
file(GLOB LUAU_VM_SOURCES CONFIGURE_DEPENDS "${LUAU_SRC}/VM/src/*.cpp")

add_library(luauvm SHARED ${LUAU_VM_SOURCES})
target_include_directories(luauvm
    PUBLIC "${LUAU_SRC}/VM/include"
    PRIVATE "${LUAU_SRC}/VM/src" "${LUAU_SRC}/Common/include"
)
target_compile_definitions(luauvm PRIVATE
    WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS
    LUA_USE_LONGJMP=1
    "LUA_API=extern \"C\" __declspec(dllexport)"
)
target_compile_options(luauvm PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3 /MP>)
set_target_properties(luauvm PROPERTIES OUTPUT_NAME "Luau.VM")

# --- VM: reference build with the client's throw model ----------------------
# The shipping client's Luau does not use longjmp: luaD_throw raises a C++
# exception (lua_exception is a real symbol in their image). That single switch
# changes the epilogue/unwind shape of every function that can raise, which is
# why a longjmp-built VM only matches ~10 functions by signature. This second
# build exists purely as a signature oracle for the live dump: same source,
# LUA_USE_LONGJMP=0, /EHsc, /O2.
add_library(luauvm_eh SHARED ${LUAU_VM_SOURCES})
target_include_directories(luauvm_eh
    PUBLIC "${LUAU_SRC}/VM/include"
    PRIVATE "${LUAU_SRC}/VM/src" "${LUAU_SRC}/Common/include"
)
target_compile_definitions(luauvm_eh PRIVATE
    WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS
    LUA_USE_LONGJMP=0
    "LUA_API=extern \"C\" __declspec(dllexport)"
)
target_compile_options(luauvm_eh PRIVATE
    $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3 /MP /O2 /EHsc /GS->
)
set_target_properties(luauvm_eh PROPERTIES OUTPUT_NAME "Luau.VM.eh")

# ---------------------------------------------------------------------------
# rbxexec
# ---------------------------------------------------------------------------
set(COMMON_DEFS WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)

add_library(rbxexec SHARED
    src/common/log.cpp
    src/common/mem.cpp
    src/common/scan.cpp
    src/common/config.cpp
    src/hook/detour.cpp
    src/luau/api.cpp
    src/luau/sign.cpp
    src/luau/signer/bits.cpp
    src/luau/signer/solver.cpp
    src/luau/signer/blake3/blake3.c
    src/luau/signer/blake3/blake3_dispatch.c
    src/luau/signer/blake3/blake3_portable.c
    src/luau/probe.cpp
    src/core/identity.cpp
    src/core/identity_caps.cpp
    src/core/fs_bridge.cpp
    src/core/content_publish.cpp
    src/core/websocket_client.cpp
    src/core/vm_gc.cpp
    src/core/vm_stack.cpp
    src/core/vm_proto.cpp
    src/core/vm_table.cpp
    src/core/vm_hash.cpp
    src/core/sha384.cpp
    src/core/scheduler.cpp
    src/core/state_finder.cpp
    src/core/boot.cpp
    src/core/executor.cpp
    src/core/console.cpp
    src/core/forensics.cpp
    src/core/cave.cpp
    src/dllmain.cpp
)
target_include_directories(rbxexec PRIVATE src)
target_compile_definitions(rbxexec PRIVATE ${COMMON_DEFS})
target_compile_options(rbxexec PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)
target_link_libraries(rbxexec PRIVATE minhook rbxluau)

# BLAKE3 portable path only: the SIMD variants need the hand-written asm stubs
# that are not part of the vendored source drop. Same flags the proven sign751
# tool was built with.
set_source_files_properties(
    src/luau/signer/blake3/blake3.c
    src/luau/signer/blake3/blake3_dispatch.c
    src/luau/signer/blake3/blake3_portable.c
    PROPERTIES COMPILE_DEFINITIONS "BLAKE3_NO_SSE2;BLAKE3_NO_SSE41;BLAKE3_NO_AVX2;BLAKE3_NO_AVX512"
)

# Crash addresses arrive as "base + RVA". Without a map file every forensics
# entry is a number; with it, a number is a function name.
if(MSVC)
    target_link_options(rbxexec PRIVATE "/MAP:${CMAKE_BINARY_DIR}/rbxexec.map")
endif()

add_executable(rbxinject injector/main.cpp)
target_compile_definitions(rbxinject PRIVATE ${COMMON_DEFS})
target_compile_options(rbxinject PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)

# GUI executor: rbxexec.exe - Attach button, Lua editor, Execute (F5). Wraps
# rbxinject --find-vm / --dance and the rbxexec pipe; sits beside rbxinject.exe
# and rbxexec.dll in build\bin. Also has --auto <script> [--result <file>] for
# headless runs.
add_executable(rbxexec_gui WIN32 tools/executor_gui.cpp)
set_target_properties(rbxexec_gui PROPERTIES OUTPUT_NAME "rbxexec")
target_compile_definitions(rbxexec_gui PRIVATE ${COMMON_DEFS})
target_compile_options(rbxexec_gui PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)
target_link_libraries(rbxexec_gui PRIVATE comdlg32)

# Execution-path probe: reports whether foreign APCs actually run in a live
# target. Used to separate "thread creation blocked" from "module policy".
add_executable(rbxprobe probe/main.cpp)
target_compile_definitions(rbxprobe PRIVATE ${COMMON_DEFS})
target_compile_options(rbxprobe PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)

# Offline validation host: a real Luau VM with the C API exported plus a
# DataModel-shaped fixture (harness/datamodel.cpp). rbxexec binds to it through
# the same export walk used on a target.
add_executable(rbxtarget harness/main.cpp harness/datamodel.cpp)
target_compile_definitions(rbxtarget PRIVATE ${COMMON_DEFS})
target_compile_options(rbxtarget PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)
target_link_libraries(rbxtarget PRIVATE luauvm)

add_executable(rbxscan tools/sigscan.cpp)
target_compile_definitions(rbxscan PRIVATE ${COMMON_DEFS})
target_compile_options(rbxscan PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)

# Offline bytecode parser: takes a compiler output or a heap-captured body and
# reports the exact length this Luau accepts, plus the parser's message at any
# length. Used to size a genuine blob before the live loader ever sees it, and to
# prove whether our compiler output is a valid stream on its own terms.
add_executable(bcprobe tools/bcprobe.cpp)
target_compile_definitions(bcprobe PRIVATE ${COMMON_DEFS})
target_compile_options(bcprobe PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)
target_link_libraries(bcprobe PRIVATE luauvm)

# Source -> encoded Luau payload for the 0.751 loader (opcode low byte * 227).
# Uses the same static compiler the DLL embeds, so the emitted stream matches
# what compile_to_bytecode signs at runtime.
add_executable(bcgen tools/bcgen.cpp)
target_compile_definitions(bcgen PRIVATE ${COMMON_DEFS})
target_compile_options(bcgen PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)
target_link_libraries(bcgen PRIVATE rbxluau)

# Offline trailer signer: bcgen output -> [8 magic][body][24 trailer], the exact
# shape of a captured blob. Links the same sign_body/solver/blake3 objects the
# DLL embeds, so its verdict on a body is the DLL's verdict.
add_executable(sign751
    tools/sign751.cpp
    src/luau/sign.cpp
    src/luau/signer/bits.cpp
    src/luau/signer/solver.cpp
    src/luau/signer/blake3/blake3.c
    src/luau/signer/blake3/blake3_dispatch.c
    src/luau/signer/blake3/blake3_portable.c
    src/common/log.cpp
)
target_include_directories(sign751 PRIVATE src)
target_compile_definitions(sign751 PRIVATE ${COMMON_DEFS})
target_compile_options(sign751 PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)
target_link_libraries(sign751 PRIVATE rbxluau)

# Re-anchors known function RVAs across two client image dumps by window voting.
# Consecutive builds keep the body bytes and move only the displacements, so the
# previous build's addresses stay usable as anchors after an auto-update.
add_executable(rbxalign tools/align.cpp)
target_compile_definitions(rbxalign PRIVATE ${COMMON_DEFS})
target_compile_options(rbxalign PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)

# Rip-relative xref finder: turns a readable .rdata error string into the address
# of the code that formats it, which is how each VM entry point is identified on
# a build whose symbols are all stripped.
add_executable(rbxref tools/xref.cpp)
target_compile_definitions(rbxref PRIVATE ${COMMON_DEFS})
target_compile_options(rbxref PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)

# Reference-build scanner: takes a function out of a locally compiled Luau.VM.dll
# and finds the same function in a stripped client dump by gram search + window
# scoring, which tolerates the per-patch changes in displacements and immediates.
add_executable(rbxfind tools/find.cpp)
target_compile_definitions(rbxfind PRIVATE ${COMMON_DEFS})
target_compile_options(rbxfind PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)

# String-xref resolver: finds the code that loads a .rdata address, which pins
# Luau functions the fork's changed codegen cannot be matched on.
add_executable(rbxrefs tools/refs.cpp)
target_compile_definitions(rbxrefs PRIVATE ${COMMON_DEFS})
target_compile_options(rbxrefs PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)

# Page carver: the dumps are virtual-layout images with no file mapping,
# so this rewrites a run of pages into a valid one-section PE for dumpbin.
add_executable(rbxpage tools/page.cpp)
target_compile_definitions(rbxpage PRIVATE ${COMMON_DEFS})
target_compile_options(rbxpage PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)

# Function boundary lister from the exception directory. Works on the local
# reference DLL and on a virtual-layout client dump alike, which is what lets
# the two be compared by size instead of by bytes.
add_executable(rbxpdata tools/pdata.cpp)
target_compile_definitions(rbxpdata PRIVATE ${COMMON_DEFS})
target_compile_options(rbxpdata PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)

# Structural byte matcher: decodes the reference function, wildcards every
# displacement and immediate, and scores the remaining opcode/modrm/register
# bytes against a dump region. Survives the offset drift between builds.
add_executable(rbxsig tools/sig.cpp)
target_compile_definitions(rbxsig PRIVATE ${COMMON_DEFS})
target_compile_options(rbxsig PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)

# Indirect-call slot scanner: Roblox inlines luaD_rawrunprotected at hot sites
# and calls the engine through one .rdata pointer, so the wrapper's caller list
# misses luau_load. This finds the indirect form and the protected body.
add_executable(rbxslot tools/slot.cpp)
target_compile_definitions(rbxslot PRIVATE ${COMMON_DEFS})
target_compile_options(rbxslot PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)

# High-rate sampler for the Luau code island. Two pages of the VM were never
# decrypted during the merge window; a page only decrypts while it executes, so
# the only way to catch a compile-path function is to poll its page hard.
add_executable(rbxisland tools/island.cpp)
target_compile_definitions(rbxisland PRIVATE ${COMMON_DEFS})
target_compile_options(rbxisland PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)

# Pipe client with hard timeouts. The test harness uses this instead of
# powershell -File tools\console.ps1: no interpreter startup, no nested process,
# and it can never hang on a silent server.
add_executable(rbxpipe tools/probe.cpp)
target_compile_definitions(rbxpipe PRIVATE ${COMMON_DEFS})
target_compile_options(rbxpipe PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)

# Minimal debugger: the client dies on __fastfail (0xC0000409) with no dump, so
# the only place the subcode exists is an exception record. This reads it.
add_executable(rbxwatch tools/watch.cpp)
target_compile_definitions(rbxwatch PRIVATE ${COMMON_DEFS})
target_compile_options(rbxwatch PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)

# Self-debug fastfail probe: spawns itself, waits with NtWaitForDebugEvent, and
# records whether the 0xC0000409 exception arrives before EXIT_PROCESS and at
# what chance. Answers "does a debugger see fastfail, and how" by measurement.
add_executable(fftest tools/fftest.cpp)
target_compile_definitions(fftest PRIVATE ${COMMON_DEFS})
target_compile_options(fftest PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)

# Crashpad minidump reader: the client's crash handler catches the exception
# before WER, so this is the only way to read the code, the fault address and
# the stack of a death that leaves no Application Error event.
add_executable(rbxdump tools/dumpread.cpp)
target_compile_definitions(rbxdump PRIVATE ${COMMON_DEFS})
target_compile_options(rbxdump PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8 /W3>)

# ---------------------------------------------------------------------------
# The proxy DLL and Byfron emulator targets were removed: the proxy route is
# closed (publisher-pinned module trust) and the emulator served the abandoned
# vehicle experiments.
# ---------------------------------------------------------------------------
add_custom_command(TARGET rbxexec POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_SOURCE_DIR}/executor.ini" "${CMAKE_BINARY_DIR}/bin/executor.ini"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_BINARY_DIR}/bin/autoexec"
    COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${CMAKE_SOURCE_DIR}/tests" "${CMAKE_BINARY_DIR}/bin/tests"
    COMMENT "stage executor.ini, autoexec and tests beside rbxexec.dll"
)

message(STATUS "rbxexec: output -> ${CMAKE_BINARY_DIR}/bin")
