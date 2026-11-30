cmake_minimum_required(VERSION 3.14)
project(FEX C CXX ASM)

include(CheckIncludeFiles)
check_include_files("gdb/jit-reader.h" HAVE_GDB_JIT_READER_H)

option(BUILD_FEX_LINUX_TESTS "Build FEXLinuxTests (requires x86 compiler)" FALSE)
option(BUILD_THUNKS "Build thunks" FALSE)
option(BUILD_FEXCONFIG "Build FEXConfig" TRUE)
option(BUILD_LAUNCHER "Build the FastPPCx86 launcher GUI (ppcx86-launch)" TRUE)
option(BUILD_LAUNCHER_TUI "Build the FastPPCx86 launcher TUI (ppcx86-launch-tui)" TRUE)
# Building guest thunks with clang cross-targeting x86_64 was chosen because it
# does not require a per-triple cross-gcc install. It corrupts the guest/host
# ABI boundary though: clang's layout of the generated packed-args structs
# disagrees with what the ppc64le-clang-built host thunks marshal, and calls
# with structurally-richer arguments (glGenFramebuffers, VkImageCreateInfo,
# etc.) crash the moment the layouts disagree. Simple string queries survive.
# Reproduced on this host with FTL segfaulting at "Creating FBO..." and
# Factorio dying ~2s after "OpenGL initialized" — both go away when this is
# OFF and the ct-ng-built x86_64 cross-gcc compiles the guest stubs instead.
# Default OFF until the layout divergence is fixed upstream; hosts without an
# x86_64 cross-gcc need -DENABLE_CLANG_THUNKS=ON and accept the regression.
option(ENABLE_CLANG_THUNKS "Build thunks with clang" FALSE)
option(ENABLE_IWYU "Enable the Include What You Use sanitizer" FALSE)
option(ENABLE_LTO "Enable LTO with compilation" TRUE)
option(ENABLE_XRAY "Enable building with LLVM X-Ray" FALSE)
set(USE_LINKER "" CACHE STRING "Path to a custom linker program")
option(ENABLE_UBSAN "Enable the Clang Undefined Behavior Sanitizer" FALSE)
option(ENABLE_ASAN "Enable the Clang Address Sanitizer" FALSE)
option(ENABLE_TSAN "Enable the Clang Thread Sanitizer" FALSE)
option(ENABLE_COVERAGE "Enable Code Coverage" FALSE)
option(ENABLE_ASSERTIONS "Enable debug assertions" FALSE)
option(ENABLE_GDB_SYMBOLS "Enable GDBSymbols integration support" ${HAVE_GDB_JIT_READER_H})
option(ENABLE_STRICT_WERROR "Enable stricter -Werror" FALSE)
option(ENABLE_WERROR "Enable -Werror" FALSE)
option(ENABLE_FEX_ALLOCATOR "Enable allocator for FEX" TRUE)
option(ENABLE_JEMALLOC_GLIBC_ALLOC "Enable jemalloc glibc allocator" TRUE)
option(ENABLE_OFFLINE_TELEMETRY "Enable FEX offline telemetry" TRUE)
option(ENABLE_JIT_OPSIZE_PROFILE "Enable the PPC64LE JIT per-IR-op host-expansion profiler (runtime opt-in via FEX_JITOPSIZEPROFILE)" FALSE)
option(ENABLE_COMPILE_TIME_TRACE "Enable time trace compile option" FALSE)
option(ENABLE_LIBCXX "Use LLVM's libc++ instead of the GNU libstdc++" FALSE)
option(ENABLE_CCACHE "Enable ccache for build caching" TRUE)
option(ENABLE_VIXL_SIMULATOR "Use the VIXL simulator for emulation (only useful for CI testing)" FALSE)
option(ENABLE_VIXL_DISASSEMBLER "Enable debug disassembler output with VIXL" FALSE)
option(ENABLE_ZYDIS "Enable x86/x86-64 guest disassembler output with Zydis" FALSE)
option(USE_LEGACY_BINFMTMISC "Use legacy method of setting up binfmt_misc" FALSE)
option(ENABLE_FEXCORE_PROFILER "Enable FEXCore's timeline profiling capabilities" FALSE)
set(FEXCORE_PROFILER_BACKEND "gpuvis" CACHE STRING "Set which backend to use for FEXCore's profiler")
set_property(CACHE FEXCORE_PROFILER_BACKEND PROPERTY STRINGS gpuvis tracy)
option(ENABLE_GLIBC_ALLOCATOR_HOOK_FAULT "Enables glibc memory allocation hooking with fault for CI testing")
option(USE_PDB_DEBUGINFO "Build debug info in PDB format" FALSE)
option(BUILD_STEAM_SUPPORT "Enable Steam integration" FALSE)

set(X86_32_TOOLCHAIN_FILE "${CMAKE_CURRENT_SOURCE_DIR}/Data/CMake/toolchain_x86_32.cmake" CACHE FILEPATH "Toolchain file for the (cross-)compiler targeting i686")
set(X86_64_TOOLCHAIN_FILE "${CMAKE_CURRENT_SOURCE_DIR}/Data/CMake/toolchain_x86_64.cmake" CACHE FILEPATH "Toolchain file for the (cross-)compiler targeting x86_64")
set(X86_DEV_ROOTFS "/" CACHE FILEPATH "Path to the sysroot used for cross-compiling for i686 and x86_64")
# Cross-toolchains keep libstdc++ headers beside the compiler rather than inside the sysroot, so
# X86_DEV_ROOTFS alone finds libc but not <type_traits>. Point this at the toolchain root (the
# directory containing lib/gcc/<triple>/<version>) and clang will locate both.
set(X86_DEV_GCC_TOOLCHAIN "" CACHE FILEPATH "Optional GCC cross-toolchain root passed to clang as --gcc-toolchain when generating thunks")
# 32-bit thunks require an i686 multilib sysroot in addition to the x86_64 one. Hosts that only have
# a 64-bit cross-toolchain can disable them; nothing 64-bit-guest-only depends on these.
option(BUILD_THUNKS_32BIT "Build the 32-bit guest thunk libraries" ON)
# Sysroot for everything built for the i686 guest: the 32-bit guest stub
# libraries and the 32-bit FEXLinuxTests. The x86_64 dev sysroot generally has
# no 32-bit libc/libgcc at all, so linking i686 objects against it fails with
# "unable to find library -lc". The FEX RootFS does ship them (Arch:
# usr/lib32), and it is what the guest links against at runtime anyway.
# Defaults to X86_DEV_ROOTFS so existing configurations are unchanged.
# Declared here, before unittests/ is added, so the FEXLinuxTests project sees
# it; it used to live inside the BUILD_THUNKS block below, which runs after
# unittests/, and the 32-bit tests were handed the 64-bit sysroot.
set(X86_DEV_ROOTFS_32 "${X86_DEV_ROOTFS}" CACHE PATH
    "Sysroot used to build the 32-bit guest stub libraries and 32-bit FEXLinuxTests")
# Second leg of the 64-bit ASM suite under FEX_SMCCHECKS=full (the tier the
# 64K host's FEX_HOSTPAGEMODE=degrade forces). Off by default so the test
# count on a 4K host is unchanged.
option(ENABLE_SMC_FULL_TESTS "Add a jit_500_smcfull variant of the 64-bit ASM tests (FEX_SMCCHECKS=full)" OFF)
set(DATA_DIRECTORY "" CACHE PATH "Global data directory (override)")
set(HOSTLIBS_DATA_DIRECTORY "" CACHE PATH "Global data directory (override)")

if (NOT DATA_DIRECTORY)
  set(DATA_DIRECTORY "${CMAKE_INSTALL_PREFIX}/share/fex-emu")
endif()

include(GNUInstallDirs)
if (NOT HOSTLIBS_DATA_DIRECTORY)
  set(HOSTLIBS_DATA_DIRECTORY "${CMAKE_INSTALL_FULL_LIBDIR}/fex-emu")
endif()

## Platform Checks ##
# Only 64-bit Linux and Windows are supported

# NB: SIZEOF_VOID_P is in bytes, not bits
# On 32-bit systems this is set to 4
if (NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
  message(FATAL_ERROR "Unsupported pointer size ${CMAKE_SIZEOF_VOID_P}."
    " FEX only supports 64-bit (8-byte pointer) systems."
    " If you believe this is in error, file an issue.")
elseif (NOT (WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux"))
  message(FATAL_ERROR "Unsupported system type ${CMAKE_SYSTEM_NAME}."
    " FEX only supports Linux and Windows."
    " If you believe this is in error, file an issue.")
endif()

## Compiler Checks ##
# GCC and MSVC are unsupported
if (CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
  message(FATAL_ERROR "FEX doesn't support GCC! Use Clang instead.")
elseif (MSVC)
  message(FATAL_ERROR "FEX doesn't support MSVC! Use Clang on MinGW instead.")
elseif (MINGW)
  message(STATUS "Building for MinGW")
  set(ENABLE_FEX_ALLOCATOR TRUE)
  set(ENABLE_JEMALLOC_GLIBC_ALLOC FALSE)
else ()
  message(STATUS "Clang version ${CMAKE_CXX_COMPILER_VERSION}")
  set(CLANG_MINIMUM_VERSION 13.0)
  if (CMAKE_CXX_COMPILER_VERSION VERSION_LESS ${CLANG_MINIMUM_VERSION})
    message(FATAL_ERROR "Clang version too old for FEX. Need at least ${CLANG_MINIMUM_VERSION} but has ${CMAKE_CXX_COMPILER_VERSION}")
  endif()
endif()

## Architecture Handling ##
string(TOLOWER ${CMAKE_SYSTEM_PROCESSOR} processor)
if (processor MATCHES "x86|amd64")
  option(ENABLE_X86_HOST_DEBUG "Enables compiling on x86_64 host" FALSE)
  if (NOT ENABLE_X86_HOST_DEBUG)
    message(FATAL_ERROR
      " FEX doesn't support compiling for x86-64 hosts!"
      " This is /only/ a supported configuration for FEX CI and nothing else!")
  else()
    message(STATUS "x86_64 debug build")
  endif()

  set(ARCHITECTURE_x86_64 1)
  add_compile_definitions(ARCHITECTURE_x86_64=1)
  set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -mcx16")
elseif (processor MATCHES "^aarch64|^arm64|^armv8\.*")
  set(ARCHITECTURE_arm64 1)
  add_compile_definitions(ARCHITECTURE_arm64=1)

  # arm64ec needs to define both arm64 and arm64ec
  if (processor MATCHES "^arm64ec")
    set(ARCHITECTURE_arm64ec 1)
    add_compile_definitions(ARCHITECTURE_arm64ec=1)
  endif()
elseif (processor MATCHES "^ppc64|^powerpc64")
  set(ARCHITECTURE_ppc64le 1)
  add_compile_definitions(ARCHITECTURE_ppc64le=1)
endif()

if (NOT (ARCHITECTURE_arm64 OR ARCHITECTURE_arm64ec OR ARCHITECTURE_x86_64 OR ARCHITECTURE_ppc64le))
  message(FATAL_ERROR "Unsupported processor type ${processor}."
    " If you believe this is in error, file an issue.")
endif()

if (BUILD_STEAM_SUPPORT)
  add_compile_definitions(FEX_STEAM_SUPPORT=1)
endif()

if (ENABLE_FEXCORE_PROFILER)
  add_compile_definitions(ENABLE_FEXCORE_PROFILER=1)
  string(TOUPPER "${FEXCORE_PROFILER_BACKEND}" FEXCORE_PROFILER_BACKEND)

  if (FEXCORE_PROFILER_BACKEND STREQUAL "GPUVIS")
    add_compile_definitions(FEXCORE_PROFILER_BACKEND=1)
  elseif (FEXCORE_PROFILER_BACKEND STREQUAL "TRACY")
    add_compile_definitions(FEXCORE_PROFILER_BACKEND=2)
    add_compile_definitions(TRACY_ENABLE=1)
    # Required so that Tracy will only start in the selected guest application
    add_compile_definitions(TRACY_MANUAL_LIFETIME=1)
    add_compile_definitions(TRACY_DELAYED_INIT=1)
    # This interferes with FEX's signal handling
    add_compile_definitions(TRACY_NO_CRASH_HANDLER=1)
    # Tracy can gather call stack samples in regular intervals, but this
    # isn't useful for us since it would usually sample opaque JIT code
    add_compile_definitions(TRACY_NO_SAMPLING=1)
    # This pulls in libbacktrace which allocators in global constructors (before FEX can set up its allocator hooks)
    add_compile_definitions(TRACY_NO_CALLSTACK=1)
    if (MINGW)
      message(FATAL_ERROR "Tracy profiler not supported on MinGW")
    endif()
  else()
    message(FATAL_ERROR "Unknown FEXCore profiler backend ${FEXCORE_PROFILER_BACKEND}")
  endif()
endif()

if (ENABLE_JEMALLOC_GLIBC_ALLOC AND ENABLE_GLIBC_ALLOCATOR_HOOK_FAULT)
  message(FATAL_ERROR "Can't have both glibc fault allocator and jemalloc glibc allocator enabled at the same time")
endif()

if (ENABLE_GLIBC_ALLOCATOR_HOOK_FAULT)
  add_compile_definitions(GLIBC_ALLOCATOR_FAULT=1)
endif()

# uninstall target
if(NOT TARGET uninstall)
  configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/Data/CMake/cmake_uninstall.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/cmake_uninstall.cmake"
    IMMEDIATE @ONLY)

  add_custom_target(uninstall
    COMMAND ${CMAKE_COMMAND} -P ${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/cmake_uninstall.cmake)
endif()

# These options are meant for package management
set(TUNE_CPU "native" CACHE STRING "Override the CPU the build is tuned for")
set(TUNE_ARCH "generic" CACHE STRING "Override the Arch the build is tuned for")
set(OVERRIDE_VERSION "detect" CACHE STRING "Override the FEX version")
set(OVERRIDE_HASH "detect" CACHE STRING "Override the FEX git hash")

get_property(IS_MULTI_CONFIG GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if (NOT IS_MULTI_CONFIG AND NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release
        CACHE STRING "Choose the type of build." FORCE)
    message(STATUS "No build type set, defaulting to a Release build")
endif()

string(TOUPPER "${CMAKE_BUILD_TYPE}" CMAKE_BUILD_TYPE)
if (CMAKE_BUILD_TYPE MATCHES "DEBUG")
  set(ENABLE_ASSERTIONS TRUE)
endif()

if (ENABLE_ASSERTIONS)
  message(STATUS "Assertions enabled")
  add_compile_definitions(ASSERTIONS_ENABLED=1)
endif()

if (ENABLE_GDB_SYMBOLS)
  message(STATUS "GDBSymbols support enabled")
  add_compile_definitions(GDB_SYMBOLS_ENABLED=1)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/Bin)
set(CMAKE_INCLUDE_CURRENT_DIR ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
cmake_policy(SET CMP0083 NEW) # Follow new PIE policy
include(CheckPIESupported)
check_pie_supported()

set(CMAKE_INTERPROCEDURAL_OPTIMIZATION ${ENABLE_LTO})

include(CheckCXXSourceCompiles)
set(CMAKE_REQUIRED_FLAGS "-std=c++11 -Wattributes -Werror=attributes")
check_cxx_source_compiles(
  "
  __attribute__((preserve_all))
  int Testy(int a, int b, int c, int d, int e, int f) {
  return a + b + c + d + e + f;
  }
  int main() {
  return Testy(0, 1, 2, 3, 4, 5);
  }"
  HAS_CLANG_PRESERVE_ALL)
unset(CMAKE_REQUIRED_FLAGS)
if (HAS_CLANG_PRESERVE_ALL)
  if (MINGW)
    message(STATUS "Ignoring broken clang::preserve_all support")
    set(HAS_CLANG_PRESERVE_ALL FALSE)
  else()
    message(STATUS "Has clang::preserve_all")
  endif()
endif()

if (ARCHITECTURE_arm64 AND HAS_CLANG_PRESERVE_ALL)
  add_compile_definitions("FEX_PRESERVE_ALL_ATTR=__attribute__((preserve_all))" "FEX_HAS_PRESERVE_ALL_ATTR=1")
else()
  add_compile_definitions("FEX_PRESERVE_ALL_ATTR=" "FEX_HAS_PRESERVE_ALL_ATTR=0")
endif()

check_cxx_source_compiles(
  "
  #define _GNU_SOURCE
  #include <errno.h>
  int main() {
  return program_invocation_name == nullptr;
  }"
  HAS_PROGRAM_INVOCATION_NAME)
add_compile_definitions("HAS_PROGRAM_INVOCATION_NAME=${HAS_PROGRAM_INVOCATION_NAME}")

if (ENABLE_VIXL_SIMULATOR)
  # We can run the simulator on both x86-64 or AArch64 hosts
  add_compile_definitions(VIXL_SIMULATOR=1 VIXL_INCLUDE_SIMULATOR_AARCH64=1)
endif()

if (ENABLE_CCACHE)
  find_program(CCACHE_PROGRAM ccache)
  if(CCACHE_PROGRAM)
    message(STATUS "CCache enabled")
    set_property(GLOBAL PROPERTY RULE_LAUNCH_COMPILE "${CCACHE_PROGRAM}")
  endif()
endif()

if (ENABLE_XRAY)
  add_compile_options(-fxray-instrument)
  link_libraries(-fxray-instrument)
endif()

if (ENABLE_COMPILE_TIME_TRACE)
  add_compile_options(-ftime-trace)
  link_libraries(-ftime-trace)
endif()

set(PTHREAD_LIB pthread)

if (USE_LINKER)
  message(STATUS "Overriding linker to: ${USE_LINKER}")
  add_link_options("-fuse-ld=${USE_LINKER}")
endif()

if (ENABLE_LIBCXX)
  message(WARNING "This is an unsupported configuration and should only be used for testing")
  set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -std=c++11 -stdlib=libc++")
  set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -stdlib=libc++ -lc++abi")
endif()

if (NOT ENABLE_OFFLINE_TELEMETRY)
  # Disable FEX offline telemetry entirely if asked
  add_compile_definitions(FEX_DISABLE_TELEMETRY=1)
endif()

if (NOT ENABLE_JIT_OPSIZE_PROFILE)
  # Compile the PPC64LE JIT op-size profiler out entirely. When enabled at
  # build time it is still runtime-off unless FEX_JITOPSIZEPROFILE=1.
  add_compile_definitions(FEX_DISABLE_JIT_OPSIZE_PROFILE=1)
endif()

if (ENABLE_UBSAN)
  # See https://github.com/FEX-Emu/FEX/pull/4494#issuecomment-2800608944
  # and related discussion for the use of -fno-sanitize=alignment -fno-sanitize=function
  # with UBSAN.
  # alignment: we don't follow a strict alignment policy, for example IR uses packed structs
  # that are regularly access unaligned.
  # function: syscalls cast function pointers to void (*)(unsigned long...), causing warnings
  # related to this access.
  add_compile_definitions(ENABLE_UBSAN=1)
  add_compile_options(-fno-omit-frame-pointer -fsanitize=undefined -fno-sanitize=alignment -fno-sanitize=function -fno-sanitize-recover=undefined)
  link_libraries(-fno-omit-frame-pointer -fsanitize=undefined -fno-sanitize=alignment -fno-sanitize=function -fno-sanitize-recover=undefined)
endif()

if (ENABLE_ASAN)
  add_compile_definitions(ENABLE_ASAN=1)
  add_compile_options(-fno-omit-frame-pointer -fsanitize=address -fsanitize-address-use-after-scope)
  link_libraries(-fno-omit-frame-pointer -fsanitize=address -fsanitize-address-use-after-scope)
endif()

if (ENABLE_TSAN)
  add_compile_options(-fno-omit-frame-pointer -fsanitize=thread)
  link_libraries(-fno-omit-frame-pointer -fsanitize=thread)
endif()

if (ENABLE_COVERAGE)
  add_compile_options(-fprofile-instr-generate -fcoverage-mapping)
  link_libraries(-fprofile-instr-generate -fcoverage-mapping)
endif()

if (ENABLE_JEMALLOC_GLIBC_ALLOC)
  # The glibc jemalloc subproject which hooks the glibc allocator.
  # Required for thunks to work.
  # All host native libraries will use this allocator, while *most* other FEX internal allocations will use the other jemalloc allocator.
  add_subdirectory(External/jemalloc_glibc/)
elseif (NOT MINGW)
  message(STATUS
    " jemalloc glibc allocator disabled!\n"
    " This is not a recommended configuration!\n"
    " This will very explicitly break thunk execution!\n"
    " Use at your own risk!")
endif()

if (ENABLE_FEX_ALLOCATOR)
  # The rpmalloc subproject that all FEXCore fextl objects allocate through.
  add_subdirectory(External/rpmalloc/)
elseif (NOT MINGW)
  message (STATUS
    " FEX allocator is disabled!\n"
    " This is not a recommended configuration!\n"
    " This will very explicitly break 32-bit application execution!\n"
    " Use at your own risk!")
endif()

if (USE_PDB_DEBUGINFO)
  add_compile_options(-g -gcodeview)
  add_link_options(-g -Wl,--pdb=)
endif()

set(CMAKE_CXX_FLAGS_RELWITHDEBINFO "${CMAKE_CXX_FLAGS_RELWITHDEBINFO} -fno-omit-frame-pointer")
set(CMAKE_LINKER_FLAGS_RELWITHDEBINFO "${CMAKE_LINKER_FLAGS_RELWITHDEBINFO} -fno-omit-frame-pointer")

set(CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE} -fomit-frame-pointer")
set(CMAKE_LINKER_FLAGS_RELEASE "${CMAKE_LINKER_FLAGS_RELEASE} -fomit-frame-pointer")

## Modules ##
list(APPEND CMAKE_MODULE_PATH ${CMAKE_SOURCE_DIR}/Data/CMake/)

include(LinkerGC)

## Externals ##

find_package(unordered_dense QUIET CONFIG)
if (NOT unordered_dense_FOUND)
  add_subdirectory(External/unordered_dense)
endif()

include(CTest)
if (BUILD_TESTING OR ENABLE_VIXL_DISASSEMBLER OR ENABLE_VIXL_SIMULATOR)
  add_subdirectory(External/vixl/)
endif()

if (ENABLE_ZYDIS)
  find_package(Zycore 1.5 MODULE QUIET)
  find_package(Zydis 4.0 MODULE QUIET)

  if (TARGET Zydis::Zydis AND TARGET Zycore::Zycore)
    message(STATUS "Using system Zydis")
  else()
    set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
    set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)

    message(STATUS "Using bundled Zydis")
    add_subdirectory(External/zydis/)
  endif()
endif()

if (ENABLE_FEXCORE_PROFILER AND FEXCORE_PROFILER_BACKEND STREQUAL "TRACY")
  add_subdirectory(External/tracy)
endif()

find_package(Python 3.9 REQUIRED COMPONENTS Interpreter)

set(BUILD_SHARED_LIBS OFF)

if (NOT CMAKE_CROSSCOMPILING)
  find_package(xxhash MODULE QUIET)
endif()

if (NOT TARGET xxHash::xxhash)
  set(XXHASH_BUNDLED_MODE TRUE)
  set(XXHASH_BUILD_XXHSUM FALSE)
  add_subdirectory(External/xxhash/cmake_unofficial/)
endif()

add_compile_options(-Wno-trigraphs)
add_compile_definitions(GLOBAL_DATA_DIRECTORY="${DATA_DIRECTORY}/")

if (BUILD_TESTING)
  find_package(Catch2 3 QUIET)
  if (NOT Catch2_FOUND)
    add_subdirectory(External/Catch2/)

    # Pull in catch_discover_tests definition
    list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/External/Catch2/contrib/")
  endif()

  include(Catch)
else ()
  # Override any previously generated test list to avoid running stale test binaries
  file(GENERATE OUTPUT CTestTestfile.cmake CONTENT "# No tests since BUILD_TESTING is disabled")
endif()

find_package(fmt QUIET)
if (NOT fmt_FOUND)
  # Disable fmt install
  set(FMT_INSTALL OFF)
  add_subdirectory(External/fmt/)
endif()

find_package(range-v3 QUIET)
if (NOT range-v3_FOUND)
  add_subdirectory(External/range-v3/)
  target_compile_definitions(range-v3 INTERFACE RANGES_DISABLE_DEPRECATED_WARNINGS)
endif()

add_subdirectory(External/tiny-json/)

include_directories(Source/)
include_directories("${CMAKE_BINARY_DIR}/Source/")

include(CheckCXXCompilerFlag)

# Add in diagnostic colours if the option is available.
# Ninja code generator will kill colours if this isn't here
check_cxx_compiler_flag(-fdiagnostics-color=always GCC_COLOR)
check_cxx_compiler_flag(-fcolor-diagnostics CLANG_COLOR)
check_cxx_compiler_flag(-Wno-deprecated-enum-enum-conversion ENUM_ENUM_WARNING)

if (GCC_COLOR)
  add_compile_options(-fdiagnostics-color=always)
endif()
if (CLANG_COLOR)
  add_compile_options(-fcolor-diagnostics)
endif()

if(ENUM_ENUM_WARNING)
  add_compile_options(-Wno-deprecated-enum-enum-conversion)
endif()

# GCC enables -Wchanges-meaning by default and treats some cases as an error
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
  add_compile_options(-Wno-error=changes-meaning)
endif()

if(ENABLE_WERROR OR ENABLE_STRICT_WERROR)
  add_compile_options(-Werror)
  if (NOT ENABLE_STRICT_WERROR)
    # Disable some Werror that can add frustration when developing
    add_compile_options(-Wno-error=unused-variable)
  endif()
endif()

set(FEX_TUNE_COMPILE_FLAGS)
if (NOT TUNE_ARCH STREQUAL "generic")
  check_cxx_compiler_flag("-march=${TUNE_ARCH}" COMPILER_SUPPORTS_ARCH_TYPE)
  if(COMPILER_SUPPORTS_ARCH_TYPE)
    list(APPEND FEX_TUNE_COMPILE_FLAGS "-march=${TUNE_ARCH}")
  else()
    message(FATAL_ERROR "Trying to compile arch type '${TUNE_ARCH}' but the compiler doesn't support this")
  endif()
endif()

if (TUNE_CPU STREQUAL "native")
  check_cxx_compiler_flag("-march=native" COMPILER_SUPPORTS_MARCH_NATIVE)
  if(COMPILER_SUPPORTS_MARCH_NATIVE)
    list(APPEND FEX_TUNE_COMPILE_FLAGS "-march=native")
  endif()
elseif (NOT TUNE_CPU STREQUAL "none")
  check_cxx_compiler_flag("-mcpu=${TUNE_CPU}" COMPILER_SUPPORTS_CPU_TYPE)
  if(COMPILER_SUPPORTS_CPU_TYPE)
    list(APPEND FEX_TUNE_COMPILE_FLAGS "-mcpu=${TUNE_CPU}")
  else()
    message(FATAL_ERROR "Trying to compile cpu type '${TUNE_CPU}' but the compiler doesn't support this")
  endif()
endif()

# FEX build identity (GIT_DESCRIBE_STRING / GIT_HASH / GIT_HASH_ARRAY).
#
# The detection logic lives in Scripts/GenerateGitVersion.cmake so that the
# configure-time run below and the build-time `git_version_header` target
# (FEXCore/CMakeLists.txt) share one implementation. If they diverged, the
# generated header would be rewritten on every build and cascade a rebuild.
#
# This configure-time run also writes ${CMAKE_BINARY_DIR}/generated/git_version.h,
# so the header always exists before anything compiles, and leaves GIT_HASH /
# GIT_DESCRIBE_STRING set for Source/Steam/VERSIONS.txt.in.
#
# OVERRIDE_VERSION / OVERRIDE_HASH remain the escape hatch for reproducible and
# release builds; with OVERRIDE_HASH set to anything but "detect" no git command
# is run at configure or build time.
find_package(Git)

set(GIT_VERSION_INPUT "${CMAKE_CURRENT_SOURCE_DIR}/FEXCore/include/git_version.h.in")
set(GIT_VERSION_OUTPUT "${CMAKE_BINARY_DIR}/generated/git_version.h")
set(GIT_VERSION_SCRIPT "${CMAKE_CURRENT_SOURCE_DIR}/Scripts/GenerateGitVersion.cmake")
set(FEX_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")

include("${GIT_VERSION_SCRIPT}")

message(STATUS "FEX version: ${GIT_DESCRIBE_STRING}")
if (GIT_VERSION_DIRTY)
  message(STATUS "FEX commit (dirty-derived): ${GIT_HASH}")
else()
  message(STATUS "FEX commit: ${GIT_HASH}")
endif()

if (ENABLE_IWYU)
  find_program(IWYU_EXE
    NAMES iwyu include-what-you-use)
  if (IWYU_EXE)
    message(STATUS "IWYU enabled")
    set(CMAKE_CXX_INCLUDE_WHAT_YOU_USE "${IWYU_EXE}")
  endif()
endif()

add_compile_options(-Wall)

if (BUILD_TESTING)
  message(STATUS "Unit tests are enabled")

  set(TEST_JOB_COUNT "" CACHE STRING "Override number of parallel jobs to use while running tests")
  if (TEST_JOB_COUNT)
    message(STATUS "Running tests with ${TEST_JOB_COUNT} jobs")
  elseif(CMAKE_VERSION VERSION_LESS "3.29")
    execute_process(COMMAND "nproc" OUTPUT_STRIP_TRAILING_WHITESPACE OUTPUT_VARIABLE TEST_JOB_COUNT)
  endif()
  set(TEST_JOB_FLAG "-j${TEST_JOB_COUNT}")
endif()

add_subdirectory(External/SoftFloat-3e/)
add_subdirectory(External/cephes/)
add_subdirectory(FEXHeaderUtils/)
add_subdirectory(CodeEmitter/)
add_subdirectory(FEXCore/)

if ((ARCHITECTURE_arm64 OR ARCHITECTURE_ppc64le) AND NOT MINGW AND NOT BUILD_STEAM_SUPPORT)
  # Binfmt_misc files must be installed prior to Source/ installs
  add_subdirectory(Data/binfmts/)
endif()

add_subdirectory(Source/)

if (NOT BUILD_STEAM_SUPPORT)
  add_subdirectory(Data/AppConfig/)
endif()

# Install the ThunksDB file
file(GLOB CONFIG_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/Data/*.json)

# Any application configuration json file gets installed
foreach(CONFIG_SRC ${CONFIG_SOURCES})
  install(FILES ${CONFIG_SRC}
    DESTINATION ${DATA_DIRECTORY}/
    COMPONENT Runtime)
endforeach()

if (BUILD_TESTING)
  add_subdirectory(unittests/)
endif()

if (BUILD_THUNKS)
  set(FEX_PROJECT_SOURCE_DIR ${PROJECT_SOURCE_DIR})

  # ArchPOWER packages a full x86_64 cross toolchain
  # (x86_64-pc-linux-gnu-{gcc,glibc}). When no explicit X86_DEV_ROOTFS was
  # given, use its sysroot everywhere one is needed: thunkgen's x86 interface
  # parses (host and guest side) and the guest-libs builds. Thunkgen output
  # against it validated byte-identical to a full ct-ng x86 sysroot for every
  # interface at both bitnesses (2026-08-10).
  set(THUNKGEN_X86_CROSS_CXX_DIR "")
  # "/" is the cache default, meaning "nothing configured".
  if ((NOT X86_DEV_ROOTFS OR X86_DEV_ROOTFS STREQUAL "/") AND EXISTS "/usr/x86_64-pc-linux-gnu/usr/include/gnu/stubs.h")
    file(GLOB _X86_CROSS_CXX_DIRS /usr/x86_64-pc-linux-gnu/include/c++/*)
    foreach(_d ${_X86_CROSS_CXX_DIRS})
      if (EXISTS "${_d}/x86_64-pc-linux-gnu/bits/c++config.h")
        set(X86_DEV_ROOTFS "/usr/x86_64-pc-linux-gnu")
        set(THUNKGEN_X86_CROSS_CXX_DIR "${_d}")
        message(STATUS "Thunks: using the x86_64-pc-linux-gnu cross toolchain (sysroot + ${_d})")
        break()
      endif()
    endforeach()
  endif()

  # Declared here (rather than at first use below) so the Generator decision
  # can see them.
  option(BUILD_GUEST_THUNKS "Build x86_64 guest stub libraries via ExternalProject" ON)
  option(BUILD_GUEST_THUNKS_32 "Build 32-bit guest stub libraries via ExternalProject" ON)

  # With pre-generated host .inl files and no guest-side builds, nothing runs
  # the generator, so don't require libclang for it.
  set(THUNKGEN_PREGEN_DIR "" CACHE PATH
      "Directory of pre-generated thunkgen host .inl files; skips the x86 interface parse")
  if (NOT THUNKGEN_PREGEN_DIR OR BUILD_GUEST_THUNKS OR BUILD_GUEST_THUNKS_32)
    add_subdirectory(ThunkLibs/Generator)
  endif()

  # Thunk targets for both host libraries and IDE integration
  add_subdirectory(ThunkLibs/HostLibs)

  # Thunk targets for IDE integration of guest code, only.
  #
  # These compile the guest stub sources with the *host* toolchain. The stubs
  # contain the x86 `0f 3f` thunk trampolines, so on a non-x86 host the host
  # assembler rejects them outright ("branch target not a multiple of four" on
  # PPC64LE). They are only ever built for editor/IDE indexing, so skip them
  # rather than let them break `ninja all`. The real guest stubs are built by
  # the guest-libs ExternalProject below.
  if (CMAKE_HOST_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64|i.86)$")
    add_subdirectory(ThunkLibs/GuestLibs)
  else()
    message(STATUS "Skipping guest-thunk IDE targets: host ${CMAKE_HOST_SYSTEM_PROCESSOR} cannot assemble x86 thunk trampolines")
  endif()

  # The guest-side stub libraries are optionally cross-built here. Disable on
  # hosts without an x86_64 cross-compile chain and ship pre-built guest stubs
  # separately. The 32-bit stubs need a separate i686 cross chain, which is
  # far less widely packaged than the x86_64 one (e.g. Arch on POWER8 ships
  # x86_64-pc-linux-gnu but no i686-linux-gnu), so it is independently
  # switchable: a missing i686 chain doesn't take the 64-bit thunks down with
  # it. Both option() declarations moved up next to the Generator decision.

  # The guest stubs are built with gcc even when the host thunks use clang.
  #
  # ThunkLibs/include/common/Guest.h has to make the generated fexfn_pack_
  # symbols non-static under clang (it can't alias to a static function), so a
  # clang-built stub exports ~2400 extra symbols -- every fexfn_pack_gl*, plus
  # bcmp, __cxa_begin_catch and assorted libstdc++ instantiations. The stub is
  # dlopen'd as libGL.so.1 with RTLD_GLOBAL, so those land in the guest's
  # global symbol namespace and Grimrock segfaults during GL setup. The
  # gcc-built stub keeps them static and runs fine. Decouple the two rather
  # than force the host thunks off clang as well.
  # ThunkLibs/include/common/Guest.h marks FEX_PACKFN_LINKAGE hidden under
  # clang and GuestLibs links with --exclude-libs,ALL so neither fexfn_pack_*
  # nor static C++ runtime helpers leak into RTLD_GLOBAL namespaces.
  set(ENABLE_CLANG_GUEST_THUNKS ${ENABLE_CLANG_THUNKS} CACHE BOOL
      "Build the guest stub libraries with clang instead of gcc")

  # The 32-bit guest stubs need their own switch. toolchain_x86_32.cmake's gcc
  # branch hardcodes the Debian triple x86_64-linux-gnu-gcc and needs 32-bit
  # multilib; a ppc64le Arch host has neither (its cross-gcc is
  # x86_64-pc-linux-gnu and cannot -m32), so gcc cannot build these at all
  # there. clang can, via -target i686-linux-gnu plus the rootfs sysroot.
  #
  # Kept separate from ENABLE_CLANG_GUEST_THUNKS because turning that on also
  # switches the 64-bit stubs, and the 64-bit toolchain then feeds clang-only
  # flags such as -target to gcc and fails the whole guest-libs build.
  set(ENABLE_CLANG_GUEST_THUNKS_32 ${ENABLE_CLANG_GUEST_THUNKS} CACHE BOOL
      "Build the 32-bit guest stub libraries with clang instead of gcc")

  # X86_DEV_ROOTFS_32 (the sysroot for the 32-bit guest stubs) is declared at
  # the top of this file, next to X86_DEV_ROOTFS.
  if (BUILD_GUEST_THUNKS)
    # Thunk targets for guest libraries
    include(ExternalProject)
    ExternalProject_Add(guest-libs
      PREFIX guest-libs
      SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/ThunkLibs/GuestLibs"
      BINARY_DIR "Guest"
      CMAKE_ARGS
        "-DBITNESS=64"
        "-DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE}"
        "-DBUILD_FEX_LINUX_TESTS=${BUILD_FEX_LINUX_TESTS}"
        "-DENABLE_CLANG_THUNKS=${ENABLE_CLANG_GUEST_THUNKS}"
        "-DCMAKE_TOOLCHAIN_FILE:FILEPATH=${X86_64_TOOLCHAIN_FILE}"
        "-DCMAKE_INSTALL_PREFIX=${CMAKE_INSTALL_PREFIX}"
        "-DFEX_PROJECT_SOURCE_DIR=${FEX_PROJECT_SOURCE_DIR}"
        "-DGENERATOR_EXE=$<TARGET_FILE:thunkgen>"
        "-DX86_DEV_ROOTFS=${X86_DEV_ROOTFS}"
        "-DX86_DEV_GCC_TOOLCHAIN=${X86_DEV_GCC_TOOLCHAIN}"
        "-DTHUNKGEN_X86_CROSS_CXX_DIR=${THUNKGEN_X86_CROSS_CXX_DIR}"
        # The inner configure runs during the outer build and would otherwise
        # absorb HOST toolchain flags from the environment (makepkg exports
        # CFLAGS=-mcpu=power8..., which the x86 cross gcc rejects). Guest code
        # gets its flags from the toolchain file and the build type only.
        "-DCMAKE_C_FLAGS="
        "-DCMAKE_CXX_FLAGS="
        "-DCMAKE_EXE_LINKER_FLAGS="
        "-DCMAKE_SHARED_LINKER_FLAGS="
        "-DCMAKE_MODULE_LINKER_FLAGS="
      INSTALL_COMMAND ""
      BUILD_ALWAYS ON
      DEPENDS thunkgen)

    if (BUILD_GUEST_THUNKS_32)
    ExternalProject_Add(guest-libs-32
      PREFIX guest-libs-32
      SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/ThunkLibs/GuestLibs"
      BINARY_DIR "Guest_32"
      CMAKE_ARGS
        "-DBITNESS=32"
        "-DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE}"
        "-DBUILD_FEX_LINUX_TESTS=${BUILD_FEX_LINUX_TESTS}"
        "-DENABLE_CLANG_THUNKS=${ENABLE_CLANG_GUEST_THUNKS_32}"
        "-DCMAKE_TOOLCHAIN_FILE:FILEPATH=${X86_32_TOOLCHAIN_FILE}"
        "-DCMAKE_INSTALL_PREFIX=${CMAKE_INSTALL_PREFIX}"
        "-DFEX_PROJECT_SOURCE_DIR=${FEX_PROJECT_SOURCE_DIR}"
        "-DGENERATOR_EXE=$<TARGET_FILE:thunkgen>"
        "-DX86_DEV_ROOTFS=${X86_DEV_ROOTFS_32}"
        "-DX86_DEV_GCC_TOOLCHAIN=${X86_DEV_GCC_TOOLCHAIN}"
        # Same environment isolation as guest-libs above.
        "-DCMAKE_C_FLAGS="
        "-DCMAKE_CXX_FLAGS="
        "-DCMAKE_EXE_LINKER_FLAGS="
        "-DCMAKE_SHARED_LINKER_FLAGS="
        "-DCMAKE_MODULE_LINKER_FLAGS="
      INSTALL_COMMAND ""
      BUILD_ALWAYS ON
      DEPENDS thunkgen)
    endif()

    install(
      CODE "message(\"-- Installing: guest-libs\")"
      CODE "
        execute_process(COMMAND ${CMAKE_COMMAND} --build . --target install
          WORKING_DIRECTORY ${CMAKE_BINARY_DIR}/Guest
          COMMAND_ERROR_IS_FATAL ANY)"
      COMPONENT Runtime)

    add_custom_target(uninstall_guest-libs
      COMMAND ${CMAKE_COMMAND} "--build" "." "--target" "uninstall"
      WORKING_DIRECTORY ${CMAKE_BINARY_DIR}/Guest)
    add_dependencies(uninstall uninstall_guest-libs)

    if (BUILD_GUEST_THUNKS_32)
      install(
        CODE "message(\"-- Installing: guest-libs-32\")"
        CODE "
          execute_process(COMMAND ${CMAKE_COMMAND} --build . --target install
            WORKING_DIRECTORY ${CMAKE_BINARY_DIR}/Guest_32
            COMMAND_ERROR_IS_FATAL ANY)"
        COMPONENT Runtime)

      add_custom_target(uninstall_guest-libs-32
        COMMAND ${CMAKE_COMMAND} "--build" "." "--target" "uninstall"
        WORKING_DIRECTORY ${CMAKE_BINARY_DIR}/Guest_32)
      add_dependencies(uninstall uninstall_guest-libs-32)
    endif()
  endif()
endif()

if (NOT MINGW AND BUILD_STEAM_SUPPORT)
  add_subdirectory(Source/Steam/)
endif()

# Order the build-time git_version.h refresh ahead of the translation units
# that #include it. Ninja gets the real dependency from the compiler-emitted
# depfile, so a changed hash rebuilds these regardless; this edge is what makes
# a *clean* build order the generation before the first compile.
#
# Nine translation units include git_version.h, across five targets:
#   FEXCore_object  FEXCore/Source/Interface/Core/CodeCache.cpp
#                   FEXCore/Source/Interface/Core/CPUID.cpp
#   Common          Source/Common/SHMStats.cpp
#   LinuxEmulation  Source/Tools/LinuxEmulation/LinuxSyscalls/EmulatedFiles/EmulatedFiles.cpp
#                   Source/Tools/LinuxEmulation/LinuxSyscalls/Syscalls/Info.cpp
#                   Source/Tools/LinuxEmulation/LinuxSyscalls/ThreadManager.cpp
#                   Source/Tools/LinuxEmulation/LinuxSyscalls/x32/Info.cpp
#   FEXGetConfig    Source/Tools/FEXGetConfig/Main.cpp
#   FEXServer       Source/Tools/FEXServer/ArgumentLoader.cpp
#
# Guarded with if(TARGET) because everything under Source/Tools/ is skipped on
# MINGW. If a consumer is ever added, add its target here; the configure-time
# generation in Scripts/GenerateGitVersion.cmake keeps a missing edge from
# breaking the build, it just costs that TU a stale hash until the next cmake.
foreach (GIT_VERSION_CONSUMER FEXCore_object Common LinuxEmulation FEXGetConfig FEXServer)
  if (TARGET ${GIT_VERSION_CONSUMER})
    add_dependencies(${GIT_VERSION_CONSUMER} git_version_header)
  endif()
endforeach()
