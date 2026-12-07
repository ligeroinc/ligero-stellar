cmake_minimum_required(VERSION 3.24)

project(LigeroVM C CXX)

set(CMAKE_MODULE_PATH ${PROJECT_SOURCE_DIR}/cmake)

set(CMAKE_CXX_STANDARD 26)

include(FetchContent)

FetchContent_Declare(
  json
  URL https://github.com/nlohmann/json/releases/download/v3.12.0/json.tar.xz
  URL_HASH SHA256=42f6e95cad6ec532fd372391373363b62a14af6d771056dbfc86160e6dfff7aa)

FetchContent_MakeAvailable(json)

# Use the NEW behavior for CMP0167 (CMake ≥3.29):
# ensures that try_compile() respects COMPILE_OPTIONS and LINK_OPTIONS.
# Guarded with if(POLICY) for compatibility with older CMake versions.
if(POLICY CMP0167)
  cmake_policy(SET CMP0167 NEW)
endif()

# Use NEW behavior for CMP0144 (CMake ≥3.27):
# allows find_package() to honor upper-case <PKG>_ROOT environment variables
# (e.g. BOOST_ROOT) in addition to the lowercase CMake variables.
# Guarded with if(POLICY) for compatibility with older CMake versions.
if(POLICY CMP0144)
  cmake_policy(SET CMP0144 NEW)
endif()


if(EMSCRIPTEN)
  # Emscripten restricts find_package to the sysroot, so neither CONFIG
  # nor MODULE mode can locate protobuf in wasm-libs.  Create the targets
  # and variables that protobuf_generate() and linking need manually.
  include(FindProtobuf)          # load protobuf_generate() function only
  set(Protobuf_FOUND TRUE)
  set(Protobuf_INCLUDE_DIRS "${CMAKE_PREFIX_PATH}/include")
  if(NOT TARGET protobuf::libprotobuf)
    add_library(protobuf::libprotobuf STATIC IMPORTED)
  endif()
  set_target_properties(protobuf::libprotobuf PROPERTIES
    IMPORTED_LOCATION "${CMAKE_PREFIX_PATH}/lib/libprotobuf.a"
    INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_PREFIX_PATH}/include")
else()
  # Native: try CONFIG first (developer-built protobuf), fall back to
  # CMake's FindProtobuf module (apt libprotobuf-dev).
  find_package(Protobuf CONFIG QUIET)
  if(NOT Protobuf_FOUND)
    find_package(Protobuf REQUIRED)
  endif()
endif()

# Cross-compiled protobuf (wasm-libs) omits protoc; create the imported
# target from the host executable so protobuf_generate() works.
if(NOT TARGET protobuf::protoc AND Protobuf_PROTOC_EXECUTABLE)
  add_executable(protobuf::protoc IMPORTED)
  set_target_properties(protobuf::protoc PROPERTIES
    IMPORTED_LOCATION "${Protobuf_PROTOC_EXECUTABLE}")
endif()

if (NOT "${CMAKE_BUILD_TYPE}" STREQUAL "Web")
  find_package(ZLIB    REQUIRED)
  find_package(GMP     REQUIRED)
  find_package(OpenSSL REQUIRED)
  find_package(Boost
    COMPONENTS random log exception program_options iostreams
    REQUIRED)
  find_package(Dawn REQUIRED)
  find_package(wabt REQUIRED)

  # Note: Dawn_INCLUDE_DIRS is not set by modern Dawn CMake config
  # Include directories are automatically provided via the dawn::webgpu_dawn imported target
  include_directories(${Boost_INCLUDE_DIRS})
endif()

# ==============================================================================
# Configure WGSL Shaders
# ==============================================================================
set(LIGETRON_WGSL_BIGINT_HEADER     "${CMAKE_SOURCE_DIR}/shader/bigint.wgsl.in")
set(LIGETRON_WGSL_BN254FR_HEADER    "${CMAKE_SOURCE_DIR}/shader/bn254fr.wgsl.in")
set(LIGETRON_WGSL_KERNELS_TEMPLATE  "${CMAKE_SOURCE_DIR}/shader/kernels.wgsl.in")
set(LIGETRON_WGSL_SHA256_KERNEL     "${CMAKE_SOURCE_DIR}/shader/sha256.wgsl")
set(LIGETRON_WGSL_HYBRID_TESTS      "${CMAKE_SOURCE_DIR}/shader/hybrid_tests.wgsl.in")
set(LIGETRON_WGSL_HYBRID_POSEIDON   "${CMAKE_SOURCE_DIR}/shader/hybrid_poseidon.wgsl.in")

# Tell CMake to monitor shader changes at build-time
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS 
  "${LIGETRON_WGSL_BIGINT_HEADER}" 
  "${LIGETRON_WGSL_BN254FR_HEADER}"
  "${LIGETRON_WGSL_KERNELS_TEMPLATE}"
  "${LIGETRON_WGSL_SHA256_KERNEL}"
  "${LIGETRON_WGSL_HYBRID_TESTS}"
  "${LIGETRON_WGSL_HYBRID_POSEIDON}"
)

file(READ "${LIGETRON_WGSL_BIGINT_HEADER}"  LIGETRON_WGSL_BIGINT_CONTENT)
file(READ "${LIGETRON_WGSL_BN254FR_HEADER}" LIGETRON_WGSL_BN254FR_CONTENT)

configure_file(
  "${LIGETRON_WGSL_KERNELS_TEMPLATE}"
  "${CMAKE_CURRENT_BINARY_DIR}/shader/bignum.wgsl"
  @ONLY
)

configure_file(
  "${LIGETRON_WGSL_SHA256_KERNEL}"
  "${CMAKE_CURRENT_BINARY_DIR}/shader/sha256.wgsl"
  COPYONLY
)

configure_file(
  "${LIGETRON_WGSL_HYBRID_TESTS}"
  "${CMAKE_CURRENT_BINARY_DIR}/shader/hybrid_tests.wgsl"
  @ONLY
)

configure_file(
  "${LIGETRON_WGSL_HYBRID_POSEIDON}"
  "${CMAKE_CURRENT_BINARY_DIR}/shader/hybrid_poseidon.wgsl"
  @ONLY
)

# ==============================================================================
# Generate Version Tags
# ==============================================================================
execute_process(
  COMMAND git rev-parse --abbrev-ref HEAD
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
  OUTPUT_VARIABLE GIT_BRANCH
  OUTPUT_STRIP_TRAILING_WHITESPACE)

execute_process(
  COMMAND git rev-parse HEAD
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
  OUTPUT_VARIABLE GIT_COMMIT_HASH
  OUTPUT_STRIP_TRAILING_WHITESPACE)

file(READ "${CMAKE_SOURCE_DIR}/VERSION" LIGETRON_VERSION)
string(STRIP "${LIGETRON_VERSION}" LIGETRON_VERSION)
string(REGEX MATCH "^([0-9]+)\\.([0-9]+)\\.([0-9]+)" _ ${LIGETRON_VERSION})
set(LIGETRON_VERSION_MAJOR ${CMAKE_MATCH_1})
set(LIGETRON_VERSION_MINOR ${CMAKE_MATCH_2})
set(LIGETRON_VERSION_PATCH ${CMAKE_MATCH_3})

add_compile_definitions(
  LIGETRON_VERSION_MAJOR=${LIGETRON_VERSION_MAJOR}
  LIGETRON_VERSION_MINOR=${LIGETRON_VERSION_MINOR}
  LIGETRON_VERSION_PATCH=${LIGETRON_VERSION_PATCH}
  LIGETRON_GIT_BRANCH="${GIT_BRANCH}"
  LIGETRON_GIT_COMMIT_HASH="${GIT_COMMIT_HASH}")

if("${CMAKE_BUILD_TYPE}" STREQUAL "Web")
  option(LIGETRON_BROWSER_PTHREADS "Use a browser worker pool for CPU proof work" OFF)
  if(LIGETRON_BROWSER_PTHREADS)
    add_compile_options(-pthread)
    add_link_options(-pthread)
  endif()
  set(CMAKE_FIND_LIBRARY_SUFFIXES ".a")

  file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/pack")
  file(COPY "${CMAKE_BINARY_DIR}/shader" DESTINATION "${CMAKE_BINARY_DIR}/pack")

  add_compile_definitions(NDEBUG)
  add_compile_options(-O3 -mbulk-memory -sUSE_ZLIB=1 --use-port=emdawnwebgpu)
  add_link_options(
    --use-port=emdawnwebgpu
    -sUSE_ZLIB=1
    -sERROR_ON_UNDEFINED_SYMBOLS=0
    -sTOTAL_STACK=2MB
    -sINITIAL_MEMORY=256MB
    -sALLOW_MEMORY_GROWTH)
  add_link_options(-sINVOKE_RUN=0 -sEXPORTED_RUNTIME_METHODS=['FS','callMain'])
  add_link_options(--preload-file "${CMAKE_BINARY_DIR}/pack@/")

  if (ZKPLATFORM)
    add_link_options(-sENVIRONMENT=worker,node)
  else()
    set(CMAKE_EXECUTABLE_SUFFIX ".html")
    add_link_options(--emrun)
    # Per-target shell files are set below on webgpu_prover / webgpu_verifier
  endif()

  add_link_options(
    -sASYNCIFY=1
    -sASYNCIFY_STACK_SIZE=4194304
  )

  # Create validated imported targets for wasm-libs dependencies.
  # To add a new wasm dependency: add the .a to wasm-libs, add its name here.
  foreach(_lib gmp gmpxx ssl crypto wabt
               boost_iostreams boost_unit_test_framework)
    set(_lib_path "${CMAKE_PREFIX_PATH}/lib/lib${_lib}.a")
    if(NOT EXISTS "${_lib_path}")
      message(FATAL_ERROR "wasm-libs missing: lib${_lib}.a in ${CMAKE_PREFIX_PATH}/lib/")
    endif()
    add_library(wasm::${_lib} STATIC IMPORTED)
    set_target_properties(wasm::${_lib} PROPERTIES
      IMPORTED_LOCATION "${_lib_path}")
  endforeach()

else()
  if("${CMAKE_BUILD_TYPE}" STREQUAL "Debug")
    add_compile_options(-O0 -g)
    # add_compile_options(-fsanitize=address)
    # add_link_options(-fsanitize=address)
  else() 
    add_compile_definitions(NDEBUG)
    add_compile_options(-O3)
    # add_compile_options(-fopenmp)
    # add_link_options(-fopenmp)
  endif()
endif()

include_directories(${PROJECT_SOURCE_DIR}/include)
# External library headers as SYSTEM to suppress warnings from them
foreach(_ligetron_prefix IN LISTS CMAKE_PREFIX_PATH)
  include_directories(SYSTEM "${_ligetron_prefix}/include")
endforeach()

add_library(logging      include/util/log.cpp)
add_library(bn254        src/bn254.cpp)
add_library(proof_proto STATIC)
target_link_libraries(proof_proto PUBLIC protobuf::libprotobuf)
target_include_directories(proof_proto PUBLIC ${CMAKE_CURRENT_BINARY_DIR})
protobuf_generate(
  APPEND_PATH
  TARGET proof_proto
  PROTOS
    ${CMAKE_CURRENT_SOURCE_DIR}/proto/common.proto
    ${CMAKE_CURRENT_SOURCE_DIR}/proto/ligero_proof.proto
  IMPORT_DIRS
    ${CMAKE_CURRENT_SOURCE_DIR}/proto
    ${Protobuf_INCLUDE_DIRS}
  PROTOC_OUT_DIR ${CMAKE_CURRENT_BINARY_DIR})

add_library(ligetron_serialization STATIC src/serialization/proof.cpp)
target_include_directories(ligetron_serialization PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(ligetron_serialization PRIVATE proof_proto)

file(GLOB_RECURSE LIGETRON_CORE_SOURCES CONFIGURE_DEPENDS
    src/core/*.cpp
)
add_library(ligetron_core STATIC ${LIGETRON_CORE_SOURCES})

file(GLOB_RECURSE LIGETRON_WASMVM_SOURCES CONFIGURE_DEPENDS
    src/vm/wasm/*.cpp
)
add_library(ligetron_wasmvm STATIC ${LIGETRON_WASMVM_SOURCES})
target_link_libraries(ligetron_wasmvm ${Boost_LIBRARIES})

file(GLOB_RECURSE LIGETRON_NTT_SOURCES CONFIGURE_DEPENDS
    src/ntt/*.cpp
)
add_library(ligetron_ntt STATIC ${LIGETRON_NTT_SOURCES})

file(GLOB_RECURSE LIGETRON_WEBGPU_SOURCES CONFIGURE_DEPENDS
    src/webgpu/*.cpp
)
add_library(ligetron_webgpu STATIC ${LIGETRON_WEBGPU_SOURCES})
target_include_directories(ligetron_webgpu PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include/)

# Link to Dawn for native builds (provides include directories automatically via imported target)
# For web builds, link only Boost libraries
if(NOT "${CMAKE_BUILD_TYPE}" STREQUAL "Web")
  target_link_libraries(ligetron_webgpu dawn::webgpu_dawn ${Boost_LIBRARIES})
else()
  target_link_libraries(ligetron_webgpu ${Boost_LIBRARIES})
endif()

macro (link_binaries)
  foreach(BINARY IN ITEMS ${ARGN})
    target_include_directories(${BINARY} PRIVATE ${json_SOURCE_DIR}/include)
    target_link_libraries(${BINARY}
      ligetron_webgpu
      ligetron_ntt
      ligetron_core
      ligetron_wasmvm
      ligetron_serialization
      logging bn254)

    if("${CMAKE_BUILD_TYPE}" STREQUAL "Web")
      target_link_libraries(${BINARY}
        wasm::gmp wasm::gmpxx wasm::ssl wasm::crypto
        wasm::wabt wasm::boost_iostreams)
    else()
      target_link_libraries(${BINARY}
        ${Boost_LIBRARIES}
        ZLIB::ZLIB
        GMP::gmp GMP::gmpxx
        OpenSSL::SSL OpenSSL::Crypto
        wabt::wabt
        dawn::webgpu_dawn)
    endif()
  endforeach()
endmacro()

# add_executable(prover src/prover.cpp)
# add_executable(verifier src/verifier.cpp)
# link_binaries(prover verifier)

add_executable(preprocessing_prover src/preprocessing_prover.cpp)
add_executable(preprocessing_verifier src/preprocessing_verifier.cpp)
link_binaries(preprocessing_prover)

# Browser resident prover emits the Ligetron component for a remote companion.
# Its preload and prove exports are async because WebGPU readback uses Asyncify.
if("${CMAKE_BUILD_TYPE}" STREQUAL "Web")
  add_executable(browser_hybrid_prover src/browser_hybrid_prover.cpp)
  link_binaries(browser_hybrid_prover)
  set_target_properties(browser_hybrid_prover PROPERTIES SUFFIX ".js")
  get_target_property(_browser_link_options browser_hybrid_prover LINK_OPTIONS)
  list(REMOVE_ITEM _browser_link_options "--emrun")
  set_property(TARGET browser_hybrid_prover PROPERTY LINK_OPTIONS "${_browser_link_options}")
  set(LIGETRON_BROWSER_MAX_WORKERS 16 CACHE STRING "Maximum browser CPU workers")
  target_compile_definitions(browser_hybrid_prover PRIVATE
    LIGETRON_BROWSER_MAX_WORKERS=${LIGETRON_BROWSER_MAX_WORKERS})
  if(LIGETRON_BROWSER_PTHREADS)
    target_link_options(browser_hybrid_prover PRIVATE
      "-sPTHREAD_POOL_SIZE=Math.min(${LIGETRON_BROWSER_MAX_WORKERS},navigator.hardwareConcurrency)")
  endif()
  target_compile_options(browser_hybrid_prover PRIVATE -fexceptions)
  target_link_options(browser_hybrid_prover PRIVATE
    -O3
    -sMALLOC=mimalloc
    -sERROR_ON_UNDEFINED_SYMBOLS=1
    -sDISABLE_EXCEPTION_CATCHING=0
    -sNO_EXIT_RUNTIME=1
    -sMAXIMUM_MEMORY=4GB
    "-sINCOMING_MODULE_JS_API=['mainScriptUrlOrBlob','wasmBinary','instantiateWasm','locateFile','noInitialRun','onRuntimeInitialized','onAbort','print','printErr','preRun','postRun','monitorRunDependencies']"
    "-sEXPORTED_FUNCTIONS=['_main','_browser_hybrid_preload','_browser_hybrid_prove','_browser_hybrid_set_inputs','_browser_hybrid_clear_inputs']"
    "-sEXPORTED_RUNTIME_METHODS=['FS','ccall','UTF8ToString']")
endif()

# The initial hybrid companion uses a native subprocess interface.
if(UNIX AND NOT "${CMAKE_BUILD_TYPE}" STREQUAL "Web")
  add_executable(hybrid_prover src/hybrid_prover.cpp)
  add_executable(hybrid_extract_test tests/hybrid_extract_test.cpp)
  add_executable(hybrid_arithmetic_test tests/hybrid_arithmetic_test.cpp)
  add_executable(hybrid_cache_test tests/hybrid_cache_test.cpp)
  add_executable(hybrid_batched_ntt_test tests/hybrid_batched_ntt_test.cpp)
  add_executable(hybrid_masked_columns_test tests/hybrid_masked_columns_test.cpp)
  target_compile_definitions(hybrid_masked_columns_test PRIVATE PROJECT_ROOT_DIR="${PROJECT_BINARY_DIR}/")
  add_executable(hybrid_batched_commitment_test tests/hybrid_batched_commitment_test.cpp)
  add_executable(hybrid_fused_tests_test tests/hybrid_fused_tests_test.cpp)
  add_executable(hybrid_gpu_poseidon_test tests/hybrid_gpu_poseidon_test.cpp)
  add_executable(hybrid_coefficients_test tests/hybrid_coefficients_test.cpp)
  target_link_libraries(hybrid_coefficients_test PRIVATE logging ${Boost_LIBRARIES} GMP::gmp GMP::gmpxx)
  add_executable(hybrid_poseidon1_test tests/hybrid_poseidon1_test.cpp)
  target_link_libraries(hybrid_poseidon1_test PRIVATE logging ${Boost_LIBRARIES} GMP::gmp GMP::gmpxx)
  target_compile_definitions(hybrid_cache_test PRIVATE PROJECT_ROOT_DIR="${PROJECT_BINARY_DIR}/")
  target_compile_definitions(hybrid_batched_ntt_test PRIVATE PROJECT_ROOT_DIR="${PROJECT_BINARY_DIR}/")
  target_compile_definitions(hybrid_batched_commitment_test PRIVATE PROJECT_ROOT_DIR="${PROJECT_BINARY_DIR}/")
  target_compile_definitions(hybrid_fused_tests_test PRIVATE PROJECT_ROOT_DIR="${PROJECT_BINARY_DIR}/")
  target_compile_definitions(hybrid_gpu_poseidon_test PRIVATE PROJECT_ROOT_DIR="${PROJECT_BINARY_DIR}/")
  link_binaries(hybrid_prover hybrid_extract_test hybrid_arithmetic_test hybrid_cache_test hybrid_batched_ntt_test hybrid_batched_commitment_test hybrid_fused_tests_test hybrid_gpu_poseidon_test)
  link_binaries(hybrid_masked_columns_test)
  add_executable(hybrid_verifier src/hybrid_verifier.cpp)
  add_executable(hybrid_verifier_test tests/hybrid_verifier_test.cpp)
  foreach(BINARY IN ITEMS hybrid_verifier hybrid_verifier_test)
    target_include_directories(${BINARY} PRIVATE ${json_SOURCE_DIR}/include)
    target_link_libraries(${BINARY} ligetron_ntt ligetron_core logging bn254)
    target_link_libraries(${BINARY} ${Boost_LIBRARIES} ZLIB::ZLIB
      GMP::gmp GMP::gmpxx OpenSSL::SSL OpenSSL::Crypto)
  endforeach()
endif()

# The standalone verifier is deliberately CPU-only. Keep its smaller dependency
# set visible here instead of creating a one-use linking abstraction.
target_link_libraries(preprocessing_verifier
  ligetron_ntt
  ligetron_core
  ligetron_serialization
  logging bn254)

if("${CMAKE_BUILD_TYPE}" STREQUAL "Web")
  target_link_libraries(preprocessing_verifier
    wasm::gmp wasm::gmpxx wasm::ssl wasm::crypto
    wasm::boost_iostreams)
else()
  target_link_libraries(preprocessing_verifier
    ${Boost_LIBRARIES}
    ZLIB::ZLIB
    GMP::gmp GMP::gmpxx
    OpenSSL::SSL OpenSSL::Crypto)
endif()

add_executable(webgpu_prover src/webgpu_prover.cpp)
add_executable(webgpu_verifier src/webgpu_verifier.cpp)
link_binaries(webgpu_prover webgpu_verifier)

if("${CMAKE_BUILD_TYPE}" STREQUAL "Web" AND NOT ZKPLATFORM)
  set(PROVER_SHELL_FILE "${PROJECT_SOURCE_DIR}/emscripten_templates/prover.html"
      CACHE FILEPATH "Emscripten HTML shell for webgpu_prover")
  set(VERIFIER_SHELL_FILE "${PROJECT_SOURCE_DIR}/emscripten_templates/verifier.html"
      CACHE FILEPATH "Emscripten HTML shell for webgpu_verifier")
  target_link_options(webgpu_prover PRIVATE
    --shell-file ${PROVER_SHELL_FILE})
  target_link_options(webgpu_verifier PRIVATE
    --shell-file ${VERIFIER_SHELL_FILE})
endif()

enable_testing()
if(TARGET hybrid_verifier_test)
  add_test(NAME hybrid_verifier_unit COMMAND hybrid_verifier_test)
  add_test(NAME hybrid_extract_unit COMMAND hybrid_extract_test)
  add_test(NAME hybrid_arithmetic_unit COMMAND hybrid_arithmetic_test)
  add_test(NAME hybrid_cache_gpu_unit COMMAND hybrid_cache_test)
  add_test(NAME hybrid_batched_ntt_gpu_unit COMMAND hybrid_batched_ntt_test)
  add_test(NAME hybrid_masked_columns_gpu_unit COMMAND hybrid_masked_columns_test)
  add_test(NAME hybrid_batched_commitment_gpu_unit COMMAND hybrid_batched_commitment_test)
  add_test(NAME hybrid_fused_tests_gpu_unit COMMAND hybrid_fused_tests_test)
  add_test(NAME hybrid_coefficients_unit COMMAND hybrid_coefficients_test)
  add_test(NAME hybrid_poseidon1_unit COMMAND hybrid_poseidon1_test)
  add_test(NAME hybrid_poseidon_gpu_unit COMMAND hybrid_gpu_poseidon_test "${CMAKE_BINARY_DIR}/shader" --sparse --cpu-top 2048)
  set_tests_properties(hybrid_cache_gpu_unit hybrid_batched_ntt_gpu_unit hybrid_masked_columns_gpu_unit hybrid_batched_commitment_gpu_unit hybrid_fused_tests_gpu_unit hybrid_poseidon_gpu_unit
    PROPERTIES LABELS "GPU" RUN_SERIAL TRUE)
endif()
add_subdirectory(tests)
