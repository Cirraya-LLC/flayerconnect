cmake_minimum_required(VERSION 3.22)
project(FlayerConnect VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# Scheduling only. Keep the same minimum ISA for binaries shared across hosts.
set(FLAYER_TUNE "" CACHE STRING "Optional x86-64 scheduling target, e.g. broadwell or znver3")
set(FLAYER_TUNES sandybridge ivybridge haswell broadwell skylake-avx512 icelake-server
    sapphirerapids graniterapids znver2 znver3 znver4 znver5)
set_property(CACHE FLAYER_TUNE PROPERTY STRINGS "" ${FLAYER_TUNES})
if(FLAYER_TUNE)
    if(NOT FLAYER_TUNE IN_LIST FLAYER_TUNES OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
        message(FATAL_ERROR "FLAYER_TUNE requires x86-64 and one of ${FLAYER_TUNES}")
    endif()
    include(CheckCCompilerFlag)
    include(CheckCXXCompilerFlag)
    string(MAKE_C_IDENTIFIER "${FLAYER_TUNE}" tune_id)
    check_c_compiler_flag("-mtune=${FLAYER_TUNE}" "C_TUNE_${tune_id}")
    check_cxx_compiler_flag("-mtune=${FLAYER_TUNE}" "CXX_TUNE_${tune_id}")
    if(NOT C_TUNE_${tune_id} OR NOT CXX_TUNE_${tune_id})
        message(FATAL_ERROR "Compiler does not support -mtune=${FLAYER_TUNE}")
    endif()
    add_compile_options("-mtune=${FLAYER_TUNE}")
endif()

find_package(Threads REQUIRED)
option(FLAYER_SANITIZE "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
if(FLAYER_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

option(FLAYER_BUILD_CLI "Build the flayer command and consoles" ON)
option(FLAYER_BUILD_SDK "Build and install the standalone routing C library" ON)
if(NOT FLAYER_BUILD_CLI AND NOT FLAYER_BUILD_SDK)
    message(FATAL_ERROR "Enable FLAYER_BUILD_CLI or FLAYER_BUILD_SDK")
endif()

include(CTest)
install(FILES LICENSE THIRD_PARTY.md DESTINATION share/doc/flayer)
install(DIRECTORY licenses DESTINATION share/doc/flayer FILES_MATCHING PATTERN "*.txt")

# Compile the same selection kernels for the executable and the C API.
add_library(flayer_routing OBJECT src/fast.c src/demand.cpp src/routing.cpp)
target_compile_options(flayer_routing PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
target_link_libraries(flayer_routing PRIVATE Threads::Threads)
set_target_properties(flayer_routing PROPERTIES
    POSITION_INDEPENDENT_CODE ON C_VISIBILITY_PRESET hidden CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)
if(FLAYER_BUILD_SDK)
    include(cmake/RouteSDK.cmake)
endif()
if(NOT FLAYER_BUILD_CLI)
    return()
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium>=1.0.18)
option(FLAYER_HTTPS "Allow signed pool updates over HTTPS (libcurl)" ON)
if(FLAYER_HTTPS)
    pkg_check_modules(CURL IMPORTED_TARGET libcurl>=7.61.0)
endif()
find_path(ASIO_INCLUDE_DIR asio.hpp REQUIRED)
add_library(flayer_core STATIC
    $<TARGET_OBJECTS:flayer_routing>
    src/addresses.cpp
    src/carrier.cpp
    src/config.cpp
    src/drill.cpp
    src/health_snapshot.cpp
    src/mesh.cpp
    src/network.cpp
    src/segments.cpp
    src/keys.cpp
    src/permit.cpp
    src/pool.cpp
    src/pool_deploy.cpp
    src/pool_install.cpp
    src/protect.cpp
    src/quota.cpp
    src/rate.cpp
    src/wire.cpp
)
target_include_directories(flayer_core PUBLIC src)
target_include_directories(flayer_core SYSTEM PUBLIC "${ASIO_INCLUDE_DIR}")
target_compile_definitions(flayer_core PUBLIC ASIO_STANDALONE ASIO_NO_DEPRECATED)
option(FLAYER_BATCH_UDP "Batch Linux fixed-peer UDP relay datagrams" ON)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND FLAYER_BATCH_UDP)
    target_sources(flayer_core PRIVATE src/udp_batch.c)
    target_compile_definitions(flayer_core PUBLIC FLAYER_BATCH_UDP=1)
endif()
target_link_libraries(flayer_core PUBLIC Threads::Threads PkgConfig::SODIUM)
if(FLAYER_HTTPS AND TARGET PkgConfig::CURL)
    target_link_libraries(flayer_core PRIVATE PkgConfig::CURL)
    target_compile_definitions(flayer_core PRIVATE FLAYER_HTTPS=1)
endif()
target_compile_options(flayer_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

add_executable(flayer
    src/main.cpp src/console.cpp src/transport.cpp src/listeners.cpp src/backend.cpp src/direct.cpp
    src/forward.cpp src/udp.cpp src/udp_backend.cpp src/tcp.cpp src/mesh_service.cpp src/rendezvous.cpp)
target_link_libraries(flayer PRIVATE flayer_core)
set_property(SOURCE src/main.cpp APPEND PROPERTY COMPILE_DEFINITIONS "FLAYER_VERSION=\"${PROJECT_VERSION}\"")
target_sources(flayer PRIVATE src/kernel.cpp src/xdp.cpp src/dns.cpp src/doctor.cpp)
include(src/bpf/build.cmake)
target_compile_options(flayer PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

if(BUILD_TESTING)
    add_executable(flayer_tests tests/core.cpp)
    target_link_libraries(flayer_tests PRIVATE flayer_core)
    add_executable(flayer_bench EXCLUDE_FROM_ALL tests/bench.cpp)
    target_link_libraries(flayer_bench PRIVATE flayer_core)
    add_test(NAME core COMMAND flayer_tests)
    add_executable(flayer_wire_vectors tests/wire_vectors.cpp)
    target_link_libraries(flayer_wire_vectors PRIVATE flayer_core)
    add_test(NAME wire_vectors COMMAND flayer_wire_vectors)
    add_executable(flayer_demand_tests tests/demand.cpp)
    target_link_libraries(flayer_demand_tests PRIVATE flayer_core)
    add_test(NAME demand COMMAND flayer_demand_tests)
    add_executable(flayer_fast_tests tests/fast.c)
    target_link_libraries(flayer_fast_tests PRIVATE flayer_core)
    add_test(NAME hardware COMMAND flayer_fast_tests)
    find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
    if(FLAYER_HTTPS AND TARGET PkgConfig::CURL)
        find_program(OPENSSL_PROGRAM openssl)
        if(OPENSSL_PROGRAM)
            add_test(NAME pool_https COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/pool_https.py" "$<TARGET_FILE:flayer>" "${OPENSSL_PROGRAM}")
            set_tests_properties(pool_https PROPERTIES TIMEOUT 40 RUN_SERIAL TRUE)
        endif()
    endif()
    function(flayer_test name)
        add_test(NAME ${name}
            COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration.py"
                    "$<TARGET_FILE:flayer>" "${name}")
        set_tests_properties(${name} PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
    endfunction()
    flayer_test(udp)
    flayer_test(rotation_udp)
    flayer_test(tcp)
    flayer_test(blackhole)
    flayer_test(policy)
    flayer_test(quota)
    flayer_test(standby)
    flayer_test(idle_udp)
    flayer_test(idle_tcp)
    flayer_test(latency)
    flayer_test(permit)
    flayer_test(expiry)
    flayer_test(concurrent)
    foreach(scenario IN ITEMS services reconfigure restart stripe carrier mesh pool layers punch protect ciphers ip_pool auto_routing)
        foreach(protocol IN ITEMS tcp udp)
            add_test(NAME ${scenario}_${protocol}
                COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/${scenario}.py"
                        "$<TARGET_FILE:flayer>" "${protocol}")
            set_tests_properties(${scenario}_${protocol} PROPERTIES TIMEOUT 45 RUN_SERIAL TRUE)
        endforeach()
    endforeach()
    foreach(protocol IN ITEMS tcp udp)
        add_test(NAME client_${protocol} COMMAND "${Python3_EXECUTABLE}"
                 "${CMAKE_CURRENT_SOURCE_DIR}/tests/layers.py" "$<TARGET_FILE:flayer>" ${protocol} roaming)
        add_test(NAME client_economy_${protocol} COMMAND "${Python3_EXECUTABLE}"
                 "${CMAKE_CURRENT_SOURCE_DIR}/tests/layers.py" "$<TARGET_FILE:flayer>" ${protocol} roaming --economy)
        add_test(NAME gateway_economy_${protocol} COMMAND "${Python3_EXECUTABLE}"
                 "${CMAKE_CURRENT_SOURCE_DIR}/tests/protect.py" "$<TARGET_FILE:flayer>" ${protocol} --economy)
        set_tests_properties(client_${protocol} client_economy_${protocol} gateway_economy_${protocol}
                             PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
    endforeach()
    foreach(scenario IN ITEMS
            direct via panel menu relay ip_quality udp_startup tunnels quotas kernel xdp publisher
            subscriptions recovery path_cost drill quiet local_net loopback_lab auto_capacity dns
            edge_health metrics doctor quickstart service_ranges tunnel_services backend_pool service_ops
            reverse_path service_rates udp_backend flow_limits)
        add_test(NAME ${scenario}
            COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/${scenario}.py"
                    "$<TARGET_FILE:flayer>")
        set_tests_properties(${scenario} PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
    endforeach()
    set_tests_properties(service_ops tunnel_services PROPERTIES TIMEOUT 90)
    set_tests_properties(flow_limits PROPERTIES SKIP_RETURN_CODE 77)
    if(FLAYER_HAVE_BPF)
        # The system may only provide a versioned clang executable.
        set_tests_properties(xdp PROPERTIES ENVIRONMENT "BPF_CLANG=${BPF_CLANG}")
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        flayer_test(users)
        add_test(NAME affinity
            COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/affinity.py"
                    "$<TARGET_FILE:flayer>")
        set_tests_properties(affinity PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 10)
        foreach(scenario IN ITEMS ip_events ip_network client_network segment_network)
            add_test(NAME ${scenario}
                COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/${scenario}.py"
                        "$<TARGET_FILE:flayer>")
            set_tests_properties(${scenario} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60 RUN_SERIAL TRUE)
        endforeach()
        set_tests_properties(segment_network PROPERTIES TIMEOUT 130)
    endif()
    add_test(NAME metered_loopback
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/path_smoke.py"
                "$<TARGET_FILE:flayer>")
    set_tests_properties(metered_loopback PROPERTIES TIMEOUT 20 RUN_SERIAL TRUE)
    set_tests_properties(core wire_vectors demand hardware metered_loopback doctor quickstart metrics PROPERTIES LABELS "smoke")
endif()
install(TARGETS flayer RUNTIME DESTINATION bin)
foreach(resource IN ITEMS
    tools/edge_health.py tools/metrics.py tools/service.py
    panel/budget.py panel/control.py panel/demo.py panel/diagnostics.py panel/experiment.py panel/monitor.py panel/network.py
    panel/sessions.py panel/service_rows.py panel/tunnels.py panel/run.py panel/terminal.py panel/translations.py
    panel/i18n.js panel/app.js panel/budget.js panel/subscriptions.js panel/tunnels.js panel/style.css panel/index.html assets/icon.svg)
    configure_file("${resource}" "share/flayer/${resource}" COPYONLY)
    get_filename_component(folder "${resource}" DIRECTORY)
    install(FILES "${resource}" DESTINATION "share/flayer/${folder}")
endforeach()
