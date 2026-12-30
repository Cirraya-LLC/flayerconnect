cmake_minimum_required(VERSION 3.22)
project(FlayerConnect VERSION 0.6.0 LANGUAGES C CXX)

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
option(FLAYER_TEST_QUIC "Run the optional HTTP/3 loopback test (requires Python aioquic)" OFF)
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
    src/overlay/routes.cpp
    src/overlay/local.cpp
    src/overlay/links.cpp
    src/overlay/lookup.cpp
    src/overlay/plan_files.cpp
    src/overlay/relay_plan.cpp
    src/listeners.cpp
    src/overlay_dns.cpp
    src/overlay_config.cpp
    src/overlay_packet.cpp
    src/overlay_plan.cpp
    src/managed.cpp
    src/device.cpp
    src/drill.cpp
    src/health_snapshot.cpp
    src/mesh.cpp
    src/network.cpp
    src/segments.cpp
    src/session_keys.cpp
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
option(FLAYER_DEVICE_TLS "Enable pinned device identities and TLS 1.3 key exchange" ON)
if(FLAYER_DEVICE_TLS)
    find_package(OpenSSL 3.0 REQUIRED COMPONENTS SSL Crypto)
    target_sources(flayer_core PRIVATE src/device_tls.cpp src/control_tls.cpp)
    target_compile_definitions(flayer_core PUBLIC FLAYER_HAVE_DEVICE_TLS=1)
    target_link_libraries(flayer_core PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()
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

set(TUN_SOURCES src/tun.cpp src/tun/routes.cpp src/tun/linux.cpp src/tun/macos.cpp)
add_executable(flayer
    src/main.cpp src/console.cpp src/transport.cpp src/transport/network_path.cpp src/backend.cpp src/direct.cpp
    src/overlay_service.cpp src/overlay/inspect.cpp ${TUN_SOURCES} src/managed_watch.cpp
    src/forward.cpp src/udp.cpp src/udp_backend.cpp src/tcp.cpp src/mesh_service.cpp src/rendezvous.cpp)
target_link_libraries(flayer PRIVATE flayer_core)
set_property(SOURCE src/main.cpp APPEND PROPERTY COMPILE_DEFINITIONS "FLAYER_VERSION=\"${PROJECT_VERSION}\"")
target_sources(flayer PRIVATE src/kernel.cpp src/xdp.cpp src/dns.cpp src/doctor.cpp)
include(src/bpf/build.cmake)
target_compile_options(flayer PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

if(BUILD_TESTING)
    add_executable(flayer_tests tests/core.cpp)
    target_link_libraries(flayer_tests PRIVATE flayer_core)
    add_executable(flayer_overlay_driver EXCLUDE_FROM_ALL tests/overlay_bench_native.cpp)
    target_link_libraries(flayer_overlay_driver PRIVATE Threads::Threads)
    target_compile_options(flayer_overlay_driver PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    add_executable(flayer_bench EXCLUDE_FROM_ALL tests/bench.cpp)
    target_link_libraries(flayer_bench PRIVATE flayer_core)
    add_test(NAME core COMMAND flayer_tests)
    add_executable(flayer_wire_vectors tests/wire_vectors.cpp)
    target_link_libraries(flayer_wire_vectors PRIVATE flayer_core)
    add_test(NAME wire_vectors COMMAND flayer_wire_vectors)
    add_executable(flayer_demand_tests tests/demand.cpp)
    target_link_libraries(flayer_demand_tests PRIVATE flayer_core)
    add_test(NAME demand COMMAND flayer_demand_tests)
    add_executable(flayer_tcp_window_tests tests/tcp_window.cpp)
    target_link_libraries(flayer_tcp_window_tests PRIVATE flayer_core)
    add_test(NAME window_unit COMMAND flayer_tcp_window_tests)
    add_executable(flayer_fast_tests tests/fast.c)
    target_link_libraries(flayer_fast_tests PRIVATE flayer_core)
    add_test(NAME hardware COMMAND flayer_fast_tests)
    find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
    if(FLAYER_TEST_QUIC)
        execute_process(COMMAND "${Python3_EXECUTABLE}" -c "import aioquic.h3.connection"
                        RESULT_VARIABLE quic_import ERROR_QUIET)
        if(NOT quic_import EQUAL 0)
            message(FATAL_ERROR "FLAYER_TEST_QUIC requires aioquic in ${Python3_EXECUTABLE}. See docs/transport.md.")
        endif()
        add_test(NAME quic_http3 COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/quic_http3.py" "$<TARGET_FILE:flayer>")
        set_tests_properties(quic_http3 PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
        if(FLAYER_DEVICE_TLS)
            add_test(NAME device_http3 COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/quic_http3.py" "$<TARGET_FILE:flayer>" --device)
            set_tests_properties(device_http3 PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
        endif()
    endif()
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
            edge_health metrics doctor quickstart service_ranges backend_pool
            reverse_path service_rates udp_backend flow_limits udp_fragments transport_limits tcp_window)
        add_test(NAME ${scenario}
            COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/${scenario}.py"
                    "$<TARGET_FILE:flayer>")
        set_tests_properties(${scenario} PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
    endforeach()
    # The manager and console fixtures launch many subprocesses. Isolate
    # each scenario so one slow startup cannot consume another's timeout.
    function(flayer_scenarios suite)
        foreach(scenario IN LISTS ARGN)
            add_test(NAME ${suite}_${scenario}
                COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/${suite}.py"
                        "$<TARGET_FILE:flayer>" ${scenario})
            set_tests_properties(${suite}_${scenario} PROPERTIES TIMEOUT 90 RUN_SERIAL TRUE)
        endforeach()
    endfunction()
    add_executable(flayer_tun_tests tests/tun_io.cpp ${TUN_SOURCES})
    target_link_libraries(flayer_tun_tests PRIVATE flayer_core)
    add_test(NAME tun_io COMMAND flayer_tun_tests)
    set_tests_properties(tun_io PROPERTIES TIMEOUT 10 LABELS "smoke")
    add_test(NAME overlay_plan COMMAND "${Python3_EXECUTABLE}"
             "${CMAKE_CURRENT_SOURCE_DIR}/tests/overlay_plan.py" "$<TARGET_FILE:flayer>")
    set_tests_properties(overlay_plan PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE LABELS "smoke")
    if(FLAYER_DEVICE_TLS)
        flayer_scenarios(overlay mesh paths trust reload)
        flayer_scenarios(control_e2e membership trust expiry)
        foreach(scenario IN ITEMS control_store control_cache control_policy managed_routes
                                  control_routes overlay_dns overlay_punch overlay_relays overlay_routing overlay_withdraw)
            add_test(NAME ${scenario} COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/${scenario}.py" "$<TARGET_FILE:flayer>")
            set_tests_properties(${scenario} PROPERTIES TIMEOUT 120 RUN_SERIAL TRUE)
        endforeach()
        set_tests_properties(control_e2e_membership PROPERTIES LABELS "smoke")
        add_test(NAME overlay_policy COMMAND "${Python3_EXECUTABLE}"
                 "${CMAKE_CURRENT_SOURCE_DIR}/tests/overlay_policy.py" "$<TARGET_FILE:flayer>")
        add_test(NAME overlay_permits COMMAND "${Python3_EXECUTABLE}"
                 "${CMAKE_CURRENT_SOURCE_DIR}/tests/overlay_policy.py" "$<TARGET_FILE:flayer>" permits)
        set_tests_properties(overlay_policy overlay_permits PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
        set_tests_properties(overlay_mesh PROPERTIES LABELS "smoke")
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            add_test(NAME overlay_linux COMMAND "${Python3_EXECUTABLE}"
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/overlay_linux.py" "$<TARGET_FILE:flayer>")
            add_test(NAME control_linux COMMAND "${Python3_EXECUTABLE}"
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/control_linux.py" "$<TARGET_FILE:flayer>")
            add_test(NAME overlay_gateway_linux COMMAND "${Python3_EXECUTABLE}"
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/overlay_gateway_linux.py" "$<TARGET_FILE:flayer>")
            add_test(NAME overlay_nat_linux COMMAND "${Python3_EXECUTABLE}"
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/overlay_nat_linux.py" "$<TARGET_FILE:flayer>")
            set_tests_properties(overlay_linux control_linux overlay_gateway_linux overlay_nat_linux PROPERTIES TIMEOUT 120 RUN_SERIAL TRUE SKIP_RETURN_CODE 77)
        endif()
        add_executable(flayer_device_tls_tests tests/device_tls.cpp)
        target_link_libraries(flayer_device_tls_tests PRIVATE flayer_core OpenSSL::SSL OpenSSL::Crypto)
        add_test(NAME device_tls COMMAND flayer_device_tls_tests)
        add_executable(flayer_session_keys_tests tests/session_keys.cpp)
        target_link_libraries(flayer_session_keys_tests PRIVATE flayer_core)
        add_test(NAME session_keys COMMAND flayer_session_keys_tests)
        set_tests_properties(device_tls session_keys PROPERTIES TIMEOUT 30 LABELS "smoke")
        flayer_scenarios(device_sessions tcp udp trust loss idle expiry)
        flayer_scenarios(device_routes permit paths budget change_pair stale)
        add_test(NAME device_rollover COMMAND "${Python3_EXECUTABLE}"
                 "${CMAKE_CURRENT_SOURCE_DIR}/tests/device_rollover.py" "$<TARGET_FILE:flayer>")
        set_tests_properties(device_rollover PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
    endif()
    flayer_scenarios(device_protect tcp udp)
    set(device_pool_options)
    if(NOT FLAYER_DEVICE_TLS)
        set(device_pool_options --disabled)
    elseif(FLAYER_HTTPS AND TARGET PkgConfig::CURL AND OPENSSL_PROGRAM)
        set(device_pool_options "${OPENSSL_PROGRAM}")
    endif()
    add_test(NAME device_pool COMMAND "${Python3_EXECUTABLE}"
             "${CMAKE_CURRENT_SOURCE_DIR}/tests/device_pool.py" "$<TARGET_FILE:flayer>" ${device_pool_options})
    set_tests_properties(device_pool PROPERTIES TIMEOUT 120 RUN_SERIAL TRUE)
    add_test(NAME device_tunnels COMMAND "${Python3_EXECUTABLE}"
             "${CMAKE_CURRENT_SOURCE_DIR}/tests/device_tunnels.py" "$<TARGET_FILE:flayer>")
    set_tests_properties(device_tunnels PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
    if(NOT FLAYER_DEVICE_TLS)
        # Portable CI runs the smoke label. Check each front end rejects device mode.
        set_tests_properties(device_protect_tcp device_protect_udp device_pool device_tunnels
                             PROPERTIES LABELS "smoke")
    endif()
    foreach(scenario IN ITEMS device_config device_pair)
        add_test(NAME ${scenario} COMMAND "${Python3_EXECUTABLE}"
                 "${CMAKE_CURRENT_SOURCE_DIR}/tests/${scenario}.py" "$<TARGET_FILE:flayer>")
        set_tests_properties(${scenario} PROPERTIES TIMEOUT 40 LABELS "smoke")
    endforeach()
    flayer_scenarios(service_ops linux darwin)
    flayer_scenarios(tunnel_services tcp udp shared)
    set_tests_properties(flow_limits PROPERTIES SKIP_RETURN_CODE 77)
    add_test(NAME transport_bench
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/transport_bench.py"
                "$<TARGET_FILE:flayer>" --smoke)
    set_tests_properties(transport_bench PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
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
    set_tests_properties(core wire_vectors demand window_unit hardware metered_loopback doctor quickstart metrics
                         transport_limits udp_fragments tcp_window PROPERTIES LABELS "smoke")
endif()
install(TARGETS flayer RUNTIME DESTINATION bin)
foreach(resource IN ITEMS
    tools/edge_health.py tools/metrics.py tools/metrics_fields.py tools/metrics_network.py
    tools/service.py tools/service_files.py tools/service_managers.py
    tools/service_runtime.py tools/service_reload.py
    tools/control.py tools/control_client.py tools/control_common.py tools/control_owner.py
    tools/control_policy.py tools/control_store.py tools/control_routes.py
    panel/terminal_ui/__init__.py panel/terminal_ui/mappings.py panel/terminal_ui/operations.py
    panel/terminal_ui/paths.py panel/terminal_ui/prompts.py panel/terminal_ui/quota.py
    panel/terminal_ui/reports.py panel/terminal_ui/services.py panel/terminal_ui/subscriptions.py
    panel/terminal_ui/tools.py panel/terminal_ui/topology.py panel/terminal_ui/tunnel_wizard.py
    panel/node_config.py panel/validation.py
    panel/budget.py panel/control.py panel/demo.py panel/diagnostics.py panel/experiment.py panel/monitor.py panel/network.py
    panel/sessions.py panel/service_rows.py panel/tunnels.py panel/run.py panel/terminal.py panel/translations.py
    panel/i18n.js panel/app.js panel/budget.js panel/subscriptions.js panel/tunnels.js panel/style.css panel/index.html assets/icon.svg)
    configure_file("${resource}" "share/flayer/${resource}" COPYONLY)
    get_filename_component(folder "${resource}" DIRECTORY)
    install(FILES "${resource}" DESTINATION "share/flayer/${folder}")
endforeach()
