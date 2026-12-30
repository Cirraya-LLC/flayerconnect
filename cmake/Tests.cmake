add_executable(flayer_tests tests/core.cpp)
target_link_libraries(flayer_tests PRIVATE flayer_core)
add_executable(flayer_overlay_driver EXCLUDE_FROM_ALL tests/overlay_bench_native.cpp)
target_link_libraries(flayer_overlay_driver PRIVATE Threads::Threads)
target_compile_options(flayer_overlay_driver PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
add_executable(flayer_bench EXCLUDE_FROM_ALL tests/bench.cpp)
target_link_libraries(flayer_bench PRIVATE flayer_core)
add_test(NAME core COMMAND flayer_tests)
add_executable(flayer_overlay_lookup_tests tests/overlay_lookup.cpp)
target_link_libraries(flayer_overlay_lookup_tests PRIVATE flayer_core)
add_test(NAME overlay_lookup COMMAND flayer_overlay_lookup_tests)
set_tests_properties(overlay_lookup PROPERTIES TIMEOUT 10 LABELS "smoke")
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
add_test(NAME module_boundaries COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/module_boundaries.py")
set_tests_properties(module_boundaries PROPERTIES TIMEOUT 15 LABELS "smoke")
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
    flayer_scenarios(overlay mesh paths idle trust reload)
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
