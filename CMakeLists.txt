cmake_minimum_required(VERSION 3.22)
project(FlayerConnect VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium>=1.0.18)
find_path(ASIO_INCLUDE_DIR asio.hpp REQUIRED)
option(FLAYER_SANITIZE "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
if(FLAYER_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

add_library(flayer_core
    src/carrier.cpp
    src/config.cpp
    src/mesh.cpp
    src/keys.cpp
    src/permit.cpp
    src/routing.cpp
    src/wire.cpp
)
target_include_directories(flayer_core PUBLIC src)
target_include_directories(flayer_core SYSTEM PUBLIC "${ASIO_INCLUDE_DIR}")
target_compile_definitions(flayer_core PUBLIC ASIO_STANDALONE ASIO_NO_DEPRECATED)
target_link_libraries(flayer_core PUBLIC Threads::Threads PkgConfig::SODIUM)
target_compile_options(flayer_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

add_executable(flayer src/main.cpp src/transport.cpp src/listeners.cpp src/direct.cpp src/forward.cpp src/udp.cpp src/tcp.cpp src/mesh_service.cpp)
target_link_libraries(flayer PRIVATE flayer_core)
target_compile_options(flayer PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

include(CTest)
if(BUILD_TESTING)
    add_executable(flayer_tests tests/core.cpp)
    target_link_libraries(flayer_tests PRIVATE flayer_core)
    add_test(NAME core COMMAND flayer_tests)
    find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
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
    foreach(scenario IN ITEMS services reconfigure restart stripe carrier mesh)
        foreach(protocol IN ITEMS tcp udp)
            add_test(NAME ${scenario}_${protocol}
                COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/${scenario}.py"
                        "$<TARGET_FILE:flayer>" "${protocol}")
            set_tests_properties(${scenario}_${protocol} PROPERTIES TIMEOUT 45 RUN_SERIAL TRUE)
        endforeach()
    endforeach()
    add_test(NAME direct
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/direct.py"
                "$<TARGET_FILE:flayer>")
    set_tests_properties(direct PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        flayer_test(users)
    endif()
    add_test(NAME metered_loopback
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/path_smoke.py"
                "$<TARGET_FILE:flayer>")
    set_tests_properties(metered_loopback PROPERTIES TIMEOUT 20 RUN_SERIAL TRUE)
endif()
install(TARGETS flayer RUNTIME DESTINATION bin)
