find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium>=1.0.18)
option(FLAYER_HTTPS "Allow signed pool updates over HTTPS (libcurl)" ON)
if(FLAYER_HTTPS)
    pkg_check_modules(CURL IMPORTED_TARGET libcurl>=7.61.0)
endif()
find_path(ASIO_INCLUDE_DIR asio.hpp REQUIRED)
add_library(flayer_core STATIC
    $<TARGET_OBJECTS:flayer_routing>
    src/config/directives.cpp
    src/config/loader.cpp
    src/config/mappings.cpp
    src/config/validation.cpp
    src/config/values.cpp
    src/control/managed.cpp
    src/overlay/config.cpp
    src/overlay/dns.cpp
    src/overlay/links.cpp
    src/overlay/local.cpp
    src/overlay/lookup.cpp
    src/overlay/packet.cpp
    src/overlay/plan.cpp
    src/overlay/plan_files.cpp
    src/overlay/relay_plan.cpp
    src/overlay/routes.cpp
    src/platform/addresses.cpp
    src/platform/network.cpp
    src/routing/carrier.cpp
    src/routing/drill.cpp
    src/routing/quota.cpp
    src/routing/rate.cpp
    src/security/device.cpp
    src/security/keys.cpp
    src/security/permit.cpp
    src/security/session_keys.cpp
    src/security/wire.cpp
    src/topology/mesh.cpp
    src/topology/pool.cpp
    src/topology/pool_deploy.cpp
    src/topology/pool_install.cpp
    src/topology/protect.cpp
    src/topology/segments.cpp
    src/transport/health_snapshot.cpp
    src/transport/listeners.cpp
)
target_include_directories(flayer_core PUBLIC src)
target_include_directories(flayer_core SYSTEM PUBLIC "${ASIO_INCLUDE_DIR}")
target_compile_definitions(flayer_core PUBLIC ASIO_STANDALONE ASIO_NO_DEPRECATED)
option(FLAYER_DEVICE_TLS "Enable pinned device identities and TLS 1.3 key exchange" ON)
if(FLAYER_DEVICE_TLS)
    find_package(OpenSSL 3.0 REQUIRED COMPONENTS SSL Crypto)
    target_sources(flayer_core PRIVATE src/security/device_tls.cpp src/control/control_tls.cpp)
    target_compile_definitions(flayer_core PUBLIC FLAYER_HAVE_DEVICE_TLS=1)
    target_link_libraries(flayer_core PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()
option(FLAYER_BATCH_UDP "Batch Linux fixed-peer UDP relay datagrams" ON)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND FLAYER_BATCH_UDP)
    target_sources(flayer_core PRIVATE src/platform/udp_batch.c)
    target_compile_definitions(flayer_core PUBLIC FLAYER_BATCH_UDP=1)
endif()
target_link_libraries(flayer_core PUBLIC Threads::Threads PkgConfig::SODIUM)
if(FLAYER_HTTPS AND TARGET PkgConfig::CURL)
    target_link_libraries(flayer_core PRIVATE PkgConfig::CURL)
    target_compile_definitions(flayer_core PRIVATE FLAYER_HTTPS=1)
endif()
target_compile_options(flayer_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
