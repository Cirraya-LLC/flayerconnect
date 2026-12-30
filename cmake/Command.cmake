set(TUN_SOURCES src/tun/tun.cpp src/tun/routes.cpp src/tun/linux.cpp src/tun/macos.cpp)
add_executable(flayer
    src/main.cpp
    ${TUN_SOURCES}
    src/cli/console.cpp
    src/cli/dns.cpp
    src/cli/doctor.cpp
    src/control/managed_watch.cpp
    src/overlay/inspect.cpp
    src/overlay/service.cpp
    src/platform/kernel.cpp
    src/platform/xdp.cpp
    src/topology/mesh_service.cpp
    src/transport/accounting.cpp
    src/transport/backend.cpp
    src/transport/direct.cpp
    src/transport/forward.cpp
    src/transport/health.cpp
    src/transport/network_path.cpp
    src/transport/reconfigure.cpp
    src/transport/rendezvous.cpp
    src/transport/report.cpp
    src/transport/selection.cpp
    src/transport/tcp.cpp
    src/transport/transport.cpp
    src/transport/udp.cpp
    src/transport/udp_backend.cpp
)
target_link_libraries(flayer PRIVATE flayer_core)
set_property(SOURCE src/main.cpp APPEND PROPERTY COMPILE_DEFINITIONS "FLAYER_VERSION=\"${PROJECT_VERSION}\"")
include(src/bpf/build.cmake)
target_compile_options(flayer PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
