cmake_minimum_required(VERSION 3.22)
project(FlayerConnect VERSION 0.6.0 LANGUAGES C CXX)

include(cmake/Compiler.cmake)
find_package(Threads REQUIRED)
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
add_library(flayer_routing OBJECT src/routing/fast.c src/routing/demand.cpp src/routing/routing.cpp)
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

include(cmake/Core.cmake)
include(cmake/Command.cmake)
if(BUILD_TESTING)
    include(cmake/Tests.cmake)
endif()
include(cmake/Install.cmake)
