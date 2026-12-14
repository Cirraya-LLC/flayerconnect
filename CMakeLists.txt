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
    src/config.cpp
    src/routing.cpp
    src/wire.cpp
)
target_include_directories(flayer_core PUBLIC src)
target_include_directories(flayer_core SYSTEM PUBLIC "${ASIO_INCLUDE_DIR}")
target_compile_definitions(flayer_core PUBLIC ASIO_STANDALONE ASIO_NO_DEPRECATED)
target_link_libraries(flayer_core PUBLIC Threads::Threads PkgConfig::SODIUM)
target_compile_options(flayer_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

include(CTest)
if(BUILD_TESTING)
    add_executable(flayer_tests tests/core.cpp)
    target_link_libraries(flayer_tests PRIVATE flayer_core)
    add_test(NAME core COMMAND flayer_tests)
endif()
