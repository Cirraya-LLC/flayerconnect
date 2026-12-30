include(CMakePackageConfigHelpers)
add_library(flayer_route SHARED src/routing/route_api.cpp $<TARGET_OBJECTS:flayer_routing>)
add_library(Flayer::route ALIAS flayer_route)
set_target_properties(flayer_route PROPERTIES
    VERSION "${PROJECT_VERSION}" SOVERSION "${PROJECT_VERSION_MAJOR}" EXPORT_NAME route
    CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
target_include_directories(flayer_route
    PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>
    PRIVATE src)
target_link_libraries(flayer_route PRIVATE Threads::Threads)
target_compile_options(flayer_route PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

install(TARGETS flayer_route EXPORT FlayerRoute LIBRARY DESTINATION lib)
install(FILES include/flayer/route.h DESTINATION include/flayer)
install(EXPORT FlayerRoute FILE FlayerRouteConfig.cmake
    NAMESPACE Flayer:: DESTINATION lib/cmake/FlayerRoute)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/FlayerRouteConfigVersion.cmake"
    VERSION "${PROJECT_VERSION}" COMPATIBILITY SameMinorVersion)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/FlayerRouteConfigVersion.cmake"
    DESTINATION lib/cmake/FlayerRoute)

if(BUILD_TESTING)
    add_executable(flayer_route_tests tests/route_api.c)
    target_link_libraries(flayer_route_tests PRIVATE Flayer::route)
    target_compile_options(flayer_route_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    add_test(NAME route_api COMMAND flayer_route_tests)
    add_executable(flayer_route_example examples/route/main.c)
    target_link_libraries(flayer_route_example PRIVATE Flayer::route)
    add_test(NAME route_example COMMAND flayer_route_example)
    set_tests_properties(route_api route_example PROPERTIES LABELS "smoke")
endif()
