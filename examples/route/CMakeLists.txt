cmake_minimum_required(VERSION 3.22)
project(UseFlayerRoute LANGUAGES C)

find_package(FlayerRoute 0.1 CONFIG REQUIRED)
add_executable(route_example main.c)
target_compile_features(route_example PRIVATE c_std_11)
target_link_libraries(route_example PRIVATE Flayer::route)
