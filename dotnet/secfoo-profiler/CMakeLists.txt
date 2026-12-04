cmake_minimum_required(VERSION 3.16)
project(secfoo_profiler LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(secfoo_profiler SHARED secfoo_profiler.cpp)
set_target_properties(secfoo_profiler PROPERTIES
    OUTPUT_NAME "secfoo_profiler"
    PREFIX ""
)

if(UNIX AND NOT APPLE)
    target_link_options(secfoo_profiler PRIVATE -Wl,--exclude-libs,ALL)
endif()
