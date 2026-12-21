cmake_minimum_required(VERSION 3.22.1)
project(antidbg C CXX)
set(CORE ${CMAKE_CURRENT_SOURCE_DIR}/../../../../native-core)
add_library(antidbg SHARED native.cpp)
target_include_directories(antidbg PRIVATE ${CORE} ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(antidbg PRIVATE -Wall -Wno-unused-function -Wno-unused-variable
    -ffunction-sections -fdata-sections)
target_link_options(antidbg PRIVATE -Wl,--gc-sections -Wl,-z,max-page-size=16384)
target_link_libraries(antidbg log)
