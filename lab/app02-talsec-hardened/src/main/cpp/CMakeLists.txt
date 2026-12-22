cmake_minimum_required(VERSION 3.22.1)
project(raspguard C CXX)
set(CORE ${CMAKE_CURRENT_SOURCE_DIR}/../../../../native-core)
add_library(raspguard SHARED native.cpp)
target_include_directories(raspguard PRIVATE ${CORE} ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(raspguard PRIVATE -Wall -Wno-unused-function -Wno-unused-variable
    -ffunction-sections -fdata-sections)
target_link_options(raspguard PRIVATE -Wl,--gc-sections -Wl,-z,max-page-size=16384)
target_link_libraries(raspguard log)
