cmake_minimum_required(VERSION 3.22.1)
project(slowburn C CXX)
set(CORE ${CMAKE_CURRENT_SOURCE_DIR}/../../../../native-core)
add_library(slowburn SHARED native.cpp)
target_include_directories(slowburn PRIVATE ${CORE} ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(slowburn PRIVATE -Wall -Wno-unused-function -Wno-unused-variable
    -ffunction-sections -fdata-sections -fstack-protector-strong)
target_link_options(slowburn PRIVATE -Wl,--gc-sections -Wl,-z,max-page-size=16384)
target_link_libraries(slowburn log)
