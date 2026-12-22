cmake_minimum_required(VERSION 3.22.1)
project(tripwire C CXX)
set(CORE ${CMAKE_CURRENT_SOURCE_DIR}/../../../../native-core)
add_library(tripwire SHARED native.cpp)
target_include_directories(tripwire PRIVATE ${CORE} ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(tripwire PRIVATE -Wall -Wno-unused-function -Wno-unused-variable
    -ffunction-sections -fdata-sections -fstack-protector-strong)
target_link_options(tripwire PRIVATE -Wl,--gc-sections -Wl,-z,max-page-size=16384)
target_link_libraries(tripwire log)
