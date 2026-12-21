cmake_minimum_required(VERSION 3.22.1)
project(unpack C CXX)
set(CORE ${CMAKE_CURRENT_SOURCE_DIR}/../../../../native-core)
add_library(unpack SHARED native.cpp)
target_include_directories(unpack PRIVATE ${CORE} ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(unpack PRIVATE -Wall -Wno-unused-function -Wno-unused-variable
    -ffunction-sections -fdata-sections)
target_link_options(unpack PRIVATE -Wl,--gc-sections -Wl,-z,max-page-size=16384)
# android: AAssetManager, so the ciphertext never passes through Java
target_link_libraries(unpack log android)
