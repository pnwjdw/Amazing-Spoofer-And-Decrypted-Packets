cmake_minimum_required(VERSION 3.21)

project(AmazingRpLogger LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(amazing_rp_logger SHARED
    src/dllmain.cpp
    src/core/console.cpp
    src/core/pattern.cpp
    src/crypto/aes.cpp
    src/crypto/sha1.cpp
    src/crypto/sha256.cpp
    src/net/session.cpp
    src/net/candidates.cpp
    src/net/frame.cpp
    src/net/msgpack.cpp
    src/net/observer.cpp
    src/spoof/spoof.cpp
)

target_include_directories(amazing_rp_logger SYSTEM BEFORE PRIVATE third_party/raknet)
target_include_directories(amazing_rp_logger PRIVATE src)

target_compile_definitions(amazing_rp_logger PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _CRT_SECURE_NO_WARNINGS
)

if(MSVC)
    target_compile_options(amazing_rp_logger PRIVATE /W4 /permissive- /EHsc)
    set_property(TARGET amazing_rp_logger PROPERTY
        MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_link_options(amazing_rp_logger PRIVATE /MANIFEST:NO)
endif()

set_target_properties(amazing_rp_logger PROPERTIES
    SUFFIX ".dll"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_SOURCE_DIR}/bin"
    RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_SOURCE_DIR}/bin"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_SOURCE_DIR}/bin"
)
