cmake_minimum_required(VERSION 3.16)
project(srtla_rec VERSION 1.0.0)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}/cmake/Modules")

include(FetchContent)
include(ExternalProject)
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

ExternalProject_Add(srt_ext
    GIT_REPOSITORY https://github.com/Haivision/srt.git
    GIT_TAG v1.5.4
    GIT_SHALLOW TRUE
    UPDATE_COMMAND ""
    PATCH_COMMAND git apply ${CMAKE_CURRENT_SOURCE_DIR}/patches/srt-ext-channel.patch ${CMAKE_CURRENT_SOURCE_DIR}/patches/srt-early.patch
    CMAKE_ARGS
        -DCMAKE_POLICY_VERSION_MINIMUM=3.5
        -DCMAKE_BUILD_TYPE=Release
        -DCMAKE_INSTALL_PREFIX=<INSTALL_DIR>
        -DCMAKE_INSTALL_LIBDIR=lib
        -DENABLE_SHARED=OFF
        -DENABLE_STATIC=ON
        -DENABLE_APPS=OFF
        -DUSE_ENCLIB=openssl-evp
    BUILD_BYPRODUCTS <INSTALL_DIR>/lib/libsrt.a)
ExternalProject_Get_Property(srt_ext INSTALL_DIR)
file(MAKE_DIRECTORY ${INSTALL_DIR}/include)
add_library(srt_static STATIC IMPORTED)
set_target_properties(srt_static PROPERTIES
    IMPORTED_LOCATION ${INSTALL_DIR}/lib/libsrt.a
    INTERFACE_INCLUDE_DIRECTORIES ${INSTALL_DIR}/include
    INTERFACE_LINK_LIBRARIES "OpenSSL::Crypto;Threads::Threads")
add_dependencies(srt_static srt_ext)

# Fetch and build spdlog statically
FetchContent_Declare(
    spdlog
    GIT_REPOSITORY https://github.com/irlserver/spdlog.git
    GIT_TAG 1.9.2
)
set(SPDLOG_BUILD_SHARED OFF CACHE BOOL "Build spdlog as shared library")
set(SPDLOG_BUILD_EXAMPLE OFF CACHE BOOL "Build spdlog examples")
FetchContent_MakeAvailable(spdlog)

add_library(common_obj OBJECT
    src/common.c
    src/common.h)

# Everything the receiver is made of except its main(), so the test targets can
# link the same objects.
add_library(rec_obj OBJECT
    src/connection/connection.cpp
    src/connection/connection_group.cpp
    src/connection/connection_registry.cpp
    src/quality/metrics_collector.cpp
    src/quality/quality_evaluator.cpp
    src/quality/load_balancer.cpp
    src/protocol/srtla_handler.cpp
    src/protocol/srt_handler.cpp
    src/metrics/prometheus.cpp
    src/utils/network_utils.cpp
    src/utils/nak_dedup.cpp
    src/utils/auth_rate_limiter.cpp
    src/doink/bridge.cpp
    src/doink/cookie.cpp
    src/doink/key.c
    src/doink/link_stats.cpp
    src/doink-srt.c)

target_include_directories(rec_obj PUBLIC
    "deps/argparse/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(rec_obj PUBLIC spdlog::spdlog srt_static OpenSSL::Crypto Threads::Threads)
target_compile_features(rec_obj PUBLIC cxx_std_17)
target_compile_definitions(rec_obj PUBLIC VERSION="${CMAKE_PROJECT_VERSION}")

add_executable(srtla_rec src/receiver_main.cpp)

target_link_libraries(srtla_rec PRIVATE
    rec_obj
    common_obj
    spdlog::spdlog
)
target_compile_features(srtla_rec PRIVATE cxx_std_17)
#target_compile_options(srtla_rec PRIVATE -Wall -Wextra)

add_executable(test_metrics src/metrics/test_metrics.cpp)
target_link_libraries(test_metrics PRIVATE rec_obj common_obj spdlog::spdlog)
target_compile_options(test_metrics PRIVATE -UNDEBUG) # the checks are assert()s

add_executable(test_forward_policy src/protocol/test_forward_policy.cpp)
target_include_directories(test_forward_policy PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_features(test_forward_policy PRIVATE cxx_std_17)
target_compile_options(test_forward_policy PRIVATE -UNDEBUG) # the checks are assert()s

add_executable(srtla_send
    src/sender.cpp
    src/sender.h)

target_include_directories(srtla_send PRIVATE
    "deps/argparse/include")
target_link_libraries(srtla_send PRIVATE
    common_obj
    spdlog::spdlog
)
target_compile_features(srtla_send PRIVATE cxx_std_17)
#target_compile_options(srtla_send PRIVATE -Wall -Wextra)
target_compile_definitions(srtla_send PUBLIC VERSION="${CMAKE_PROJECT_VERSION}")

add_executable(doink-srt src/doink-srt.c src/doink/key.c)
target_include_directories(doink-srt PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(doink-srt PRIVATE srt_static)
set_target_properties(doink-srt PROPERTIES LINKER_LANGUAGE CXX)
target_compile_definitions(doink-srt PRIVATE DOINK_SRT_MAIN)

add_executable(test_doink src/doink/test_doink.cpp)
target_link_libraries(test_doink PRIVATE rec_obj common_obj spdlog::spdlog)
target_compile_options(test_doink PRIVATE -UNDEBUG)

if(NOT CMAKE_CONFIGURATION_TYPES AND NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()
install(TARGETS srtla_rec srtla_send doink-srt RUNTIME DESTINATION bin)
