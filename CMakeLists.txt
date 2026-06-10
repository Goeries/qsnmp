cmake_minimum_required(VERSION 3.22)

project(qsnmp
    VERSION 0.1.0
    DESCRIPTION "Asynchronous SNMP Manager and Agent for Qt 6"
    LANGUAGES CXX
)

# asn1 requires GCC >= 14.2 (std::expected with monadic ops; Clang 18 with
# libstdc++ reports __cpp_concepts 201907 and loses <expected> entirely).
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 14.2)
    message(FATAL_ERROR "qsnmp requires GCC >= 14.2 (found ${CMAKE_CXX_COMPILER_VERSION}); configure with -DCMAKE_CXX_COMPILER=g++-14")
endif()

add_subdirectory(external/asn1)
add_subdirectory(external/qtcoroutine)

find_package(Qt6 REQUIRED COMPONENTS Core Network)

add_library(qsnmp INTERFACE)
add_library(qsnmp::qsnmp ALIAS qsnmp)

target_include_directories(qsnmp INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_compile_features(qsnmp INTERFACE cxx_std_23)

target_link_libraries(qsnmp INTERFACE
    asn1::asn1
    qtcoroutine::qtcoroutine
    Qt6::Core
    Qt6::Network
)

if(PROJECT_IS_TOP_LEVEL)
    enable_testing()
    add_subdirectory(tests)
endif()

option(QSNMP_BUILD_EXAMPLES "Build examples" OFF)
if(QSNMP_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()
