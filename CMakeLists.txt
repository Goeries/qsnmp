cmake_minimum_required(VERSION 3.22)

project(qsnmp
    VERSION 0.3.0
    DESCRIPTION "Asynchronous SNMP Manager and Agent for Qt 6"
    LANGUAGES CXX
)

# asn1 requires GCC >= 14.2 (std::expected with monadic ops; Clang 18 with
# libstdc++ reports __cpp_concepts 201907 and loses <expected> entirely).
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 14.2)
    message(FATAL_ERROR "qsnmp requires GCC >= 14.2 (found ${CMAKE_CXX_COMPILER_VERSION}); configure with -DCMAKE_CXX_COMPILER=g++-14")
endif()

# Vendored dependencies, guarded: a parent project that already provides
# these targets (its own submodule pins) wins, and the copies under
# external/ then serve only standalone builds and CI.
if(NOT TARGET asn1::asn1)
    if(NOT EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/external/asn1/CMakeLists.txt)
        message(FATAL_ERROR "external/asn1 submodule is not initialized; run: git submodule update --init")
    endif()
    add_subdirectory(external/asn1)
endif()

if(NOT TARGET qtcoroutine::qtcoroutine)
    if(NOT EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/external/qtcoroutine/CMakeLists.txt)
        message(FATAL_ERROR "external/qtcoroutine submodule is not initialized; run: git submodule update --init")
    endif()
    add_subdirectory(external/qtcoroutine)
endif()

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

# --- SNMPv3 privacy: DES/AES via OpenSSL EVP ------------------------------
# AUTO (default): enabled when OpenSSL >= 3.0 is found, silently skipped
#                 otherwise (qsnmp then supports noAuthNoPriv/authNoPriv only;
#                 authentication needs no OpenSSL — it uses Qt crypto).
# ON:             required — configuration fails without OpenSSL.
# OFF:            never link OpenSSL.
# Note: single-DES (usmDESPrivProtocol) additionally needs OpenSSL's *legacy*
# provider at runtime; qsnmp::crypto::desCbcStatus() reports that clearly.
set(QSNMP_WITH_PRIVACY "AUTO" CACHE STRING "SNMPv3 privacy support via OpenSSL (AUTO/ON/OFF)")
set_property(CACHE QSNMP_WITH_PRIVACY PROPERTY STRINGS AUTO ON OFF)

if(NOT QSNMP_WITH_PRIVACY MATCHES "^(AUTO|ON|OFF)$")
    message(FATAL_ERROR "QSNMP_WITH_PRIVACY must be AUTO, ON or OFF (got '${QSNMP_WITH_PRIVACY}')")
endif()

set(QSNMP_PRIVACY_ENABLED FALSE)
if(QSNMP_WITH_PRIVACY STREQUAL "ON")
    find_package(OpenSSL 3.0 REQUIRED)
    set(QSNMP_PRIVACY_ENABLED TRUE)
elseif(QSNMP_WITH_PRIVACY STREQUAL "AUTO")
    find_package(OpenSSL 3.0 QUIET)
    if(OPENSSL_FOUND)
        set(QSNMP_PRIVACY_ENABLED TRUE)
    endif()
endif()

if(QSNMP_PRIVACY_ENABLED)
    target_link_libraries(qsnmp INTERFACE OpenSSL::Crypto)
    target_compile_definitions(qsnmp INTERFACE QSNMP_HAS_PRIVACY=1)
    message(STATUS "qsnmp: SNMPv3 privacy enabled (OpenSSL ${OPENSSL_VERSION})")
else()
    message(STATUS "qsnmp: SNMPv3 privacy disabled (QSNMP_WITH_PRIVACY=${QSNMP_WITH_PRIVACY}) — auth-only USM")
endif()

if(PROJECT_IS_TOP_LEVEL)
    enable_testing()
    add_subdirectory(tests)
endif()

option(QSNMP_BUILD_EXAMPLES "Build examples" OFF)
if(QSNMP_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()
