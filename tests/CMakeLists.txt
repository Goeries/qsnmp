set(CMAKE_AUTOMOC ON)

find_package(Qt6 REQUIRED COMPONENTS Test Network)

# Every test is one .cpp using the QtTest framework (QTEST_GUILESS_MAIN).
function(qsnmp_add_test name)
    add_executable(${name} ${name}.cpp)
    target_link_libraries(${name} PRIVATE qsnmp::qsnmp Qt6::Test)
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES TIMEOUT 120)
endfunction()

qsnmp_add_test(test_scaffold)
qsnmp_add_test(test_wire)
qsnmp_add_test(test_message)
qsnmp_add_test(test_crypto)
qsnmp_add_test(test_v3)
qsnmp_add_test(test_transport)
qsnmp_add_test(test_session)
qsnmp_add_test(test_v3flow)
qsnmp_add_test(test_agent)

# pysnmp/pyasn1 interop suite (label "interop") — owned by qa, task #7.
add_subdirectory(interop)

# malformed-datagram corpus (label "robustness") — owned by qa, task #8.
add_subdirectory(robustness)
