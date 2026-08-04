# Interop tests against pysnmp/pyasn1 (task #7). Labeled "interop": the CI
# gcc/asan jobs exclude them (-LE interop); the interop job selects them
# (-L interop) and provides QSNMP_INTEROP_PYTHON. Locally the fixture falls
# back to the conventional venv at tests/interop/.venv, then python3; tests
# QSKIP (visibly) when no usable python is found.
function(qsnmp_add_interop_test name)
    add_executable(${name} ${name}.cpp)
    target_link_libraries(${name} PRIVATE qsnmp::qsnmp Qt6::Test)
    target_compile_definitions(${name} PRIVATE
        QSNMP_INTEROP_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES TIMEOUT 300 LABELS interop)
endfunction()

qsnmp_add_interop_test(test_interop_codec)
qsnmp_add_interop_test(test_interop_manager)
qsnmp_add_interop_test(test_interop_agent)
qsnmp_add_interop_test(test_interop_notifications)
qsnmp_add_interop_test(test_interop_v3)
qsnmp_add_interop_test(test_interop_usm)
qsnmp_add_interop_test(test_interop_v3agent)
