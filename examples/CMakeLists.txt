# Small runnable programs demonstrating the public API.
# Configure with -DQSNMP_BUILD_EXAMPLES=ON.

function(qsnmp_add_example name)
    add_executable(${name} ${name}.cpp)
    target_link_libraries(${name} PRIVATE qsnmp::qsnmp)
endfunction()

qsnmp_add_example(qsnmpget)    # snmpget-style CLI: session.get + typed errors
qsnmp_add_example(qsnmpwalk)   # subtree walk: getNext (v1) / getBulk (v2c)
qsnmp_add_example(qsnmptrapd)  # trap/inform receiver with automatic inform acks
qsnmp_add_example(qsnmpagentd) # agent daemon: MIB registry, writes, traps
