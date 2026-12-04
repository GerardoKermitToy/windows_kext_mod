# --help prevents every case from loading the driver, even if parsing regresses.
function(check_parse expected)
    execute_process(
        COMMAND "${MONITOR}" --duration 1 --help ${ARGN}
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 5
    )
    if(NOT "${result}" STREQUAL "${expected}")
        message(FATAL_ERROR "Args '${ARGN}': expected exit ${expected}, got ${result}\n${output}${error}")
    endif()
    if(expected EQUAL 0 AND NOT output MATCHES "With --match, delay only matching connections;")
        message(FATAL_ERROR "Help does not document match-only verdict delay")
    endif()
    if(expected EQUAL 0 AND NOT output MATCHES "V: accept \\| permanent-accept")
        message(FATAL_ERROR "Help does not list permanent-accept")
    endif()
    if(expected EQUAL 0 AND NOT output MATCHES "--suspend-pid-on-verdict-delay")
        message(FATAL_ERROR "Help does not document PID suspension")
    endif()
    if(expected EQUAL 0 AND NOT output MATCHES "--no-inbound-udp-pid-fallback")
        message(FATAL_ERROR "Help does not document the inbound UDP PID fallback opt-out")
    endif()
    if(expected EQUAL 0 AND NOT output MATCHES "EnableInboundUdpCacheMissPidFallback=0")
        message(FATAL_ERROR "Help does not document the disabled registry value")
    endif()
    if(expected EQUAL 0 AND NOT output MATCHES "--verdict-packet-only")
        message(FATAL_ERROR "Help does not document the packet-only verdict filter")
    endif()
    if(expected EQUAL 0 AND NOT output MATCHES "Matching ALE requests \\(layer=4\\) get Accept instead")
        message(FATAL_ERROR "Help does not document one-shot ALE Accept with the packet-only filter")
    endif()
    if(expected EQUAL 0 AND output MATCHES "redirect-")
        message(FATAL_ERROR "Help still advertises unsupported redirection")
    endif()
    if(expected EQUAL 2 AND NOT output MATCHES "ERROR: --verdict-delay-ms")
        message(FATAL_ERROR "Invalid delay did not produce the expected error: ${output}")
    endif()
endfunction()

check_parse(0)
check_parse(0 --no-inbound-udp-pid-fallback)
check_parse(0 --no-inbound-udp-pid-fallback --verdict-delay-ms 250)
foreach(delay IN ITEMS 0 1 250 4294967295)
    check_parse(0 --verdict-delay-ms "${delay}")
endforeach()
check_parse(0 --verdict-delay-ms 250 --no-verdicts)
check_parse(0 --verdict-delay-ms 250 --verdict accept --match 127.0.0.1)
check_parse(0 --verdict-delay-ms 250 --verdict accept --match 127.0.0.1:9999)
check_parse(0 --verdict permanent-accept)
check_parse(0 --verdict permanent-accept --verdict-delay-ms 250)
check_parse(0 --verdict permanent-accept --match 127.0.0.1 --verdict-delay-ms 0)
check_parse(0 --verdict permanent-accept --match 127.0.0.1:9999 --verdict-delay-ms 250)
check_parse(0 --suspend-pid-on-verdict-delay)
check_parse(0 --suspend-pid-on-verdict-delay --verdict-delay-ms 0)
check_parse(0 --suspend-pid-on-verdict-delay --no-verdicts --verdict-delay-ms 250)
check_parse(0 --suspend-pid-on-verdict-delay --verdict permanent-accept
              --match 127.0.0.1:9999 --verdict-delay-ms 250)

foreach(delay IN ITEMS -1 +1 abc 1.5 250ms " 250" 4294967296 18446744073709551616)
    check_parse(2 --verdict-delay-ms "${delay}")
endforeach()
check_parse(2 --verdict-delay-ms)

# Keep the empty argument explicit rather than losing it through list expansion.
execute_process(
    COMMAND "${MONITOR}" --duration 1 --help --verdict-delay-ms ""
    RESULT_VARIABLE result
    TIMEOUT 5
)
if(NOT "${result}" STREQUAL "2")
    message(FATAL_ERROR "Empty delay: expected exit 2, got ${result}")
endif()
message(STATUS "PASS: verdict delay CLI validation")

foreach(verdict IN ITEMS accept permanent-accept block drop permanent-block permanent-drop)
    check_parse(0 --verdict "${verdict}")
    check_parse(0 --verdict "${verdict}" --verdict-packet-only)
    check_parse(0 --verdict-packet-only --verdict "${verdict}" --match 127.0.0.1:9999)
    check_parse(0 --verdict "${verdict}" --match "[::1]:9999" --verdict-packet-only
                  --verdict-delay-ms 1 --no-verdicts)
endforeach()

execute_process(
    COMMAND "${MONITOR}" --duration 1 --help --verdict-packet-only
    RESULT_VARIABLE result
    OUTPUT_VARIABLE output
    ERROR_VARIABLE error
    TIMEOUT 5
)
if(NOT "${result}" STREQUAL "2" OR
   NOT output MATCHES "ERROR: --verdict-packet-only requires --verdict")
    message(FATAL_ERROR "Packet-only filter without verdict was not rejected: ${result}\n${output}${error}")
endif()

foreach(verdict IN ITEMS redirect-dns redirect-tunnel redirect-split)
    execute_process(
        COMMAND "${MONITOR}" --duration 1 --help --verdict "${verdict}"
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 5
    )
    if(NOT "${result}" STREQUAL "2" OR NOT output MATCHES "ERROR: unknown verdict")
        message(FATAL_ERROR "Unsupported verdict '${verdict}' was not rejected: ${result}\n${output}${error}")
    endif()
endforeach()
