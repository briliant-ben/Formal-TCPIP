cmake_minimum_required(VERSION 3.16)
project(FormalTCPIP VERSION 1.1.0 LANGUAGES C)

option(TCPIP_STACK_STRICT "Enable runtime FSA_STRICT invariant and contract checks" OFF)
option(TCPIP_PROFILE_TINY "Build Tiny footprint profile (<56 KiB RAM)" OFF)
option(TCPIP_ENABLE_FREERTOS "Build FreeRTOS port static library (requires FreeRTOS headers)" OFF)
option(TCPIP_BUILD_TESTS "Build verification suites, fuzzer, benchmark, and TAP demo" ON)
option(TCPIP_INSTALL "Generate CMake install and export targets" ON)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
find_package(Threads REQUIRED)

set(TCPIP_STACK_GENERATED_SOURCES
    code/generated/stack/fsa_sys_port.c
    code/generated/stack/fsa_frame_pool.c
    code/generated/stack/fsa_stack_actor.c
    code/generated/stack/fsa_eth_ip.c
    code/generated/stack/fsa_arp.c
    code/generated/stack/fsa_udp.c
    code/generated/stack/fsa_tcp.c
    code/generated/stack/tcpip_stack.c
)
if(NOT TCPIP_PROFILE_TINY)
    list(APPEND TCPIP_STACK_GENERATED_SOURCES
        code/generated/stack/fsa_reass.c
        code/generated/stack/fsa_ip6.c
        code/generated/stack/fsa_ndp.c
        code/generated/stack/fsa_reass6.c
        code/generated/stack/fsa_dhcp.c
        code/generated/stack/fsa_dns.c
        code/generated/stack/fsa_igmp.c
        code/generated/stack/fsa_mldv2.c
        code/generated/stack/fsa_dhcp6.c
        code/generated/stack/fsa_autoip.c
        code/generated/stack/fsa_sntp.c
    )
endif()

set(TCPIP_STACK_RUNTIME_SOURCES
    code/src/host_runtime.c
    code/src/tcpip_sock.c
    code/src/tcpip_mdns.c
)
set(TCPIP_STACK_NOSYS_SOURCES
    code/ports/nosys/tcpip_os_port_nosys.c
)
set(TCPIP_STACK_POSIX_SOURCES
    code/ports/posix/tcpip_os_port_posix.c
    code/ports/posix/tcpip_wire_posix.c
)
set(TCPIP_STACK_FREERTOS_SOURCES
    code/ports/freertos/tcpip_os_port_freertos.c
)

set(TCPIP_WARN_FLAGS
    -Wall
    -Wextra
    -Werror
    -Wsign-compare
    -Wtype-limits
)

add_library(tcpip_stack_nosys STATIC
    ${TCPIP_STACK_GENERATED_SOURCES}
    ${TCPIP_STACK_RUNTIME_SOURCES}
    ${TCPIP_STACK_NOSYS_SOURCES}
)
set_target_properties(tcpip_stack_nosys PROPERTIES EXPORT_NAME nosys)
add_library(FormalTCPIP::nosys ALIAS tcpip_stack_nosys)
add_library(tcpip::nosys ALIAS tcpip_stack_nosys)
target_include_directories(tcpip_stack_nosys PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/code/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/code/generated/stack>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/formal_tcpip>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/formal_tcpip/generated/stack>
)
target_compile_definitions(tcpip_stack_nosys PUBLIC FSA_HOST_NO_SYS=1)
if(TCPIP_STACK_STRICT)
    target_compile_definitions(tcpip_stack_nosys PUBLIC FSA_STRICT=1)
endif()
if(TCPIP_PROFILE_TINY)
    target_compile_definitions(tcpip_stack_nosys PUBLIC TCPIP_PROFILE_TINY=1)
endif()
target_compile_options(tcpip_stack_nosys PRIVATE ${TCPIP_WARN_FLAGS})

add_library(tcpip_stack_posix STATIC
    ${TCPIP_STACK_GENERATED_SOURCES}
    ${TCPIP_STACK_RUNTIME_SOURCES}
    ${TCPIP_STACK_POSIX_SOURCES}
)
set_target_properties(tcpip_stack_posix PROPERTIES EXPORT_NAME posix)
add_library(FormalTCPIP::posix ALIAS tcpip_stack_posix)
add_library(tcpip::posix ALIAS tcpip_stack_posix)
target_include_directories(tcpip_stack_posix PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/code/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/code/generated/stack>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/formal_tcpip>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/formal_tcpip/generated/stack>
)
target_compile_definitions(tcpip_stack_posix PUBLIC FSA_HOST_NO_SYS=0)
if(TCPIP_STACK_STRICT)
    target_compile_definitions(tcpip_stack_posix PUBLIC FSA_STRICT=1)
endif()
if(TCPIP_PROFILE_TINY)
    target_compile_definitions(tcpip_stack_posix PUBLIC TCPIP_PROFILE_TINY=1)
endif()
target_compile_options(tcpip_stack_posix PRIVATE ${TCPIP_WARN_FLAGS})
target_link_libraries(tcpip_stack_posix PUBLIC Threads::Threads)

if(TCPIP_ENABLE_FREERTOS)
    add_library(tcpip_stack_freertos STATIC
        ${TCPIP_STACK_GENERATED_SOURCES}
        ${TCPIP_STACK_RUNTIME_SOURCES}
        ${TCPIP_STACK_FREERTOS_SOURCES}
    )
    set_target_properties(tcpip_stack_freertos PROPERTIES EXPORT_NAME freertos)
    add_library(FormalTCPIP::freertos ALIAS tcpip_stack_freertos)
    add_library(tcpip::freertos ALIAS tcpip_stack_freertos)
    target_include_directories(tcpip_stack_freertos PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/code/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/code/generated/stack>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/formal_tcpip>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/formal_tcpip/generated/stack>
    )
    target_compile_definitions(tcpip_stack_freertos PUBLIC FSA_HOST_NO_SYS=0 FSA_HOST_FREERTOS=1)
    if(TCPIP_STACK_STRICT)
        target_compile_definitions(tcpip_stack_freertos PUBLIC FSA_STRICT=1)
    endif()
    if(TCPIP_PROFILE_TINY)
        target_compile_definitions(tcpip_stack_freertos PUBLIC TCPIP_PROFILE_TINY=1)
    endif()
    target_compile_options(tcpip_stack_freertos PRIVATE ${TCPIP_WARN_FLAGS})
endif()

if(TCPIP_INSTALL)
    set(FORMAL_TCPIP_INSTALL_TARGETS tcpip_stack_nosys tcpip_stack_posix)
    if(TCPIP_ENABLE_FREERTOS)
        list(APPEND FORMAL_TCPIP_INSTALL_TARGETS tcpip_stack_freertos)
    endif()
    install(TARGETS ${FORMAL_TCPIP_INSTALL_TARGETS}
        EXPORT FormalTCPIPTargets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    )
    install(FILES
        code/include/tcpip_config.h
        code/include/tcpip_os_port.h
        code/include/host_runtime.h
        code/include/tcpip_sock.h
        code/include/tcpip_mdns.h
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/formal_tcpip
    )
    install(DIRECTORY code/generated/stack/
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/formal_tcpip/generated/stack
        FILES_MATCHING PATTERN "*.h"
    )
    install(EXPORT FormalTCPIPTargets
        FILE FormalTCPIPTargets.cmake
        NAMESPACE FormalTCPIP::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/FormalTCPIP
    )
    configure_package_config_file(
        ${CMAKE_CURRENT_SOURCE_DIR}/code/cmake/FormalTCPIPConfig.cmake.in
        ${CMAKE_CURRENT_BINARY_DIR}/FormalTCPIPConfig.cmake
        INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/FormalTCPIP
    )
    write_basic_package_version_file(
        ${CMAKE_CURRENT_BINARY_DIR}/FormalTCPIPConfigVersion.cmake
        VERSION ${PROJECT_VERSION}
        COMPATIBILITY SameMajorVersion
    )
    install(FILES
        ${CMAKE_CURRENT_BINARY_DIR}/FormalTCPIPConfig.cmake
        ${CMAKE_CURRENT_BINARY_DIR}/FormalTCPIPConfigVersion.cmake
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/FormalTCPIP
    )
endif()

if(TCPIP_BUILD_TESTS)
    enable_testing()

    add_executable(stack_suite_nosys tests/stack_suite.c)
    target_compile_options(stack_suite_nosys PRIVATE ${TCPIP_WARN_FLAGS})
    target_link_libraries(stack_suite_nosys PRIVATE tcpip_stack_nosys)
    add_test(NAME stack_suite_nosys COMMAND stack_suite_nosys)

    add_executable(stack_suite_posix tests/stack_suite.c)
    target_compile_options(stack_suite_posix PRIVATE ${TCPIP_WARN_FLAGS})
    target_link_libraries(stack_suite_posix PRIVATE tcpip_stack_posix)
    add_test(NAME stack_suite_posix COMMAND stack_suite_posix)

    add_executable(stack_bench demo/stack_bench.c)
    target_compile_options(stack_bench PRIVATE ${TCPIP_WARN_FLAGS})
    target_link_libraries(stack_bench PRIVATE tcpip_stack_nosys)

    add_executable(stack_tap_demo demo/stack_tap_demo.c)
    target_compile_options(stack_tap_demo PRIVATE ${TCPIP_WARN_FLAGS})
    target_link_libraries(stack_tap_demo PRIVATE tcpip_stack_posix)

    add_executable(stack_fuzz
        tests/stack_fuzz.c
        ${TCPIP_STACK_GENERATED_SOURCES}
    )
    target_include_directories(stack_fuzz PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/code/include
        ${CMAKE_CURRENT_SOURCE_DIR}/code/generated/stack
    )
    target_compile_definitions(stack_fuzz PRIVATE
        FSA_STRICT=1
        FSA_FUZZ_STANDALONE=1
        FSA_HOST_NO_SYS=1
    )
    target_compile_options(stack_fuzz PRIVATE ${TCPIP_WARN_FLAGS})
    add_test(NAME stack_fuzz COMMAND stack_fuzz --iters 2000)

    if(NOT TCPIP_PROFILE_TINY)
        find_package(OpenSSL QUIET)
        if(OpenSSL_FOUND)
            add_executable(stack_http_tls_demo demo/stack_http_tls_demo.c)
            target_compile_options(stack_http_tls_demo PRIVATE ${TCPIP_WARN_FLAGS})
            target_link_libraries(stack_http_tls_demo PRIVATE tcpip_stack_posix OpenSSL::SSL OpenSSL::Crypto)
            add_test(NAME stack_http_tls_selftest COMMAND stack_http_tls_demo --selftest)
        endif()
    endif()
endif()
