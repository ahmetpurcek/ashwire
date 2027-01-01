cmake_minimum_required(VERSION 3.16)
project(Ashwire VERSION 2.0.0 LANGUAGES C)

# Pure C11 Headless NDR / IDS / Packet Forensics / SOAR Engine.
# Zero desktop GUI dependencies (no X11, Wayland, OpenGL, or font stack).
# Endpoint agents (agent/) and remote 24/7 sensors (probe/) have their own
# completely independent CMakeLists.txt projects and do not require building
# or configuring this root project.

set(ASHWIRE_DATA_DIR "${CMAKE_INSTALL_PREFIX}/share/ashwire")

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

option(ASHWIRE_BUILD_FUZZERS
    "Build optional libFuzzer targets (requires Clang; disabled by default)"
    OFF)

option(ASHWIRE_ENABLE_ASAN_UBSAN
    "Build with AddressSanitizer + UndefinedBehaviorSanitizer"
    OFF)

option(ASHWIRE_ENABLE_TSAN
    "Build with ThreadSanitizer (mutually exclusive with ASan)"
    OFF)

if(ASHWIRE_ENABLE_ASAN_UBSAN AND ASHWIRE_ENABLE_TSAN)
    message(FATAL_ERROR "ASHWIRE_ENABLE_ASAN_UBSAN and ASHWIRE_ENABLE_TSAN cannot be enabled simultaneously")
endif()

if(ASHWIRE_ENABLE_ASAN_UBSAN)
    add_compile_options(-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all)
    add_link_options(-fsanitize=address,undefined)
elseif(ASHWIRE_ENABLE_TSAN)
    add_compile_options(-g -O1 -fno-omit-frame-pointer -fsanitize=thread)
    add_link_options(-fsanitize=thread)
endif()

option(ASHWIRE_BUILD_PROBE
    "Also include standalone probe/ subproject in this build tree"
    OFF)

option(ASHWIRE_BUILD_AGENT
    "Also include standalone agent/ subproject in this build tree"
    OFF)

function(ashwire_harden target)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        if(NOT ASHWIRE_ENABLE_ASAN_UBSAN AND NOT ASHWIRE_ENABLE_TSAN)
            target_compile_options(${target} PRIVATE
                -fstack-protector-strong
                -D_FORTIFY_SOURCE=2
            )
            target_link_options(${target} PRIVATE
                -Wl,-z,relro,-z,now
            )
        endif()
    endif()
endfunction()

# --- Core Engine Dependencies (headless Linux C11 stack only) ---
find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)
pkg_check_modules(PCRE2 IMPORTED_TARGET libpcre2-8)
find_package(OpenSSL)
find_package(Threads REQUIRED)

# --- Single Source of Truth: libashwire_core (STATIC) ---
set(ASHWIRE_CORE_SOURCES
    # core
    src/core/platform.c
    src/core/utils.c
    src/core/app_config.c
    src/core/scope_manager.c
    src/core/zones.c
    src/core/engine_runtime.c
    src/core/restore.c
    src/core/feed_update.c
    src/core/https_client.c
    src/core/secrets.c
    src/core/oui_db.c
    src/core/storage.c
    src/core/demo.c

    # discovery
    src/discovery/arp_scanner.c
    src/discovery/arp_block.c
    src/discovery/passive_discovery.c
    src/discovery/iot_names.c
    src/discovery/raw_inject.c

    # siphon (packet capture & forensics)
    src/siphon/siphon.c
    src/siphon/own_frames.c
    src/siphon/siphon_replay.c
    src/siphon/siphon_stats.c
    src/siphon/tcp_stream.c
    src/siphon/object_export.c
    src/siphon/tls_decrypt.c
    src/siphon/flight_rec.c
    src/siphon/filter_engine.c
    src/siphon/quic_sni.c

    # warden (IDS, anomaly & threat intel)
    src/warden/warden.c
    src/warden/warden_sig.c
    src/warden/warden_defrag.c
    src/warden/warden_gate.c
    src/warden/warden_slowscan.c
    src/warden/warden_attempts.c
    src/warden/warden_logins.c
    src/warden/warden_web.c
    src/warden/warden_http.c
    src/warden/device_addr.c
    src/warden/text_find.c
    src/warden/warden_verdicts.c
    src/core/networks.c
    src/core/hands_off.c
    src/siphon/capture_lanes.c
    src/warden/warden_stream.c
    src/warden/behavior.c
    src/warden/threat_intel.c
    src/warden/telemetry_log.c

    # policy (arbiter, aegis SOAR & notifications)
    src/policy/arbiter.c
    src/policy/arbiter_ratelimit.c
    src/policy/arbiter_backend.c
    src/policy/aegis.c
    src/policy/notifier.c
    src/policy/snmp.c
    src/policy/switches.c

    # intel (topology & dossier reports)
    src/intel/atlas.c
    src/intel/atlas_mmdb.c
    src/intel/dossier.c
    src/intel/device_risk.c

    # sensors (agents, flows & remote probes)
    src/sensors/sensor_ca.c
    src/sensors/agent_server.c
    src/sensors/flow_collector.c
    src/sensors/probe_client.c
    src/sensors/log_import.c

    # ai (analyst, JSON, local LLM & action tools)
    src/ai/ai_json.c
    src/ai/ai_analyst.c
    src/ai/ai_llm.c
    src/ai/ai_tools.c

    # sonar
    src/sonar/sonar.c
    src/sonar/service_probe.c
    src/sonar/cve_db.c
    src/sonar/cve_nvd.c
    src/sonar/cve_update.c
    src/sonar/audit_probe.c
    src/sonar/sonar_import.c
    src/sonar/sonar_yaml.c
)

add_library(ashwire_core STATIC ${ASHWIRE_CORE_SOURCES})
target_include_directories(ashwire_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/include/core
    ${CMAKE_CURRENT_SOURCE_DIR}/include/discovery
    ${CMAKE_CURRENT_SOURCE_DIR}/include/siphon
    ${CMAKE_CURRENT_SOURCE_DIR}/include/warden
    ${CMAKE_CURRENT_SOURCE_DIR}/include/sonar
    ${CMAKE_CURRENT_SOURCE_DIR}/include/policy
    ${CMAKE_CURRENT_SOURCE_DIR}/include/intel
    ${CMAKE_CURRENT_SOURCE_DIR}/include/sensors
    ${CMAKE_CURRENT_SOURCE_DIR}/include/ai
)
target_compile_definitions(ashwire_core PUBLIC
    _GNU_SOURCE
    ASHWIRE_DATA_DIR="${ASHWIRE_DATA_DIR}"
)
target_compile_options(ashwire_core PRIVATE
    -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers
)
target_link_libraries(ashwire_core PUBLIC
    PkgConfig::PCAP
    Threads::Threads
    m
    ${CMAKE_DL_LIBS}
)

if(PCRE2_FOUND)
    target_compile_definitions(ashwire_core PUBLIC HAVE_PCRE2 PCRE2_CODE_UNIT_WIDTH=8)
    target_link_libraries(ashwire_core PUBLIC PkgConfig::PCRE2)
    message(STATUS "PCRE2 found: JIT-accelerated Suricata pcre matching enabled")
else()
    message(STATUS "PCRE2 not found: using built-in PCRE-to-ERE Suricata regex engine")
endif()

if(OpenSSL_FOUND)
    target_compile_definitions(ashwire_core PUBLIC HAVE_OPENSSL)
    target_link_libraries(ashwire_core PUBLIC OpenSSL::Crypto)
    if(TARGET OpenSSL::SSL)
        target_link_libraries(ashwire_core PUBLIC OpenSSL::SSL)
    endif()
    message(STATUS "OpenSSL found: TLS 1.3 & QUIC Initial SNI extraction enabled")
else()
    message(STATUS "OpenSSL not found: continuing without TLS/QUIC SNI extraction")
endif()

# --- Embedded Web Control Plane (CivetWeb MIT + OpenSSL TLS 1.3 + WebSocket) ---
add_library(ashwire_civetweb STATIC third_party/civetweb/civetweb.c)
target_include_directories(ashwire_civetweb PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/third_party/civetweb)
target_compile_definitions(ashwire_civetweb PRIVATE
    _GNU_SOURCE
    USE_WEBSOCKET
    NO_SSL_DL
    OPENSSL_API_3_0
    NO_CGI
    NO_CACHING
    NO_FILES
)
target_compile_options(ashwire_civetweb PRIVATE -w)

if(OpenSSL_FOUND)
    target_link_libraries(ashwire_civetweb PUBLIC OpenSSL::SSL OpenSSL::Crypto)
endif()
target_link_libraries(ashwire_civetweb PUBLIC Threads::Threads ${CMAKE_DL_LIBS})

# Auto-embed gzipped frontend bundle from web/dist if built; otherwise use lightweight stub
set(ASHWIRE_WEB_ASSETS_SRC "${CMAKE_CURRENT_SOURCE_DIR}/src/web/web_assets_default.c")
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/web/dist/index.html")
    find_package(Python3 COMPONENTS Interpreter REQUIRED)
    set(ASHWIRE_WEB_EMBED_C "${CMAKE_CURRENT_BINARY_DIR}/generated/web_assets_embed.c")
    file(GLOB_RECURSE ASHWIRE_WEB_DIST_FILES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/web/dist/*")
    add_custom_command(
        OUTPUT "${ASHWIRE_WEB_EMBED_C}"
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/embed_web_assets.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/web/dist" "${ASHWIRE_WEB_EMBED_C}"
        DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/scripts/embed_web_assets.py" ${ASHWIRE_WEB_DIST_FILES}
        COMMENT "Embedding gzipped web/dist frontend bundle into C binary"
    )
    set(ASHWIRE_WEB_ASSETS_SRC "${ASHWIRE_WEB_EMBED_C}")
endif()

add_library(ashwire_web STATIC
    src/web/web_tls.c
    src/web/web_auth.c
    src/web/web_ws.c
    src/web/web_bootstrap.c
    src/web/web_server.c
    src/web/web_api_core.c
    src/web/web_api_security.c
    ${ASHWIRE_WEB_ASSETS_SRC}
)
target_include_directories(ashwire_web PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include/web
)
target_compile_options(ashwire_web PRIVATE
    -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers
)
target_link_libraries(ashwire_web PUBLIC ashwire_core ashwire_civetweb)

# --- Main Ashwire Engine Executable (terminal foreground + systemd service + CLI) ---
add_executable(ashwire src/main.c)
target_compile_options(ashwire PRIVATE
    -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers
)
target_link_libraries(ashwire PRIVATE ashwire_web ashwire_core)
ashwire_harden(ashwire)

# --- Runtime tools (informational only; do not block build) ---
find_program(IPTABLES_BIN iptables)
find_program(IP_BIN ip)
find_program(TC_BIN tc)
find_program(NFT_BIN nft)
message(STATUS "Runtime tools: iptables=${IPTABLES_BIN} nft=${NFT_BIN} ip=${IP_BIN} tc=${TC_BIN}")

# --- Optional subproject inclusion (each also builds standalone from its own dir) ---
if(ASHWIRE_BUILD_PROBE)
    add_subdirectory(probe)
endif()
if(ASHWIRE_BUILD_AGENT)
    add_subdirectory(agent)
endif()

# --- Optional libFuzzer targets (7 targets, ASan + UBSan instrumented) ---
if(ASHWIRE_BUILD_FUZZERS)
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        add_library(ashwire_core_fuzz STATIC ${ASHWIRE_CORE_SOURCES})
        target_include_directories(ashwire_core_fuzz PUBLIC
            ${CMAKE_CURRENT_SOURCE_DIR}/include
            ${CMAKE_CURRENT_SOURCE_DIR}/include/core
            ${CMAKE_CURRENT_SOURCE_DIR}/include/discovery
            ${CMAKE_CURRENT_SOURCE_DIR}/include/siphon
            ${CMAKE_CURRENT_SOURCE_DIR}/include/warden
            ${CMAKE_CURRENT_SOURCE_DIR}/include/policy
            ${CMAKE_CURRENT_SOURCE_DIR}/include/intel
            ${CMAKE_CURRENT_SOURCE_DIR}/include/sonar
            ${CMAKE_CURRENT_SOURCE_DIR}/include/sensors
            ${CMAKE_CURRENT_SOURCE_DIR}/include/ai
            ${CMAKE_CURRENT_SOURCE_DIR}/third_party
        )
        target_compile_definitions(ashwire_core_fuzz PUBLIC
            _GNU_SOURCE
            ASHWIRE_DATA_DIR="${ASHWIRE_DATA_DIR}"
        )
        if(OpenSSL_FOUND)
            target_compile_definitions(ashwire_core_fuzz PUBLIC HAVE_OPENSSL)
            target_link_libraries(ashwire_core_fuzz PUBLIC OpenSSL::SSL OpenSSL::Crypto)
        endif()
        if(PCRE2_FOUND)
            target_compile_definitions(ashwire_core_fuzz PUBLIC HAVE_PCRE2 PCRE2_CODE_UNIT_WIDTH=8)
            target_link_libraries(ashwire_core_fuzz PUBLIC PkgConfig::PCRE2)
        endif()
        target_compile_options(ashwire_core_fuzz PRIVATE
            -g -O1 -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all
        )
        target_link_libraries(ashwire_core_fuzz PUBLIC
            PkgConfig::PCAP Threads::Threads m ${CMAKE_DL_LIBS}
        )

        set(ASHWIRE_FUZZ_SPECS
            "ashwire-fuzz-cve:tests/fuzz/fuzz_cve_db.c"
            "ashwire-fuzz-siphon:tests/fuzz/fuzz_siphon_dissect.c"
            "ashwire-fuzz-warden:tests/fuzz/fuzz_warden_parse.c"
            "ashwire-fuzz-suricata:tests/fuzz/fuzz_suricata_parser.c"
            "ashwire-fuzz-flow:tests/fuzz/fuzz_flow_collector.c"
            "ashwire-fuzz-mmdb:tests/fuzz/fuzz_atlas_mmdb.c"
            "ashwire-fuzz-quic:tests/fuzz/fuzz_quic_sni.c"
        )
        foreach(spec ${ASHWIRE_FUZZ_SPECS})
            string(REPLACE ":" ";" parts "${spec}")
            list(GET parts 0 ftarget)
            list(GET parts 1 fsrc)
            add_executable(${ftarget} ${fsrc})
            target_compile_definitions(${ftarget} PRIVATE _GNU_SOURCE)
            target_compile_options(${ftarget} PRIVATE
                -g -O1 -fno-omit-frame-pointer -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all
            )
            target_link_options(${ftarget} PRIVATE
                -fsanitize=fuzzer,address,undefined
            )
            target_link_libraries(${ftarget} PRIVATE ashwire_core_fuzz)
        endforeach()
    else()
        message(WARNING "ASHWIRE_BUILD_FUZZERS=ON requires Clang; fuzz targets skipped")
    endif()
endif()

# --- Automated Unit Test Suite (ctest) ---
include(CTest)
if(BUILD_TESTING)
    set(ASHWIRE_TESTS
        test_filter_engine
        test_cve_db
        test_warden
        test_arbiter
        test_storage
        test_dossier
        test_core_p2
        test_ai
        test_trust_fixes
        test_ndr_phase1
        test_ndr_phase2
        test_ndr_phase3
        test_phase4_features
        test_engine_v2
        test_web_plane
        test_web_access
        test_accounts
        test_faz0_security
        test_faz1_warden_v4
        test_faz2_behavioral
        test_faz3_sensors
        test_faz4_soar_ai
        test_faz5_benchmark
        test_arp_discovery
        test_siphon_fixes
        test_warden_fixes
        test_policy_fixes
        test_scale_fixes
        test_phase4_fixes
        test_phase5_fixes
        test_audit_fixes
        test_hardening
        test_guard
        test_http_reader
        test_text_find
        test_networks
        test_recording
        test_hands_off
        test_verdicts
        test_log_import
        test_iot_names
    )
    # No test reaches the network of whoever runs it (tests/no_network.c).
    set(ASHWIRE_ALONE "")
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(no_network tests/no_network.c)
        # The thread checker starts a thread of its own, and then there is no namespace to be had.
        target_compile_options(no_network PRIVATE -fno-sanitize=all)
        target_link_options(no_network PRIVATE -fno-sanitize=all)
        set(ASHWIRE_ALONE $<TARGET_FILE:no_network>)
    endif()
    foreach(t ${ASHWIRE_TESTS})
        add_executable(${t} tests/${t}.c)
        target_compile_options(${t} PRIVATE -UNDEBUG)
        if(t STREQUAL "test_web_plane" OR t STREQUAL "test_web_access" OR t STREQUAL "test_accounts" OR t STREQUAL "test_faz0_security" OR t STREQUAL "test_faz1_warden_v4" OR t STREQUAL "test_faz2_behavioral" OR t STREQUAL "test_faz3_sensors" OR t STREQUAL "test_faz4_soar_ai" OR t STREQUAL "test_phase5_fixes" OR t STREQUAL "test_audit_fixes")
            target_link_libraries(${t} PRIVATE ashwire_web ashwire_core)
        else()
            target_link_libraries(${t} PRIVATE ashwire_core)
        endif()
        if(t STREQUAL "test_arp_discovery")
            foreach(sym socket close bind sendto recvfrom if_nametoindex
                        platform_list_interfaces platform_get_default_interface
                        platform_get_gateway platform_get_neighbors
                        platform_get_iface_subnets platform_get_mac_for_ip)
                target_link_options(${t} PRIVATE "LINKER:--wrap=${sym}")
            endforeach()
        endif()
        add_test(NAME ${t} COMMAND ${ASHWIRE_ALONE} $<TARGET_FILE:${t}> WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
        # Never the settings of the person who runs the tests.
        file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/home/${t})
        set_tests_properties(${t} PROPERTIES ENVIRONMENT
            "HOME=${CMAKE_BINARY_DIR}/home/${t};XDG_CONFIG_HOME=${CMAKE_BINARY_DIR}/home/${t}/config;XDG_DATA_HOME=${CMAKE_BINARY_DIR}/home/${t}/data")
    endforeach()

    # The capture on a virtual network card in a namespace of its own; 77 = not possible here.
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(test_switches tests/test_switches.c)
        target_link_libraries(test_switches PRIVATE ashwire_web ashwire_core)
        add_test(NAME test_switches COMMAND ${ASHWIRE_ALONE} $<TARGET_FILE:test_switches> WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
        set_tests_properties(test_switches PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 180)
        add_executable(test_live_scan tests/test_live_scan.c)
        target_link_libraries(test_live_scan PRIVATE ashwire_core)
        add_test(NAME test_live_scan COMMAND test_live_scan WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
        set_tests_properties(test_live_scan PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120)
        add_executable(test_live_capture tests/test_live_capture.c)
        target_link_libraries(test_live_capture PRIVATE ashwire_core)
        target_compile_definitions(test_live_capture PRIVATE ASHWIRE_BIN="$<TARGET_FILE:ashwire>")
        add_dependencies(test_live_capture ashwire)
        add_test(NAME test_live_capture COMMAND test_live_capture WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
        set_tests_properties(test_live_capture PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120)
        add_executable(test_live_block tests/test_live_block.c)
        target_link_libraries(test_live_block PRIVATE ashwire_core)
        add_test(NAME test_live_block COMMAND test_live_block WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
        set_tests_properties(test_live_block PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 180)
    endif()

    # --- Lab: offline behaviour tests on synthetic devices and traffic (tests/lab/README.md) ---
    # Each test isolates itself in a private network namespace; exit code 77 = not possible here.
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND OPENSSL_FOUND)
        add_library(ashwire_lab STATIC
            tests/lab/lab.c tests/lab/lab_traffic.c tests/lab/lab_wire.c tests/lab/lab_client.c)
        target_include_directories(ashwire_lab PUBLIC tests/lab)
        target_link_libraries(ashwire_lab PUBLIC ashwire_web ashwire_core)
        # The ARP engine's raw socket calls go to the in-memory segment in lab_wire.c.
        foreach(sym socket close bind sendto recvfrom ioctl if_nametoindex)
            target_link_options(ashwire_lab INTERFACE "LINKER:--wrap=${sym}")
        endforeach()
        foreach(t posture detection quality lanes sandbox capture agents response restart feeds routers scale ipv6)
            add_executable(test_lab_${t} tests/lab/test_lab_${t}.c)
            target_compile_options(test_lab_${t} PRIVATE -UNDEBUG)
            target_link_libraries(test_lab_${t} PRIVATE ashwire_lab)
            add_test(NAME lab_${t} COMMAND test_lab_${t} WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
            set_tests_properties(lab_${t} PROPERTIES LABELS lab SKIP_RETURN_CODE 77 TIMEOUT 400)
        endforeach()
        # The same devices and attacks once more, sent over IPv6.
        add_test(NAME lab_detection_ipv6 COMMAND test_lab_detection WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
        set_tests_properties(lab_detection_ipv6 PROPERTIES LABELS lab SKIP_RETURN_CODE 77 TIMEOUT 400
                             ENVIRONMENT ASHWIRE_LAB_IPV6=1)
        # The same scenarios once more, through several threads.
        add_test(NAME lab_quality_lanes COMMAND test_lab_quality WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
        set_tests_properties(lab_quality_lanes PROPERTIES LABELS lab SKIP_RETURN_CODE 77 TIMEOUT 400
                             ENVIRONMENT ASHWIRE_LAB_WORKERS=4)
        target_include_directories(test_lab_lanes PRIVATE src/siphon)
        target_compile_definitions(test_lab_restart PRIVATE ASHWIRE_BIN="$<TARGET_FILE:ashwire>")
        add_dependencies(test_lab_restart ashwire)
    endif()
endif()

# --- FHS Installation Rules & Debian (.deb) CPack Packaging (Engine ONLY) ---
include(GNUInstallDirs)

install(TARGETS ashwire
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
install(FILES
    assets/cve_db.tsv
    assets/cve_nvd_sample.tsv
    assets/oui.tsv
    DESTINATION ${CMAKE_INSTALL_DATADIR}/ashwire
)
install(DIRECTORY
    assets/probes
    DESTINATION ${CMAKE_INSTALL_DATADIR}/ashwire
)
# What the engine hands to the devices it installs agents and probes on.
install(DIRECTORY dist/
    DESTINATION ${CMAKE_INSTALL_DATADIR}/ashwire/binaries
    USE_SOURCE_PERMISSIONS
)
install(FILES packaging/linux/ashwire.service
    DESTINATION /usr/lib/systemd/system
)

set(CPACK_GENERATOR "DEB" CACHE STRING "DEB or RPM: cpack -G RPM")
set(CPACK_PACKAGING_INSTALL_PREFIX "/usr")
set(CPACK_STRIP_FILES ON)
set(CPACK_PACKAGE_NAME "ashwire")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_CONTACT "Ashwire Team <security@ashwire.io>")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Native C11 Headless Network Security, IDS, Forensics & SOAR Engine")
set(CPACK_PACKAGE_DESCRIPTION "Ashwire unifies live ARP/passive discovery, WARDEN IDS, SIPHON packet forensics, SONAR port/CVE scanner, ARBITER traffic policy, AEGIS SOAR, ATLAS topology, and DOSSIER 360 reporting in a lightweight headless C11 engine.")
set(CPACK_DEBIAN_PACKAGE_SECTION "net")
set(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_DEPENDS "libsqlite3-0 | libsqlite3-0t64, iproute2, iptables | nftables")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)     # the linked libraries, with the versions this build needs
set(CPACK_DEBIAN_PACKAGE_RECOMMENDS "weasyprint, nftables")
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
    "${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/postinst;${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/prerm;${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/postrm"
)
set(CPACK_RPM_FILE_NAME RPM-DEFAULT)
set(CPACK_RPM_PACKAGE_LICENSE "Not decided")     # the project has no licence yet; RPM wants the field
set(CPACK_RPM_PACKAGE_GROUP "Applications/Internet")
set(CPACK_RPM_PACKAGE_REQUIRES "sqlite-libs, iproute, nftables")     # libraries it links are found by rpmbuild
set(CPACK_RPM_SPEC_MORE_DEFINE "%define __requires_exclude_from ^/usr/share/ashwire/binaries/.*$")
set(CPACK_RPM_EXCLUDE_FROM_AUTO_FILELIST_ADDITION /usr/lib/systemd /usr/lib/systemd/system)
set(CPACK_RPM_POST_INSTALL_SCRIPT_FILE "${CMAKE_CURRENT_SOURCE_DIR}/packaging/rpm/post.sh")
set(CPACK_RPM_PRE_UNINSTALL_SCRIPT_FILE "${CMAKE_CURRENT_SOURCE_DIR}/packaging/rpm/preun.sh")
set(CPACK_RPM_POST_UNINSTALL_SCRIPT_FILE "${CMAKE_CURRENT_SOURCE_DIR}/packaging/rpm/postun.sh")
include(CPack)

message(STATUS "Ashwire Engine v${PROJECT_VERSION} | Platform: ${CMAKE_SYSTEM_NAME} | Compiler: ${CMAKE_C_COMPILER}")
