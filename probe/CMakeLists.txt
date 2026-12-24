cmake_minimum_required(VERSION 3.16)
project(AshwireProbe VERSION 2.0.0 LANGUAGES C)

# Completely standalone 24/7 Headless DPI Network Sensor build.
# Requires ONLY libpcap + OpenSSL + Threads (zero GUI, zero X11, zero fonts).
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

set(ASHWIRE_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/..")
set(ASHWIRE_DATA_DIR "${CMAKE_INSTALL_PREFIX}/share/ashwire")

find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)
find_package(OpenSSL)
find_package(Threads REQUIRED)

set(PROBE_CORE_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/ashwire_probe.c
    ${ASHWIRE_ROOT}/src/core/platform.c
    ${ASHWIRE_ROOT}/src/core/utils.c
    ${ASHWIRE_ROOT}/src/core/app_config.c
    ${ASHWIRE_ROOT}/src/core/oui_db.c
    ${ASHWIRE_ROOT}/src/core/storage.c
    ${ASHWIRE_ROOT}/src/core/demo.c
    ${ASHWIRE_ROOT}/src/network/arp_scanner.c
    ${ASHWIRE_ROOT}/src/network/arp_block.c
    ${ASHWIRE_ROOT}/src/network/passive_discovery.c
    ${ASHWIRE_ROOT}/src/network/siphon.c
    ${ASHWIRE_ROOT}/src/network/siphon_replay.c
    ${ASHWIRE_ROOT}/src/network/siphon_stats.c
    ${ASHWIRE_ROOT}/src/network/tcp_stream.c
    ${ASHWIRE_ROOT}/src/network/object_export.c
    ${ASHWIRE_ROOT}/src/network/tls_decrypt.c
    ${ASHWIRE_ROOT}/src/network/flight_rec.c
    ${ASHWIRE_ROOT}/src/network/filter_engine.c
    ${ASHWIRE_ROOT}/src/network/quic_sni.c
    ${ASHWIRE_ROOT}/src/network/warden.c
    ${ASHWIRE_ROOT}/src/network/warden_sig.c
    ${ASHWIRE_ROOT}/src/network/behavior.c
    ${ASHWIRE_ROOT}/src/network/threat_intel.c
    ${ASHWIRE_ROOT}/src/network/telemetry_log.c
    ${ASHWIRE_ROOT}/src/network/flow_collector.c
    ${ASHWIRE_ROOT}/src/network/agent_server.c
    ${ASHWIRE_ROOT}/src/network/raw_inject.c
    ${ASHWIRE_ROOT}/src/network/arbiter.c
    ${ASHWIRE_ROOT}/src/network/arbiter_ratelimit.c
    ${ASHWIRE_ROOT}/src/network/arbiter_backend.c
    ${ASHWIRE_ROOT}/src/network/atlas.c
    ${ASHWIRE_ROOT}/src/network/atlas_mmdb.c
    ${ASHWIRE_ROOT}/src/network/aegis.c
    ${ASHWIRE_ROOT}/src/network/dossier.c
    ${ASHWIRE_ROOT}/src/network/notifier.c
    ${ASHWIRE_ROOT}/src/network/ai_json.c
    ${ASHWIRE_ROOT}/src/network/ai_analyst.c
    ${ASHWIRE_ROOT}/src/network/ai_llm.c
    ${ASHWIRE_ROOT}/src/network/ai_tools.c
    ${ASHWIRE_ROOT}/src/network/probe_client.c
    ${ASHWIRE_ROOT}/src/sonar/sonar.c
    ${ASHWIRE_ROOT}/src/sonar/service_probe.c
    ${ASHWIRE_ROOT}/src/sonar/cve_db.c
    ${ASHWIRE_ROOT}/src/sonar/cve_nvd.c
    ${ASHWIRE_ROOT}/src/sonar/cve_update.c
    ${ASHWIRE_ROOT}/src/sonar/audit_probe.c
    ${ASHWIRE_ROOT}/src/sonar/sonar_import.c
    ${ASHWIRE_ROOT}/src/sonar/sonar_yaml.c
)

add_executable(ashwire-probe ${PROBE_CORE_SOURCES})
target_include_directories(ashwire-probe PRIVATE
    ${ASHWIRE_ROOT}/include
    ${ASHWIRE_ROOT}/include/core
    ${ASHWIRE_ROOT}/include/network
    ${ASHWIRE_ROOT}/include/sonar
)
target_compile_definitions(ashwire-probe PRIVATE
    _GNU_SOURCE
    ASHWIRE_DATA_DIR="${ASHWIRE_DATA_DIR}"
)
target_compile_options(ashwire-probe PRIVATE
    -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers
    -fstack-protector-strong -D_FORTIFY_SOURCE=2
)
target_link_options(ashwire-probe PRIVATE -Wl,-z,relro,-z,now)
target_link_libraries(ashwire-probe PRIVATE PkgConfig::PCAP Threads::Threads m ${CMAKE_DL_LIBS})

if(OpenSSL_FOUND)
    target_compile_definitions(ashwire-probe PRIVATE HAVE_OPENSSL)
    target_link_libraries(ashwire-probe PRIVATE OpenSSL::Crypto)
    if(TARGET OpenSSL::SSL)
        target_link_libraries(ashwire-probe PRIVATE OpenSSL::SSL)
    endif()
endif()

include(GNUInstallDirs)
install(TARGETS ashwire-probe RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/ashwire-probe.service
    DESTINATION /lib/systemd/system
)
