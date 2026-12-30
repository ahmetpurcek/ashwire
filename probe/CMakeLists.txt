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
pkg_check_modules(PCRE2 libpcre2-8)
find_package(OpenSSL)
find_package(Threads REQUIRED)

set(PROBE_CORE_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/ashwire_probe.c
    ${ASHWIRE_ROOT}/src/core/platform.c
    ${ASHWIRE_ROOT}/src/core/utils.c
    ${ASHWIRE_ROOT}/src/core/app_config.c
    ${ASHWIRE_ROOT}/src/core/https_client.c
    ${ASHWIRE_ROOT}/src/core/oui_db.c
    ${ASHWIRE_ROOT}/src/core/storage.c
    ${ASHWIRE_ROOT}/src/core/scope_manager.c
    ${ASHWIRE_ROOT}/src/core/zones.c
    ${ASHWIRE_ROOT}/src/core/demo.c
    ${ASHWIRE_ROOT}/src/discovery/arp_scanner.c
    ${ASHWIRE_ROOT}/src/discovery/arp_block.c
    ${ASHWIRE_ROOT}/src/discovery/passive_discovery.c
    ${ASHWIRE_ROOT}/src/discovery/raw_inject.c
    ${ASHWIRE_ROOT}/src/siphon/siphon.c
    ${ASHWIRE_ROOT}/src/siphon/siphon_replay.c
    ${ASHWIRE_ROOT}/src/siphon/siphon_stats.c
    ${ASHWIRE_ROOT}/src/siphon/tcp_stream.c
    ${ASHWIRE_ROOT}/src/siphon/object_export.c
    ${ASHWIRE_ROOT}/src/siphon/tls_decrypt.c
    ${ASHWIRE_ROOT}/src/siphon/flight_rec.c
    ${ASHWIRE_ROOT}/src/siphon/filter_engine.c
    ${ASHWIRE_ROOT}/src/siphon/quic_sni.c
    ${ASHWIRE_ROOT}/src/warden/warden.c
    ${ASHWIRE_ROOT}/src/warden/warden_sig.c
    ${ASHWIRE_ROOT}/src/warden/warden_defrag.c
    ${ASHWIRE_ROOT}/src/warden/warden_stream.c
    ${ASHWIRE_ROOT}/src/warden/warden_gate.c
    ${ASHWIRE_ROOT}/src/warden/warden_slowscan.c
    ${ASHWIRE_ROOT}/src/warden/device_addr.c
    ${ASHWIRE_ROOT}/src/warden/behavior.c
    ${ASHWIRE_ROOT}/src/warden/threat_intel.c
    ${ASHWIRE_ROOT}/src/warden/telemetry_log.c
    ${ASHWIRE_ROOT}/src/policy/arbiter.c
    ${ASHWIRE_ROOT}/src/policy/arbiter_ratelimit.c
    ${ASHWIRE_ROOT}/src/policy/arbiter_backend.c
    ${ASHWIRE_ROOT}/src/policy/aegis.c
    ${ASHWIRE_ROOT}/src/policy/notifier.c
    ${ASHWIRE_ROOT}/src/intel/atlas.c
    ${ASHWIRE_ROOT}/src/intel/atlas_mmdb.c
    ${ASHWIRE_ROOT}/src/intel/dossier.c
    ${ASHWIRE_ROOT}/src/intel/device_risk.c
    ${ASHWIRE_ROOT}/src/sensors/sensor_ca.c
    ${ASHWIRE_ROOT}/src/sensors/agent_server.c
    ${ASHWIRE_ROOT}/src/sensors/flow_collector.c
    ${ASHWIRE_ROOT}/src/sensors/probe_client.c
    ${ASHWIRE_ROOT}/src/ai/ai_json.c
    ${ASHWIRE_ROOT}/src/ai/ai_analyst.c
    ${ASHWIRE_ROOT}/src/ai/ai_llm.c
    ${ASHWIRE_ROOT}/src/ai/ai_tools.c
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
    ${ASHWIRE_ROOT}/include/discovery
    ${ASHWIRE_ROOT}/include/siphon
    ${ASHWIRE_ROOT}/include/warden
    ${ASHWIRE_ROOT}/include/sonar
    ${ASHWIRE_ROOT}/include/policy
    ${ASHWIRE_ROOT}/include/intel
    ${ASHWIRE_ROOT}/include/sensors
    ${ASHWIRE_ROOT}/include/ai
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

if(PCRE2_FOUND)
    target_compile_definitions(ashwire-probe PRIVATE HAVE_PCRE2)
    target_include_directories(ashwire-probe PRIVATE ${PCRE2_INCLUDE_DIRS})
    target_link_libraries(ashwire-probe PRIVATE ${PCRE2_LIBRARIES})
endif()

include(GNUInstallDirs)
install(TARGETS ashwire-probe RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/ashwire-probe.service
    DESTINATION /lib/systemd/system
)
