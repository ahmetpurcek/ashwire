cmake_minimum_required(VERSION 3.16)
project(Ashwire VERSION 1.0.0 LANGUAGES C)

set(ASHWIRE_DATA_DIR "${CMAKE_INSTALL_PREFIX}/share/ashwire")

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Default to Release if no build type is specified
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

option(ASHWIRE_FETCH_RAYLIB
    "Download and build raylib 6.2 automatically if system raylib >= 6.0 is not found"
    ON)

option(ASHWIRE_BUILD_FUZZERS
    "Build optional libFuzzer targets (requires Clang; disabled by default)"
    OFF)

function(ashwire_harden target)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${target} PRIVATE
            -fstack-protector-strong
            -D_FORTIFY_SOURCE=2
        )
        target_link_options(${target} PRIVATE
            -Wl,-z,relro,-z,now
        )
    endif()
endfunction()

# Source files
set(SOURCES
    # entry point
    src/main.c

    # gui (Ashwire interface modules)
    src/gui/gui_app.c
    src/gui/gui_atlas.c
    src/gui/gui_warden.c
    src/gui/gui_dashboard.c
    src/gui/gui_sensors.c
    src/gui/gui_siphon.c
    src/gui/gui_sonar.c
    src/gui/gui_scope.c
    src/gui/gui_arbiter.c
    src/gui/gui_aegis.c
    src/gui/gui_dossier.c
    src/gui/gui_settings.c
    src/gui/gui_ux.c
    src/gui/gui_ai.c
    src/gui/gui_p2.c
    src/gui/gui_widgets.c

    # core
    src/core/platform.c
    src/core/utils.c
    src/core/app_config.c
    src/core/oui_db.c
    src/core/storage.c
    src/core/license.c
    src/core/demo.c

    # network
    src/network/arp_scanner.c
    src/network/arp_block.c
    src/network/passive_discovery.c
    src/network/siphon.c
    src/network/siphon_replay.c
    src/network/siphon_stats.c
    src/network/tcp_stream.c
    src/network/object_export.c
    src/network/tls_decrypt.c
    src/network/flight_rec.c
    src/network/filter_engine.c
    src/network/quic_sni.c
    src/network/warden.c
    src/network/warden_sig.c
    src/network/behavior.c
    src/network/threat_intel.c
    src/network/telemetry_log.c
    src/network/flow_collector.c
    src/network/agent_server.c
    src/network/raw_inject.c
    src/network/arbiter.c
    src/network/arbiter_ratelimit.c
    src/network/arbiter_backend.c
    src/network/atlas.c
    src/network/atlas_mmdb.c
    src/network/aegis.c
    src/network/dossier.c
    src/network/notifier.c
    src/network/ai_json.c
    src/network/ai_analyst.c
    src/network/ai_llm.c
    src/network/ai_tools.c
    src/network/probe_client.c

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

add_executable(ashwire ${SOURCES})

# Header directories (headers have unique names across subtrees)
target_include_directories(ashwire PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/include/core
    ${CMAKE_CURRENT_SOURCE_DIR}/include/network
    ${CMAKE_CURRENT_SOURCE_DIR}/include/sonar
    ${CMAKE_CURRENT_SOURCE_DIR}/lib
    ${CMAKE_CURRENT_SOURCE_DIR}/src/gui
)

# GNU extensions (raw sockets, getifaddrs, localtime_r, etc.)
target_compile_definitions(ashwire PRIVATE _GNU_SOURCE ASHWIRE_DATA_DIR="${ASHWIRE_DATA_DIR}")

# Compiler warnings
target_compile_options(ashwire PRIVATE
    -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers
)

# --- Build dependencies ---
find_package(PkgConfig REQUIRED)

# 1) raylib >= 6.0: prefer system package (pkg-config / CMake), fall back to FetchContent
pkg_check_modules(RAYLIB QUIET IMPORTED_TARGET "raylib>=6.0")
if(RAYLIB_FOUND)
    message(STATUS "raylib found via pkg-config: ${RAYLIB_VERSION}")
    target_link_libraries(ashwire PRIVATE PkgConfig::RAYLIB)
else()
    find_package(raylib 6.0 QUIET)
    if(raylib_FOUND)
        message(STATUS "raylib found via CMake package: ${raylib_VERSION}")
        target_link_libraries(ashwire PRIVATE raylib)
    elseif(ASHWIRE_FETCH_RAYLIB)
        message(STATUS "System raylib >= 6.0 not found; fetching raylib 6.2 via FetchContent...")
        include(FetchContent)
        set(BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
        set(BUILD_GAMES OFF CACHE BOOL "" FORCE)
        FetchContent_Declare(
            raylib
            GIT_REPOSITORY https://github.com/raysan5/raylib.git
            GIT_TAG 6.2
            GIT_SHALLOW TRUE
        )
        FetchContent_MakeAvailable(raylib)
        target_link_libraries(ashwire PRIVATE raylib)
    else()
        message(FATAL_ERROR
            "raylib >= 6.0 not found. Install libraylib-dev (>= 6.0) or configure with -DASHWIRE_FETCH_RAYLIB=ON.")
    endif()
endif()

# 2) libpcap (required for live packet capture)
pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)
target_link_libraries(ashwire PRIVATE PkgConfig::PCAP)

# 3) OpenSSL libcrypto (optional — enables QUIC Initial SNI extraction)
find_package(OpenSSL)
if(OpenSSL_FOUND)
    target_compile_definitions(ashwire PRIVATE HAVE_OPENSSL)
    target_link_libraries(ashwire PRIVATE OpenSSL::Crypto)
    if(TARGET OpenSSL::SSL)
        target_link_libraries(ashwire PRIVATE OpenSSL::SSL)
    endif()
    message(STATUS "OpenSSL found: QUIC Initial SNI extraction enabled")
else()
    message(STATUS "OpenSSL not found: continuing without QUIC Initial SNI extraction")
endif()

# 4) Threads (pthread) & math (libm)
find_package(Threads REQUIRED)
target_link_libraries(ashwire PRIVATE Threads::Threads m ${CMAKE_DL_LIBS})

# --- Runtime tools (informational only; do not block build) ---
find_program(IPTABLES_BIN iptables)
if(IPTABLES_BIN)
    message(STATUS "iptables found: ${IPTABLES_BIN} (ARBITER ASHWIRE_SB chain)")
else()
    message(STATUS "iptables not found: DNS/RST blocking works; kernel DROP layer disabled")
endif()

find_program(IP_BIN ip)
if(IP_BIN)
    message(STATUS "ip found: ${IP_BIN} (route & neighbor resolution)")
else()
    message(STATUS "ip not found: install iproute2 for default route / neighbor table")
endif()

find_program(TC_BIN tc)
if(TC_BIN)
    message(STATUS "tc found: ${TC_BIN} (ARBITER HTB rate limiter)")
else()
    message(STATUS "tc not found: install iproute2 to enable ARBITER rate limiting")
endif()

find_program(NFT_BIN nft)
if(NFT_BIN)
    message(STATUS "nft found: ${NFT_BIN} (ARBITER native nftables additive layer)")
else()
    message(STATUS "nft not found: ARBITER uses iptables ASHWIRE_SB layer")
endif()

# Hardening flags for the main monolithic binary (GUI/CLI behavior unchanged)
ashwire_harden(ashwire)

# --- Sprint 5: separate 7/24 headless sensor daemon (does not replace ashwire) ---
set(ASHWIRE_PROBE_SOURCES
    probe/ashwire_probe.c
    src/core/platform.c
    src/core/utils.c
    src/core/app_config.c
    src/core/oui_db.c
    src/core/storage.c
    src/core/demo.c
    src/network/arp_scanner.c
    src/network/arp_block.c
    src/network/passive_discovery.c
    src/network/siphon.c
    src/network/siphon_replay.c
    src/network/siphon_stats.c
    src/network/tcp_stream.c
    src/network/object_export.c
    src/network/tls_decrypt.c
    src/network/flight_rec.c
    src/network/filter_engine.c
    src/network/quic_sni.c
    src/network/warden.c
    src/network/warden_sig.c
    src/network/behavior.c
    src/network/threat_intel.c
    src/network/telemetry_log.c
    src/network/flow_collector.c
    src/network/agent_server.c
    src/network/raw_inject.c
    src/network/arbiter.c
    src/network/arbiter_ratelimit.c
    src/network/arbiter_backend.c
    src/network/atlas.c
    src/network/atlas_mmdb.c
    src/network/aegis.c
    src/network/dossier.c
    src/network/notifier.c
    src/network/ai_json.c
    src/network/ai_analyst.c
    src/network/ai_llm.c
    src/network/ai_tools.c
    src/network/probe_client.c
    src/sonar/sonar.c
    src/sonar/service_probe.c
    src/sonar/cve_db.c
    src/sonar/cve_nvd.c
    src/sonar/cve_update.c
    src/sonar/audit_probe.c
    src/sonar/sonar_import.c
    src/sonar/sonar_yaml.c
)
add_executable(ashwire-probe ${ASHWIRE_PROBE_SOURCES})
target_include_directories(ashwire-probe PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/include/core
    ${CMAKE_CURRENT_SOURCE_DIR}/include/network
    ${CMAKE_CURRENT_SOURCE_DIR}/include/sonar
    ${CMAKE_CURRENT_SOURCE_DIR}/lib
)
target_compile_definitions(ashwire-probe PRIVATE _GNU_SOURCE ASHWIRE_DATA_DIR="${ASHWIRE_DATA_DIR}")
target_compile_options(ashwire-probe PRIVATE
    -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers
)
target_link_libraries(ashwire-probe PRIVATE PkgConfig::PCAP Threads::Threads m ${CMAKE_DL_LIBS})
if(OpenSSL_FOUND)
    target_compile_definitions(ashwire-probe PRIVATE HAVE_OPENSSL)
    target_link_libraries(ashwire-probe PRIVATE OpenSSL::Crypto)
    if(TARGET OpenSSL::SSL)
        target_link_libraries(ashwire-probe PRIVATE OpenSSL::SSL)
    endif()
endif()
ashwire_harden(ashwire-probe)

# Standalone lightweight zero-driver Linux endpoint agent (System Tray + X11 mini-UI + CLI)
if(OpenSSL_FOUND AND TARGET OpenSSL::SSL)
    pkg_check_modules(AGENT_X11 IMPORTED_TARGET x11)
    pkg_check_modules(AGENT_DBUS IMPORTED_TARGET dbus-1)
    add_executable(ashwire-agent
        agent/main.c
        agent/core/agent_core.c
        agent/platform/agent_linux.c
        agent/ui/agent_ui_linux.c
    )
    target_include_directories(ashwire-agent PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/agent/core
        ${CMAKE_CURRENT_SOURCE_DIR}/agent/ui
    )
    target_compile_definitions(ashwire-agent PRIVATE _GNU_SOURCE)
    target_compile_options(ashwire-agent PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(ashwire-agent PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
    if(AGENT_X11_FOUND)
        target_link_libraries(ashwire-agent PRIVATE PkgConfig::AGENT_X11)
    else()
        target_link_libraries(ashwire-agent PRIVATE X11)
    endif()
    if(AGENT_DBUS_FOUND)
        target_compile_definitions(ashwire-agent PRIVATE HAVE_DBUS)
        target_link_libraries(ashwire-agent PRIVATE PkgConfig::AGENT_DBUS)
    endif()
    ashwire_harden(ashwire-agent)
endif()

# Optional Windows x86_64 cross-compile target (zero-DLL Win32 System Tray + optional NSIS Setup.exe)
find_program(MINGW_X64_GCC x86_64-w64-mingw32-gcc)
find_program(MINGW_X64_WINDRES x86_64-w64-mingw32-windres)
find_program(MAKENSIS_BIN makensis)
if(MINGW_X64_GCC)
    set(WIN_AGENT_RES_CMD "")
    set(WIN_AGENT_RES_OBJ "")
    if(MINGW_X64_WINDRES)
        set(WIN_AGENT_RES_OBJ ${CMAKE_CURRENT_BINARY_DIR}/ashwire_agent_res.o)
        add_custom_command(
            OUTPUT ${WIN_AGENT_RES_OBJ}
            COMMAND ${MINGW_X64_WINDRES}
                -I ${CMAKE_CURRENT_SOURCE_DIR}/agent/ui
                ${CMAKE_CURRENT_SOURCE_DIR}/agent/ui/ashwire_agent.rc
                -O coff -o ${WIN_AGENT_RES_OBJ}
            DEPENDS
                ${CMAKE_CURRENT_SOURCE_DIR}/agent/ui/ashwire_agent.rc
                ${CMAKE_CURRENT_SOURCE_DIR}/agent/ui/ashwire_agent.ico
            COMMENT "Compiling Windows resources (Ashwire icon & metadata)"
        )
    endif()

    add_custom_target(ashwire-agent-win
        COMMAND ${MINGW_X64_GCC} -std=c11 -O2 -mwindows -Wall -Wextra -Wno-cast-function-type -Wno-unused-parameter -static-libgcc
            -I${CMAKE_CURRENT_SOURCE_DIR}/agent/core
            -I${CMAKE_CURRENT_SOURCE_DIR}/agent/ui
            ${CMAKE_CURRENT_SOURCE_DIR}/agent/main.c
            ${CMAKE_CURRENT_SOURCE_DIR}/agent/core/agent_core.c
            ${CMAKE_CURRENT_SOURCE_DIR}/agent/platform/agent_windows.c
            ${CMAKE_CURRENT_SOURCE_DIR}/agent/ui/agent_ui_win32.c
            ${WIN_AGENT_RES_OBJ}
            -o ${CMAKE_CURRENT_BINARY_DIR}/ashwire-agent.exe
            -lws2_32 -liphlpapi -lsecur32 -lcrypt32 -lbcrypt -ladvapi32 -lshell32 -lgdi32 -luser32
        DEPENDS ${WIN_AGENT_RES_OBJ}
        BYPRODUCTS ${CMAKE_CURRENT_BINARY_DIR}/ashwire-agent.exe
        COMMENT "Cross-compiling zero-DLL Windows System Tray ashwire-agent.exe"
    )

    if(MAKENSIS_BIN)
        add_custom_target(ashwire-agent-win-installer
            COMMAND ${CMAKE_COMMAND} -E env LC_ALL=C ${MAKENSIS_BIN} -V2
                -DOUTFILE=${CMAKE_CURRENT_BINARY_DIR}/AshwireAgentSetup-${PROJECT_VERSION}-win64.exe
                -DAGENT_EXE=${CMAKE_CURRENT_BINARY_DIR}/ashwire-agent.exe
                -DAGENT_ICO=${CMAKE_CURRENT_SOURCE_DIR}/agent/ui/ashwire_agent.ico
                ${CMAKE_CURRENT_SOURCE_DIR}/agent/packaging/windows/ashwire-agent.nsi
            DEPENDS ashwire-agent-win
            BYPRODUCTS ${CMAKE_CURRENT_BINARY_DIR}/AshwireAgentSetup-${PROJECT_VERSION}-win64.exe
            COMMENT "Packaging Windows NSIS installer AshwireAgentSetup-${PROJECT_VERSION}-win64.exe"
        )
    endif()
endif()

if(ASHWIRE_BUILD_FUZZERS)
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        add_executable(ashwire-fuzz-cve
            fuzz/fuzz_cve_db.c
            src/sonar/cve_db.c
            src/sonar/cve_nvd.c
            src/core/platform.c
        )
        target_include_directories(ashwire-fuzz-cve PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
            ${CMAKE_CURRENT_SOURCE_DIR}/include/core
            ${CMAKE_CURRENT_SOURCE_DIR}/include/sonar
        )
        target_compile_definitions(ashwire-fuzz-cve PRIVATE _GNU_SOURCE)
        target_compile_options(ashwire-fuzz-cve PRIVATE -g -O1 -fsanitize=fuzzer,address)
        target_link_options(ashwire-fuzz-cve PRIVATE -fsanitize=fuzzer,address)
        target_link_libraries(ashwire-fuzz-cve PRIVATE Threads::Threads m)
    else()
        message(WARNING "ASHWIRE_BUILD_FUZZERS=ON requires Clang; fuzz target skipped")
    endif()
endif()

# --- Automated Unit Test Suite (ctest) ---
include(CTest)
if(BUILD_TESTING)
    set(ASHWIRE_BACKEND_LIB_SOURCES
        src/core/platform.c
        src/core/utils.c
        src/core/app_config.c
        src/core/oui_db.c
        src/core/storage.c
        src/core/license.c
        src/core/demo.c
        src/network/arp_scanner.c
        src/network/arp_block.c
        src/network/passive_discovery.c
        src/network/siphon.c
        src/network/siphon_replay.c
        src/network/siphon_stats.c
        src/network/tcp_stream.c
        src/network/object_export.c
        src/network/tls_decrypt.c
        src/network/flight_rec.c
        src/network/filter_engine.c
        src/network/quic_sni.c
        src/network/warden.c
        src/network/warden_sig.c
        src/network/behavior.c
        src/network/threat_intel.c
        src/network/telemetry_log.c
        src/network/flow_collector.c
        src/network/agent_server.c
        src/network/raw_inject.c
        src/network/arbiter.c
        src/network/arbiter_ratelimit.c
        src/network/arbiter_backend.c
        src/network/atlas.c
        src/network/atlas_mmdb.c
        src/network/aegis.c
        src/network/dossier.c
        src/network/notifier.c
        src/network/ai_json.c
    src/network/ai_analyst.c
    src/network/ai_llm.c
    src/network/ai_tools.c
        src/network/probe_client.c
        src/sonar/sonar.c
        src/sonar/service_probe.c
        src/sonar/cve_db.c
        src/sonar/cve_nvd.c
        src/sonar/cve_update.c
        src/sonar/audit_probe.c
        src/sonar/sonar_import.c
        src/sonar/sonar_yaml.c
    )
    add_library(ashwire_backend STATIC ${ASHWIRE_BACKEND_LIB_SOURCES})
    target_include_directories(ashwire_backend PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/include/core
        ${CMAKE_CURRENT_SOURCE_DIR}/include/network
        ${CMAKE_CURRENT_SOURCE_DIR}/include/sonar
        ${CMAKE_CURRENT_SOURCE_DIR}/lib
    )
    target_compile_definitions(ashwire_backend PUBLIC _GNU_SOURCE)
    target_link_libraries(ashwire_backend PUBLIC PkgConfig::PCAP Threads::Threads m ${CMAKE_DL_LIBS})
    if(OpenSSL_FOUND)
        target_compile_definitions(ashwire_backend PUBLIC HAVE_OPENSSL)
        target_link_libraries(ashwire_backend PUBLIC OpenSSL::Crypto)
        if(TARGET OpenSSL::SSL)
            target_link_libraries(ashwire_backend PUBLIC OpenSSL::SSL)
        endif()
    endif()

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
    )
    foreach(t ${ASHWIRE_TESTS})
        add_executable(${t} tests/${t}.c)
        target_compile_options(${t} PRIVATE -UNDEBUG)
        target_link_libraries(${t} PRIVATE ashwire_backend)
        add_test(NAME ${t} COMMAND ${t} WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    endforeach()
endif()

# --- FHS Installation Rules & Debian (.deb) CPack Packaging ---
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
install(FILES
    assets/fonts/DejaVuSans.ttf
    assets/fonts/DejaVuSans-Bold.ttf
    assets/fonts/JetBrainsMono-Regular.ttf
    assets/fonts/Roboto-Regular.ttf
    DESTINATION ${CMAKE_INSTALL_DATADIR}/ashwire/fonts
)
install(FILES assets/icons/ashwire-64.png
    DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/64x64/apps
    RENAME ashwire.png
)
install(FILES assets/icons/ashwire-128.png
    DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/128x128/apps
    RENAME ashwire.png
)
install(FILES assets/icons/ashwire-256.png
    DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/256x256/apps
    RENAME ashwire.png
)
install(FILES packaging/linux/ashwire.desktop
    DESTINATION ${CMAKE_INSTALL_DATADIR}/applications
)
install(FILES packaging/linux/org.ashwire.policy
    DESTINATION ${CMAKE_INSTALL_DATADIR}/polkit-1/actions
)

set(CPACK_GENERATOR "DEB")
set(CPACK_PACKAGE_NAME "ashwire")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_CONTACT "Ashwire Team <security@ashwire.io>")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Native C11 Local Network Security, IDS, Port Scanner & SOC Console")
set(CPACK_PACKAGE_DESCRIPTION "Ashwire unifies live ARP/passive discovery, WARDEN IDS, SIPHON packet forensics, SONAR port/CVE scanner, ARBITER traffic policy, AEGIS SOAR, ATLAS 3D/2D topology, and DOSSIER 360 reporting in a single native C11 binary.")
set(CPACK_DEBIAN_PACKAGE_SECTION "net")
set(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_DEPENDS "libpcap0.8 | libpcap0.8t64, libssl3 | libssl3t64, libsqlite3-0, iproute2, policykit-1 | polkitd, iptables | nftables, libcap2-bin")
set(CPACK_DEBIAN_PACKAGE_RECOMMENDS "weasyprint, nftables")
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
    "${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/postinst"
)
include(CPack)

message(STATUS "Platform: ${CMAKE_SYSTEM_NAME} | Compiler: ${CMAKE_C_COMPILER}")
