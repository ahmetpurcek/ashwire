cmake_minimum_required(VERSION 3.16)
project(AshwireAgent VERSION 2.0.0 LANGUAGES C)

# Completely standalone C11 Endpoint Telemetry Agent build.
# Zero dependency on the main Ashwire engine, libpcap, or any desktop GUI toolkit.
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

option(ASHWIRE_AGENT_HEADLESS
    "Build Linux agent without X11/D-Bus (pure POSIX + OpenSSL for headless servers)"
    OFF)

set(AGENT_COMMON_SOURCES
    main.c
    core/agent_core.c
)

if(WIN32)
    add_executable(ashwire-agent WIN32
        ${AGENT_COMMON_SOURCES}
        platform/agent_windows.c
        ui/agent_ui_win32.c
        ui/ashwire_agent.rc
    )
    target_include_directories(ashwire-agent PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/core
        ${CMAKE_CURRENT_SOURCE_DIR}/ui
    )
    if(MINGW)
        target_compile_options(ashwire-agent PRIVATE -Wall -Wextra -Wno-cast-function-type -Wno-unused-parameter)
        target_link_options(ashwire-agent PRIVATE -static-libgcc)
    endif()
    target_link_libraries(ashwire-agent PRIVATE
        ws2_32 iphlpapi secur32 crypt32 bcrypt advapi32 shell32 gdi32 user32
    )
elseif(APPLE)
    enable_language(OBJC)
    find_package(OpenSSL REQUIRED)
    add_executable(ashwire-agent
        ${AGENT_COMMON_SOURCES}
        platform/agent_macos.c
        ui/agent_ui_macos.m
    )
    target_include_directories(ashwire-agent PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/core
        ${CMAKE_CURRENT_SOURCE_DIR}/ui
    )
    set_source_files_properties(ui/agent_ui_macos.m PROPERTIES COMPILE_FLAGS "-fobjc-arc")
    target_compile_options(ashwire-agent PRIVATE -Wall -Wextra -Wno-unused-parameter)
    find_package(Threads REQUIRED)
    target_link_libraries(ashwire-agent PRIVATE
        OpenSSL::SSL OpenSSL::Crypto Threads::Threads "-framework Cocoa"
    )
else()
    # Linux (Desktop Tray or Zero-X11 Headless Server)
    find_package(OpenSSL REQUIRED)
    find_package(Threads REQUIRED)

    set(AGENT_EFFECTIVE_HEADLESS ${ASHWIRE_AGENT_HEADLESS})
    if(NOT AGENT_EFFECTIVE_HEADLESS)
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(AGENT_X11 QUIET IMPORTED_TARGET x11)
            pkg_check_modules(AGENT_DBUS QUIET IMPORTED_TARGET dbus-1)
        endif()
        if(NOT AGENT_X11_FOUND)
            find_path(AGENT_X11_INCLUDE_DIR X11/Xlib.h)
            find_library(AGENT_X11_LIBRARY X11)
        endif()
        if(AGENT_X11_FOUND OR (AGENT_X11_INCLUDE_DIR AND AGENT_X11_LIBRARY))
            set(AGENT_LINUX_UI_SRC ui/agent_ui_linux.c)
        else()
            message(STATUS "X11 headers/libs not found — building ashwire-agent in zero-X11 headless mode")
            set(AGENT_EFFECTIVE_HEADLESS ON)
            set(AGENT_LINUX_UI_SRC ui/agent_ui_headless.c)
        endif()
    else()
        set(AGENT_LINUX_UI_SRC ui/agent_ui_headless.c)
    endif()

    add_executable(ashwire-agent
        ${AGENT_COMMON_SOURCES}
        platform/agent_linux.c
        ${AGENT_LINUX_UI_SRC}
    )
    target_include_directories(ashwire-agent PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/core
        ${CMAKE_CURRENT_SOURCE_DIR}/ui
    )
    target_compile_definitions(ashwire-agent PRIVATE _GNU_SOURCE)
    target_compile_options(ashwire-agent PRIVATE
        -Wall -Wextra -Wno-unused-parameter
        -fstack-protector-strong -D_FORTIFY_SOURCE=2
    )
    target_link_options(ashwire-agent PRIVATE -Wl,-z,relro,-z,now)
    target_link_libraries(ashwire-agent PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

    if(NOT AGENT_EFFECTIVE_HEADLESS)
        if(AGENT_X11_FOUND)
            target_link_libraries(ashwire-agent PRIVATE PkgConfig::AGENT_X11)
        else()
            target_include_directories(ashwire-agent PRIVATE ${AGENT_X11_INCLUDE_DIR})
            target_link_libraries(ashwire-agent PRIVATE ${AGENT_X11_LIBRARY})
        endif()
        if(AGENT_DBUS_FOUND)
            target_compile_definitions(ashwire-agent PRIVATE HAVE_DBUS)
            target_link_libraries(ashwire-agent PRIVATE PkgConfig::AGENT_DBUS)
        endif()
    endif()

    # Optional Windows cross-compile targets (only if MinGW-w64 is present on host)
    find_program(MINGW_X64_GCC x86_64-w64-mingw32-gcc)
    find_program(MINGW_X64_WINDRES x86_64-w64-mingw32-windres)
    find_program(MAKENSIS_BIN makensis)
    if(MINGW_X64_GCC)
        set(WIN_AGENT_RES_OBJ "")
        if(MINGW_X64_WINDRES)
            set(WIN_AGENT_RES_OBJ ${CMAKE_CURRENT_BINARY_DIR}/ashwire_agent_res.o)
            add_custom_command(
                OUTPUT ${WIN_AGENT_RES_OBJ}
                COMMAND ${MINGW_X64_WINDRES}
                    -I ${CMAKE_CURRENT_SOURCE_DIR}/ui
                    ${CMAKE_CURRENT_SOURCE_DIR}/ui/ashwire_agent.rc
                    -O coff -o ${WIN_AGENT_RES_OBJ}
                DEPENDS
                    ${CMAKE_CURRENT_SOURCE_DIR}/ui/ashwire_agent.rc
                    ${CMAKE_CURRENT_SOURCE_DIR}/ui/ashwire_agent.ico
                COMMENT "Compiling Windows agent icon/version resources"
            )
        endif()

        add_custom_target(ashwire-agent-win
            COMMAND ${MINGW_X64_GCC} -std=c11 -O2 -mwindows -Wall -Wextra
                -Wno-cast-function-type -Wno-unused-parameter -static-libgcc
                -I${CMAKE_CURRENT_SOURCE_DIR}/core
                -I${CMAKE_CURRENT_SOURCE_DIR}/ui
                ${CMAKE_CURRENT_SOURCE_DIR}/main.c
                ${CMAKE_CURRENT_SOURCE_DIR}/core/agent_core.c
                ${CMAKE_CURRENT_SOURCE_DIR}/platform/agent_windows.c
                ${CMAKE_CURRENT_SOURCE_DIR}/ui/agent_ui_win32.c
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
                    -DAGENT_ICO=${CMAKE_CURRENT_SOURCE_DIR}/ui/ashwire_agent.ico
                    ${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/ashwire-agent.nsi
                DEPENDS ashwire-agent-win
                BYPRODUCTS ${CMAKE_CURRENT_BINARY_DIR}/AshwireAgentSetup-${PROJECT_VERSION}-win64.exe
                COMMENT "Packaging Windows NSIS Setup installer"
            )
        endif()
    endif()
endif()

include(GNUInstallDirs)
install(TARGETS ashwire-agent RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
