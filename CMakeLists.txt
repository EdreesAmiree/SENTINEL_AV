cmake_minimum_required(VERSION 3.20)
project(SENTINEL VERSION 1.0.0 LANGUAGES CXX RC)

# ---------------------------------------------------------------------------
# SENTINEL - native Windows security & emergency defense application
# Windows 11 x64, C++20, Win32 only (no MFC/Qt/.NET/Electron).
#
#   MSVC:   cmake -S . -B build-vs2026 -G "Visual Studio 18 2026" -A x64
#           cmake --build build-vs2026 --config Release --parallel
#           -> build-vs2026/Release/SENTINEL.exe
#
# Allow newer Visual Studio generators without touching this file:
#   -G "Visual Studio 18 2026"   (MSVC 19.5x)   -G "Visual Studio 17 2022" (MSVC 19.3x)
#
#   MinGW:  cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release
#           cmake --build build
# ---------------------------------------------------------------------------

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT WIN32)
    message(FATAL_ERROR 
        "SENTINEL targets Windows only. Cross-compiling from Linux is supported by "
        "./build.sh (x86_64-w64-mingw32-g++), not by this CMake project.")
endif()

set(SENTINEL_SOURCES
    src/main.cpp

    src/core/util.cpp
    src/core/config.cpp
    src/core/log.cpp
    src/core/crypto.cpp
    src/core/firewall.cpp

    src/modules/process.cpp
    src/modules/network.cpp
    src/modules/ransomware.cpp
    src/modules/startup.cpp
    src/modules/scanner.cpp
    src/modules/lockdown.cpp

    src/app/engine.cpp

    src/ui/theme.cpp
    src/ui/widgets.cpp
    src/ui/pages_common.cpp
    src/ui/pages_monitor.cpp
    src/ui/pages_guard.cpp
    src/ui/pages_admin.cpp
    src/ui/mainwindow.cpp

    resources/sentinel.rc
)

add_executable(SENTINEL WIN32 ${SENTINEL_SOURCES})

# The platform macros are ALSO set in src/core/platform.h (guarded with #ifndef),
# so the source builds correctly even without them here. Keeping them makes the
# configuration explicit for anyone reading the build files; because both copies
# agree in value there is no C4005 macro-redefinition warning.
target_compile_definitions(SENTINEL PRIVATE
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _WIN32_WINNT=0x0A00
    WINVER=0x0A00
    NTDDI_VERSION=0x0A000000   # NTDDI_WIN10 - needed for the owner-PID IPv6 tables
)

target_include_directories(SENTINEL PRIVATE src resources)

target_link_libraries(SENTINEL PRIVATE
    comctl32 comdlg32 ole32 oleaut32 uuid shlwapi
    wintrust crypt32 bcrypt iphlpapi ws2_32
    psapi wtsapi32 advapi32 shell32 user32 gdi32
    dwmapi uxtheme version msimg32
)

if(MSVC)
    target_compile_options(SENTINEL PRIVATE /W4 /permissive- /EHsc /utf-8 /MP)
    # Static CRT: a single self-contained executable, no redistributable needed.
    set_property(TARGET SENTINEL PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

    # ---------------------------------------------------------------------------
    # Manifest ownership.
    #
    # resources/sentinel.rc embeds resources/sentinel.manifest as RT_MANIFEST
    # (type 24, name 1, language 0x0409). By default link.exe ALSO generates and
    # embeds a manifest resource with the same type/name/language, so cvtres sees
    # two of them and the link dies with:
    #     CVTRES : fatal error CVT1100: duplicate resource. type: MANIFEST, name: 1
    #     LINK   : fatal error LNK1123: failure during conversion to COFF
    #
    # Turning generation off is the small, correct fix here - not a blind disable:
    # the embedded manifest already contains everything link.exe would have had to
    # be told anyway (requestedExecutionLevel, ComCtl32 v6 dependency, DPI
    # awareness, supportedOS). The configure-time guard below fails the build if
    # that resource ever disappears, so the binary can never end up manifest-less.
    #
    # (MSBuild may still pass /MANIFEST:EMBED; link.exe then prints D9025
    #  "overriding option ... with /MANIFEST:NO", which is informational. Only
    #  /MANIFEST:NO takes effect.)
    # ---------------------------------------------------------------------------
    target_link_options(SENTINEL PRIVATE /SUBSYSTEM:WINDOWS /MANIFEST:NO)

    # ---------------------------------------------------------------------------
    # Task Scheduler COM (Startup Inspector).
    #
    # src/modules/startup.cpp creates the scheduler with
    #     CoCreateInstance(CLSID_TaskScheduler, ..., IID_ITaskService, ...)
    # The MSVC <taskschd.h> only *declares* those two GUIDs:
    #     EXTERN_C const CLSID CLSID_TaskScheduler;
    #     EXTERN_C const IID   IID_ITaskService;
    # and their definitions live in Taskschd.lib - hence
    #     LNK2001: unresolved external symbol IID_ITaskService
    #     LNK2001: unresolved external symbol CLSID_TaskScheduler
    # <initguid.h> cannot help: it only turns DEFINE_GUID() macros into
    # definitions, and these are plain extern declarations. The same GUIDs are
    # provided by MinGW-w64's own taskschd.h, which is why the cross-build never
    # needed the import library.
    #
    # ole32 (CoCreateInstance) and oleaut32 (BSTR/VARIANT) are already linked in
    # the common list above.
    # ---------------------------------------------------------------------------
    target_link_libraries(SENTINEL PRIVATE taskschd)
else()
    target_compile_options(SENTINEL PRIVATE -Wall -Wextra -Wno-unused-parameter -finput-charset=UTF-8)
    target_link_options(SENTINEL PRIVATE -municode -mwindows -static -Wl,--gc-sections -s)
endif()

# ---------------------------------------------------------------------------
# Manifest invariant (every toolchain): the executable must carry exactly one
# application manifest, and that manifest comes from resources/sentinel.rc.
# For MSVC the linker is additionally told not to generate one (/MANIFEST:NO in
# the MSVC branch above); MinGW's windres never generates one. If the embedded
# resource ever disappears, fail here instead of silently shipping a binary
# without requestedExecutionLevel / ComCtl32 v6 / DPI awareness.
# ---------------------------------------------------------------------------
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/resources/sentinel.rc" SENTINEL_RC_TEXT)
string(FIND "${SENTINEL_RC_TEXT}" "1 24 \"sentinel.manifest\"" SENTINEL_RC_MANIFEST_POS)
if(SENTINEL_RC_MANIFEST_POS EQUAL -1)
    message(FATAL_ERROR
        "resources/sentinel.rc does not embed resources/sentinel.manifest as RT_MANIFEST. "
        "The executable would have no application manifest (no requestedExecutionLevel, no "
        "ComCtl32 v6, no DPI awareness). Restore the line: 1 24 \"sentinel.manifest\"")
endif()
if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/resources/sentinel.manifest")
    message(FATAL_ERROR "resources/sentinel.manifest is missing.")
endif()

# Copy the optional signature DB template next to the binary so it is easy to find.
add_custom_command(TARGET SENTINEL POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_CURRENT_SOURCE_DIR}/config/hashes.txt.example"
            "$<TARGET_FILE_DIR:SENTINEL>/hashes.txt.example"
    COMMENT "Copying signature database template")

install(TARGETS SENTINEL RUNTIME DESTINATION .)
install(FILES README.md DESTINATION .)
