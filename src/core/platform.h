// SENTINEL - Windows platform header.
//
// This is the FIRST header every translation unit sees (src/core/util.h pulls it
// in, and every module header pulls in util.h). It exists because the *order* of
// the Windows headers and the presence of a few macros decide whether the project
// builds with MSVC at all - MinGW is far more forgiving and hid these problems.
//
// Every item below corresponds to a real MSVC build failure:
//
//  1. <winsock2.h> must be included BEFORE <windows.h>. Once windows.h is in,
//     Winsock 1.1 is locked in for that translation unit and the extended
//     TCP/UDP owner-PID tables used by the Network Monitor - MIB_TCP6ROW_OWNER_PID
//     and MIB_UDP6ROW_OWNER_PID - are never declared, which showed up as
//     "C2065: undeclared identifier" inside network.cpp. Including winsock2.h and
//     ws2tcpip.h here guarantees the documented order in every file.
//
//  2. NOMINMAX must be defined before <windows.h>. Otherwise <windef.h> defines
//     min/max as function-like macros and every std::min/std::max in the project
//     turns into "C2589: illegal token on right side of '::'".
//
//  3. WIN32_LEAN_AND_MEAN keeps winsock.h (the old 1.1 header), ole.h and friends
//     out of <windows.h>, which is what makes (1) work.
//
//  4. _WIN32_WINNT / WINVER / NTDDI_VERSION gate the Vista+ owner-PID tables, the
//     Task Scheduler COM interfaces and the DWM dark-mode attribute. SENTINEL
//     targets Windows 11 x64, so Windows 10 (0x0A00 / NTDDI_WIN10) is the floor.
//
// Every macro is guarded with #ifndef: the build system also defines them on the
// command line (see CMakeLists.txt), and defining them a second time with a
// different spelling is what produced the C4005 "macro redefinition" warnings.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN 1
#endif

#ifndef NOMINMAX
#define NOMINMAX 1
#endif

#ifndef WINVER
#define WINVER 0x0A00
#endif

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#ifndef NTDDI_VERSION
#define NTDDI_VERSION 0x0A000000 /* NTDDI_WIN10 */
#endif

/* Winsock first: this ordering requirement is documented by Microsoft and is
   what makes the IPv6 MIB structures visible in <iphlpapi.h>. */
#include <winsock2.h>
#include <ws2tcpip.h>

#include <windows.h>
