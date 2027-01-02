# Symbols (page 1 of 4)
Pages: [SYMBOLS.md](SYMBOLS.md), [SYMBOLS_p2.md](SYMBOLS_p2.md), [SYMBOLS_p3.md](SYMBOLS_p3.md), [SYMBOLS_p4.md](SYMBOLS_p4.md)

| Symbol | Kind | File:Line | Signature |
|--------|------|-----------|-----------|
| `BofFreeSectionsAndExitThread` | function | `COFFLoader.h:28` | `void BofFreeSectionsAndExitThread(uint32_t id, uint32_t code);` |
| `BofPinSections` | function | `COFFLoader.h:26` | `uint32_t BofPinSections(void);` |
| `BofUnpinSections` | function | `COFFLoader.h:27` | `void BofUnpinSections(uint32_t id);` |
| `COFFLOADER_H` | macro | `COFFLoader.h:21` | `#define COFFLOADER_H` |
| `BOF_MAX_PINS` | macro | `COFFLoader3.c:622` | `#define BOF_MAX_PINS` |
| `BOF_MAX_TRAMPOLINE_PAGES` | macro | `COFFLoader3.c:625` | `#define BOF_MAX_TRAMPOLINE_PAGES` |
| `BOF_TRAMPOLINE_PAGE_SIZE` | macro | `COFFLoader3.c:624` | `#define BOF_TRAMPOLINE_PAGE_SIZE` |
| `BOF_TRAMPOLINE_SIZE` | macro | `COFFLoader3.c:623` | `#define BOF_TRAMPOLINE_SIZE` |
| `BofFreeSectionsAndExitThread` | function | `COFFLoader3.c:781` | `void BofFreeSectionsAndExitThread(uint32_t id, uint32_t code)` |
| `BofPinSections` | function | `COFFLoader3.c:708` | `uint32_t BofPinSections(void)` |
| `BofUnpinSections` | function | `COFFLoader3.c:747` | `void BofUnpinSections(uint32_t id)` |
| `COFF` | function | `COFFLoader3.c:6` | `* * PURPOSE * This module implements a custom COFF (Common Object File Format) loader * designed specifically for...` |
| `COFFHeader` | struct | `COFFLoader3.c:600` | `` |
| `COFFRelocation` | struct | `COFFLoader3.c:579` | `` |
| `COFFSection` | struct | `COFFLoader3.c:566` | `` |
| `IMAGE_REL_AMD64_ABSOLUTE` | macro | `COFFLoader3.c:548` | `#define IMAGE_REL_AMD64_ABSOLUTE` |
| `IMAGE_REL_AMD64_ADDR32` | macro | `COFFLoader3.c:550` | `#define IMAGE_REL_AMD64_ADDR32` |
| `IMAGE_REL_AMD64_ADDR32NB` | macro | `COFFLoader3.c:551` | `#define IMAGE_REL_AMD64_ADDR32NB` |
| `IMAGE_REL_AMD64_ADDR64` | macro | `COFFLoader3.c:549` | `#define IMAGE_REL_AMD64_ADDR64` |
| `IMAGE_REL_AMD64_PAIR` | macro | `COFFLoader3.c:563` | `#define IMAGE_REL_AMD64_PAIR` |
| `IMAGE_REL_AMD64_REL32` | macro | `COFFLoader3.c:552` | `#define IMAGE_REL_AMD64_REL32` |
| `IMAGE_REL_AMD64_REL32_1` | macro | `COFFLoader3.c:553` | `#define IMAGE_REL_AMD64_REL32_1` |
| `IMAGE_REL_AMD64_REL32_2` | macro | `COFFLoader3.c:554` | `#define IMAGE_REL_AMD64_REL32_2` |
| `IMAGE_REL_AMD64_REL32_3` | macro | `COFFLoader3.c:555` | `#define IMAGE_REL_AMD64_REL32_3` |
| `IMAGE_REL_AMD64_REL32_4` | macro | `COFFLoader3.c:556` | `#define IMAGE_REL_AMD64_REL32_4` |
| `IMAGE_REL_AMD64_REL32_5` | macro | `COFFLoader3.c:557` | `#define IMAGE_REL_AMD64_REL32_5` |
| `IMAGE_REL_AMD64_SECREL` | macro | `COFFLoader3.c:559` | `#define IMAGE_REL_AMD64_SECREL` |
| `IMAGE_REL_AMD64_SECREL7` | macro | `COFFLoader3.c:560` | `#define IMAGE_REL_AMD64_SECREL7` |
| `IMAGE_REL_AMD64_SECTION` | macro | `COFFLoader3.c:558` | `#define IMAGE_REL_AMD64_SECTION` |
| `IMAGE_REL_AMD64_SREL32` | macro | `COFFLoader3.c:562` | `#define IMAGE_REL_AMD64_SREL32` |
| `IMAGE_REL_AMD64_SSPAN32` | macro | `COFFLoader3.c:564` | `#define IMAGE_REL_AMD64_SSPAN32` |
| `IMAGE_REL_AMD64_TOKEN` | macro | `COFFLoader3.c:561` | `#define IMAGE_REL_AMD64_TOKEN` |
| `RunCOFF` | function | `COFFLoader3.c:1314` | `int RunCOFF(const char* functionname, unsigned char* coff_data, uint32_t filesize, unsigned char*...` |
| `SymbolHash` | struct | `COFFLoader3.c:824` | `` |
| `__attribute__` | function | `COFFLoader3.c:1305` | `__attribute__((noinline)) static void call_go_aligned(void* func, char* arg1, int arg2)` |
| `__imp_AdjustTokenPrivileges` | variable | `COFFLoader3.c:430` | `extern PVOID __imp_AdjustTokenPrivileges;` |
| `__imp_AllocConsole` | variable | `COFFLoader3.c:416` | `extern PVOID __imp_AllocConsole;` |
| `__imp_AttachConsole` | variable | `COFFLoader3.c:418` | `extern PVOID __imp_AttachConsole;` |
| `__imp_BeaconDataExtract` | variable | `COFFLoader3.c:317` | `extern PVOID __imp_BeaconDataExtract;` |
| `__imp_BeaconDataInt` | variable | `COFFLoader3.c:315` | `extern PVOID __imp_BeaconDataInt;` |
| `__imp_BeaconDataParse` | variable | `COFFLoader3.c:314` | `extern PVOID __imp_BeaconDataParse;` |
| `__imp_BeaconDataShort` | variable | `COFFLoader3.c:316` | `extern PVOID __imp_BeaconDataShort;` |
| `__imp_BeaconOutput` | variable | `COFFLoader3.c:313` | `extern PVOID __imp_BeaconOutput;` |
| `__imp_BeaconPrintf` | variable | `COFFLoader3.c:312` | `extern PVOID __imp_BeaconPrintf;` |
| `__imp_CheckRemoteDebuggerPresent` | variable | `COFFLoader3.c:420` | `extern PVOID __imp_CheckRemoteDebuggerPresent;` |
| `__imp_CloseHandle` | variable | `COFFLoader3.c:324` | `extern PVOID __imp_CloseHandle;` |
| `__imp_CoCreateInstance` | variable | `COFFLoader3.c:461` | `extern PVOID __imp_CoCreateInstance;` |
| `__imp_CoInitializeEx` | variable | `COFFLoader3.c:459` | `extern PVOID __imp_CoInitializeEx;` |
| `__imp_CoTaskMemFree` | variable | `COFFLoader3.c:462` | `extern PVOID __imp_CoTaskMemFree;` |
| `__imp_CoUninitialize` | variable | `COFFLoader3.c:460` | `extern PVOID __imp_CoUninitialize;` |
| `__imp_CopyFileA` | variable | `COFFLoader3.c:344` | `extern PVOID __imp_CopyFileA;` |
| `__imp_CopyFileW` | variable | `COFFLoader3.c:345` | `extern PVOID __imp_CopyFileW;` |
| `__imp_CreateDirectoryA` | variable | `COFFLoader3.c:348` | `extern PVOID __imp_CreateDirectoryA;` |
| `__imp_CreateDirectoryW` | variable | `COFFLoader3.c:349` | `extern PVOID __imp_CreateDirectoryW;` |
| `__imp_CreateFileA` | variable | `COFFLoader3.c:334` | `extern PVOID __imp_CreateFileA;` |
| `__imp_CreateFileW` | variable | `COFFLoader3.c:335` | `extern PVOID __imp_CreateFileW;` |
| `__imp_CreateProcessA` | variable | `COFFLoader3.c:531` | `extern PVOID __imp_CreateProcessA;` |
| `__imp_CreateProcessAsUserA` | variable | `COFFLoader3.c:431` | `extern PVOID __imp_CreateProcessAsUserA;` |
| `__imp_CreateProcessAsUserW` | variable | `COFFLoader3.c:432` | `extern PVOID __imp_CreateProcessAsUserW;` |
| `__imp_CreateProcessW` | variable | `COFFLoader3.c:532` | `extern PVOID __imp_CreateProcessW;` |
| `__imp_CreateThread` | variable | `COFFLoader3.c:328` | `extern PVOID __imp_CreateThread;` |
| `__imp_CreateToolhelp32Snapshot` | variable | `COFFLoader3.c:529` | `extern PVOID __imp_CreateToolhelp32Snapshot;` |
| `__imp_CryptAcquireContextA` | variable | `COFFLoader3.c:448` | `extern PVOID __imp_CryptAcquireContextA;` |
| `__imp_CryptAcquireContextW` | variable | `COFFLoader3.c:449` | `extern PVOID __imp_CryptAcquireContextW;` |
| `__imp_CryptCreateHash` | variable | `COFFLoader3.c:450` | `extern PVOID __imp_CryptCreateHash;` |
| `__imp_CryptDecrypt` | variable | `COFFLoader3.c:454` | `extern PVOID __imp_CryptDecrypt;` |
| `__imp_CryptDeriveKey` | variable | `COFFLoader3.c:452` | `extern PVOID __imp_CryptDeriveKey;` |
| `__imp_CryptDestroyHash` | variable | `COFFLoader3.c:456` | `extern PVOID __imp_CryptDestroyHash;` |
| `__imp_CryptDestroyKey` | variable | `COFFLoader3.c:457` | `extern PVOID __imp_CryptDestroyKey;` |
| `__imp_CryptEncrypt` | variable | `COFFLoader3.c:453` | `extern PVOID __imp_CryptEncrypt;` |
| `__imp_CryptGenRandom` | variable | `COFFLoader3.c:458` | `extern PVOID __imp_CryptGenRandom;` |
| `__imp_CryptHashData` | variable | `COFFLoader3.c:451` | `extern PVOID __imp_CryptHashData;` |
| `__imp_CryptReleaseContext` | variable | `COFFLoader3.c:455` | `extern PVOID __imp_CryptReleaseContext;` |
| `__imp_DeleteFileA` | variable | `COFFLoader3.c:340` | `extern PVOID __imp_DeleteFileA;` |
| `__imp_DeleteFileW` | variable | `COFFLoader3.c:341` | `extern PVOID __imp_DeleteFileW;` |
| `__imp_DuplicateTokenEx` | variable | `COFFLoader3.c:425` | `extern PVOID __imp_DuplicateTokenEx;` |
| `__imp_EnumProcessModules` | variable | `COFFLoader3.c:490` | `extern PVOID __imp_EnumProcessModules;` |
| `__imp_EnumProcesses` | variable | `COFFLoader3.c:489` | `extern PVOID __imp_EnumProcesses;` |
| `__imp_EnumWindows` | variable | `COFFLoader3.c:482` | `extern PVOID __imp_EnumWindows;` |
| `__imp_ExitProcess` | variable | `COFFLoader3.c:325` | `extern PVOID __imp_ExitProcess;` |
| `__imp_ExitThread` | variable | `COFFLoader3.c:326` | `extern PVOID __imp_ExitThread;` |
| `__imp_ExpandEnvironmentStringsA` | variable | `COFFLoader3.c:406` | `extern PVOID __imp_ExpandEnvironmentStringsA;` |
| `__imp_ExpandEnvironmentStringsW` | variable | `COFFLoader3.c:407` | `extern PVOID __imp_ExpandEnvironmentStringsW;` |
| `__imp_FindClose` | variable | `COFFLoader3.c:356` | `extern PVOID __imp_FindClose;` |
| `__imp_FindFirstFileA` | variable | `COFFLoader3.c:352` | `extern PVOID __imp_FindFirstFileA;` |
| `__imp_FindFirstFileW` | variable | `COFFLoader3.c:353` | `extern PVOID __imp_FindFirstFileW;` |
| `__imp_FindNextFileA` | variable | `COFFLoader3.c:354` | `extern PVOID __imp_FindNextFileA;` |
| `__imp_FindNextFileW` | variable | `COFFLoader3.c:355` | `extern PVOID __imp_FindNextFileW;` |
| `__imp_FindWindowA` | variable | `COFFLoader3.c:480` | `extern PVOID __imp_FindWindowA;` |
| `__imp_FindWindowW` | variable | `COFFLoader3.c:481` | `extern PVOID __imp_FindWindowW;` |
| `__imp_FormatMessageA` | variable | `COFFLoader3.c:400` | `extern PVOID __imp_FormatMessageA;` |
| `__imp_FormatMessageW` | variable | `COFFLoader3.c:401` | `extern PVOID __imp_FormatMessageW;` |
| `__imp_FreeConsole` | variable | `COFFLoader3.c:417` | `extern PVOID __imp_FreeConsole;` |
| `__imp_FreeLibrary` | variable | `COFFLoader3.c:414` | `extern PVOID __imp_FreeLibrary;` |
| `__imp_GetClassNameA` | variable | `COFFLoader3.c:485` | `extern PVOID __imp_GetClassNameA;` |
| `__imp_GetClassNameW` | variable | `COFFLoader3.c:486` | `extern PVOID __imp_GetClassNameW;` |
| `__imp_GetCommandLineA` | variable | `COFFLoader3.c:408` | `extern PVOID __imp_GetCommandLineA;` |
| `__imp_GetCommandLineW` | variable | `COFFLoader3.c:409` | `extern PVOID __imp_GetCommandLineW;` |
| `__imp_GetComputerNameA` | variable | `COFFLoader3.c:367` | `extern PVOID __imp_GetComputerNameA;` |
| `__imp_GetComputerNameW` | variable | `COFFLoader3.c:368` | `extern PVOID __imp_GetComputerNameW;` |
| `__imp_GetConsoleWindow` | variable | `COFFLoader3.c:415` | `extern PVOID __imp_GetConsoleWindow;` |
| `__imp_GetCurrentProcess` | variable | `COFFLoader3.c:329` | `extern PVOID __imp_GetCurrentProcess;` |
| `__imp_GetCurrentProcessId` | variable | `COFFLoader3.c:330` | `extern PVOID __imp_GetCurrentProcessId;` |
| `__imp_GetCurrentThreadId` | variable | `COFFLoader3.c:331` | `extern PVOID __imp_GetCurrentThreadId;` |
| `__imp_GetDesktopWindow` | variable | `COFFLoader3.c:478` | `extern PVOID __imp_GetDesktopWindow;` |
| `__imp_GetEnvironmentVariableA` | variable | `COFFLoader3.c:402` | `extern PVOID __imp_GetEnvironmentVariableA;` |
| `__imp_GetEnvironmentVariableW` | variable | `COFFLoader3.c:403` | `extern PVOID __imp_GetEnvironmentVariableW;` |
| `__imp_GetFileAttributesA` | variable | `COFFLoader3.c:357` | `extern PVOID __imp_GetFileAttributesA;` |
| `__imp_GetFileAttributesW` | variable | `COFFLoader3.c:358` | `extern PVOID __imp_GetFileAttributesW;` |
| `__imp_GetFileSize` | variable | `COFFLoader3.c:346` | `extern PVOID __imp_GetFileSize;` |
| `__imp_GetFileSizeEx` | variable | `COFFLoader3.c:347` | `extern PVOID __imp_GetFileSizeEx;` |
| `__imp_GetLastError` | variable | `COFFLoader3.c:323` | `extern PVOID __imp_GetLastError;` |
| `__imp_GetModuleBaseNameA` | variable | `COFFLoader3.c:491` | `extern PVOID __imp_GetModuleBaseNameA;` |
| `__imp_GetModuleBaseNameW` | variable | `COFFLoader3.c:492` | `extern PVOID __imp_GetModuleBaseNameW;` |
| `__imp_GetModuleFileNameA` | variable | `COFFLoader3.c:410` | `extern PVOID __imp_GetModuleFileNameA;` |
| `__imp_GetModuleFileNameW` | variable | `COFFLoader3.c:411` | `extern PVOID __imp_GetModuleFileNameW;` |
| `__imp_GetModuleHandleA` | variable | `COFFLoader3.c:320` | `extern PVOID __imp_GetModuleHandleA;` |
| `__imp_GetModuleHandleW` | variable | `COFFLoader3.c:321` | `extern PVOID __imp_GetModuleHandleW;` |
| `__imp_GetModuleInformation` | variable | `COFFLoader3.c:493` | `extern PVOID __imp_GetModuleInformation;` |
| `__imp_GetNativeSystemInfo` | variable | `COFFLoader3.c:373` | `extern PVOID __imp_GetNativeSystemInfo;` |
| `__imp_GetProcAddress` | variable | `COFFLoader3.c:322` | `extern PVOID __imp_GetProcAddress;` |
| `__imp_GetShellWindow` | variable | `COFFLoader3.c:479` | `extern PVOID __imp_GetShellWindow;` |
| `__imp_GetStartupInfoA` | variable | `COFFLoader3.c:412` | `extern PVOID __imp_GetStartupInfoA;` |
| `__imp_GetStartupInfoW` | variable | `COFFLoader3.c:413` | `extern PVOID __imp_GetStartupInfoW;` |
| `__imp_GetSystemDirectoryA` | variable | `COFFLoader3.c:361` | `extern PVOID __imp_GetSystemDirectoryA;` |
| `__imp_GetSystemDirectoryW` | variable | `COFFLoader3.c:362` | `extern PVOID __imp_GetSystemDirectoryW;` |
| `__imp_GetTempPathA` | variable | `COFFLoader3.c:365` | `extern PVOID __imp_GetTempPathA;` |
| `__imp_GetTempPathW` | variable | `COFFLoader3.c:366` | `extern PVOID __imp_GetTempPathW;` |
| `__imp_GetTickCount` | variable | `COFFLoader3.c:332` | `extern PVOID __imp_GetTickCount;` |
| `__imp_GetTickCount64` | variable | `COFFLoader3.c:333` | `extern PVOID __imp_GetTickCount64;` |
| `__imp_GetUserNameA` | variable | `COFFLoader3.c:369` | `extern PVOID __imp_GetUserNameA;` |
| `__imp_GetUserNameW` | variable | `COFFLoader3.c:370` | `extern PVOID __imp_GetUserNameW;` |
| `__imp_GetVersionExA` | variable | `COFFLoader3.c:371` | `extern PVOID __imp_GetVersionExA;` |
| `__imp_GetVersionExW` | variable | `COFFLoader3.c:372` | `extern PVOID __imp_GetVersionExW;` |
| `__imp_GetWindowTextA` | variable | `COFFLoader3.c:483` | `extern PVOID __imp_GetWindowTextA;` |
| `__imp_GetWindowTextW` | variable | `COFFLoader3.c:484` | `extern PVOID __imp_GetWindowTextW;` |
| `__imp_GetWindowsDirectoryA` | variable | `COFFLoader3.c:363` | `extern PVOID __imp_GetWindowsDirectoryA;` |
| `__imp_GetWindowsDirectoryW` | variable | `COFFLoader3.c:364` | `extern PVOID __imp_GetWindowsDirectoryW;` |
| `__imp_GlobalAlloc` | variable | `COFFLoader3.c:382` | `extern PVOID __imp_GlobalAlloc;` |
| `__imp_GlobalFree` | variable | `COFFLoader3.c:383` | `extern PVOID __imp_GlobalFree;` |
| `__imp_HeapAlloc` | variable | `COFFLoader3.c:378` | `extern PVOID __imp_HeapAlloc;` |
| `__imp_HeapFree` | variable | `COFFLoader3.c:379` | `extern PVOID __imp_HeapFree;` |
| `__imp_IIDFromString` | variable | `COFFLoader3.c:463` | `extern PVOID __imp_IIDFromString;` |
| `__imp_ImpersonateLoggedOnUser` | variable | `COFFLoader3.c:426` | `extern PVOID __imp_ImpersonateLoggedOnUser;` |
| `__imp_IsDebuggerPresent` | variable | `COFFLoader3.c:419` | `extern PVOID __imp_IsDebuggerPresent;` |
| `__imp_IsWow64Process` | variable | `COFFLoader3.c:527` | `extern PVOID __imp_IsWow64Process;` |
| `__imp_LoadLibraryA` | variable | `COFFLoader3.c:318` | `extern PVOID __imp_LoadLibraryA;` |
| `__imp_LoadLibraryW` | variable | `COFFLoader3.c:319` | `extern PVOID __imp_LoadLibraryW;` |
| `__imp_LocalAlloc` | variable | `COFFLoader3.c:380` | `extern PVOID __imp_LocalAlloc;` |
| `__imp_LocalFree` | variable | `COFFLoader3.c:381` | `extern PVOID __imp_LocalFree;` |
| `__imp_LookupPrivilegeValueA` | variable | `COFFLoader3.c:428` | `extern PVOID __imp_LookupPrivilegeValueA;` |
| `__imp_LookupPrivilegeValueW` | variable | `COFFLoader3.c:429` | `extern PVOID __imp_LookupPrivilegeValueW;` |
| `__imp_MoveFileA` | variable | `COFFLoader3.c:342` | `extern PVOID __imp_MoveFileA;` |
| `__imp_MoveFileW` | variable | `COFFLoader3.c:343` | `extern PVOID __imp_MoveFileW;` |
| `__imp_MultiByteToWideChar` | variable | `COFFLoader3.c:398` | `extern PVOID __imp_MultiByteToWideChar;` |
| `__imp_NetApiBufferFree` | variable | `COFFLoader3.c:519` | `extern PVOID __imp_NetApiBufferFree;` |
| `__imp_NetLocalGroupEnum` | variable | `COFFLoader3.c:515` | `extern PVOID __imp_NetLocalGroupEnum;` |
| `__imp_NetSessionEnum` | variable | `COFFLoader3.c:518` | `extern PVOID __imp_NetSessionEnum;` |
| `__imp_NetShareEnum` | variable | `COFFLoader3.c:516` | `extern PVOID __imp_NetShareEnum;` |
| `__imp_NetUserEnum` | variable | `COFFLoader3.c:514` | `extern PVOID __imp_NetUserEnum;` |
| `__imp_NetWkstaUserEnum` | variable | `COFFLoader3.c:517` | `extern PVOID __imp_NetWkstaUserEnum;` |
| `__imp_NtQueryInformationThread` | variable | `COFFLoader3.c:537` | `extern PVOID __imp_NtQueryInformationThread;` |
| `__imp_OpenProcess` | variable | `COFFLoader3.c:423` | `extern PVOID __imp_OpenProcess;` |
| `__imp_OpenProcessToken` | variable | `COFFLoader3.c:424` | `extern PVOID __imp_OpenProcessToken;` |
| `__imp_OpenThread` | variable | `COFFLoader3.c:534` | `extern PVOID __imp_OpenThread;` |
| `__imp_OutputDebugStringA` | variable | `COFFLoader3.c:421` | `extern PVOID __imp_OutputDebugStringA;` |
| `__imp_OutputDebugStringW` | variable | `COFFLoader3.c:422` | `extern PVOID __imp_OutputDebugStringW;` |
| `__imp_PathCombineA` | variable | `COFFLoader3.c:476` | `extern PVOID __imp_PathCombineA;` |
| `__imp_PathCombineW` | variable | `COFFLoader3.c:477` | `extern PVOID __imp_PathCombineW;` |
| `__imp_PathFileExistsA` | variable | `COFFLoader3.c:474` | `extern PVOID __imp_PathFileExistsA;` |
| `__imp_PathFileExistsW` | variable | `COFFLoader3.c:475` | `extern PVOID __imp_PathFileExistsW;` |
| `__imp_Process32First` | variable | `COFFLoader3.c:528` | `extern PVOID __imp_Process32First;` |
| `__imp_Process32Next` | variable | `COFFLoader3.c:526` | `extern PVOID __imp_Process32Next;` |
| `__imp_ReadFile` | variable | `COFFLoader3.c:336` | `extern PVOID __imp_ReadFile;` |
| `__imp_RegCloseKey` | variable | `COFFLoader3.c:443` | `extern PVOID __imp_RegCloseKey;` |
| `__imp_RegCreateKeyExA` | variable | `COFFLoader3.c:435` | `extern PVOID __imp_RegCreateKeyExA;` |
| `__imp_RegCreateKeyExW` | variable | `COFFLoader3.c:436` | `extern PVOID __imp_RegCreateKeyExW;` |
| `__imp_RegDeleteValueA` | variable | `COFFLoader3.c:441` | `extern PVOID __imp_RegDeleteValueA;` |
| `__imp_RegDeleteValueW` | variable | `COFFLoader3.c:442` | `extern PVOID __imp_RegDeleteValueW;` |
| `__imp_RegEnumKeyExA` | variable | `COFFLoader3.c:444` | `extern PVOID __imp_RegEnumKeyExA;` |
| `__imp_RegEnumKeyExW` | variable | `COFFLoader3.c:445` | `extern PVOID __imp_RegEnumKeyExW;` |
| `__imp_RegEnumValueA` | variable | `COFFLoader3.c:446` | `extern PVOID __imp_RegEnumValueA;` |
| `__imp_RegEnumValueW` | variable | `COFFLoader3.c:447` | `extern PVOID __imp_RegEnumValueW;` |
| `__imp_RegOpenKeyExA` | variable | `COFFLoader3.c:433` | `extern PVOID __imp_RegOpenKeyExA;` |
| `__imp_RegOpenKeyExW` | variable | `COFFLoader3.c:434` | `extern PVOID __imp_RegOpenKeyExW;` |
| `__imp_RegQueryValueExA` | variable | `COFFLoader3.c:439` | `extern PVOID __imp_RegQueryValueExA;` |
| `__imp_RegQueryValueExW` | variable | `COFFLoader3.c:440` | `extern PVOID __imp_RegQueryValueExW;` |
| `__imp_RegSetValueExA` | variable | `COFFLoader3.c:437` | `extern PVOID __imp_RegSetValueExA;` |
| `__imp_RegSetValueExW` | variable | `COFFLoader3.c:438` | `extern PVOID __imp_RegSetValueExW;` |
| `__imp_RemoveDirectoryA` | variable | `COFFLoader3.c:350` | `extern PVOID __imp_RemoveDirectoryA;` |
| `__imp_RemoveDirectoryW` | variable | `COFFLoader3.c:351` | `extern PVOID __imp_RemoveDirectoryW;` |
| `__imp_RevertToSelf` | variable | `COFFLoader3.c:427` | `extern PVOID __imp_RevertToSelf;` |
| `__imp_RtlCopyMemory` | variable | `COFFLoader3.c:385` | `extern PVOID __imp_RtlCopyMemory;` |
| `__imp_RtlFillMemory` | variable | `COFFLoader3.c:386` | `extern PVOID __imp_RtlFillMemory;` |
| `__imp_RtlMoveMemory` | variable | `COFFLoader3.c:384` | `extern PVOID __imp_RtlMoveMemory;` |
| `__imp_RtlZeroMemory` | variable | `COFFLoader3.c:387` | `extern PVOID __imp_RtlZeroMemory;` |
| `__imp_SHGetFolderPathA` | variable | `COFFLoader3.c:471` | `extern PVOID __imp_SHGetFolderPathA;` |
| `__imp_SHGetFolderPathW` | variable | `COFFLoader3.c:472` | `extern PVOID __imp_SHGetFolderPathW;` |
| `__imp_SHGetKnownFolderPath` | variable | `COFFLoader3.c:473` | `extern PVOID __imp_SHGetKnownFolderPath;` |
| `__imp_SendMessageA` | variable | `COFFLoader3.c:487` | `extern PVOID __imp_SendMessageA;` |
| `__imp_SendMessageW` | variable | `COFFLoader3.c:488` | `extern PVOID __imp_SendMessageW;` |
| `__imp_SetEndOfFile` | variable | `COFFLoader3.c:339` | `extern PVOID __imp_SetEndOfFile;` |
| `__imp_SetEnvironmentVariableA` | variable | `COFFLoader3.c:404` | `extern PVOID __imp_SetEnvironmentVariableA;` |
| `__imp_SetEnvironmentVariableW` | variable | `COFFLoader3.c:405` | `extern PVOID __imp_SetEnvironmentVariableW;` |
| `__imp_SetFileAttributesA` | variable | `COFFLoader3.c:359` | `extern PVOID __imp_SetFileAttributesA;` |
| `__imp_SetFileAttributesW` | variable | `COFFLoader3.c:360` | `extern PVOID __imp_SetFileAttributesW;` |
| `__imp_SetFilePointer` | variable | `COFFLoader3.c:338` | `extern PVOID __imp_SetFilePointer;` |
| `__imp_Sleep` | variable | `COFFLoader3.c:327` | `extern PVOID __imp_Sleep;` |
| `__imp_StringFromGUID2` | variable | `COFFLoader3.c:464` | `extern PVOID __imp_StringFromGUID2;` |
| `__imp_SuspendThread` | variable | `COFFLoader3.c:533` | `extern PVOID __imp_SuspendThread;` |
| `__imp_SysAllocString` | variable | `COFFLoader3.c:468` | `extern PVOID __imp_SysAllocString;` |
| `__imp_SysFreeString` | variable | `COFFLoader3.c:469` | `extern PVOID __imp_SysFreeString;` |
| `__imp_SysStringLen` | variable | `COFFLoader3.c:470` | `extern PVOID __imp_SysStringLen;` |
| `__imp_Thread32First` | variable | `COFFLoader3.c:535` | `extern PVOID __imp_Thread32First;` |
| `__imp_Thread32Next` | variable | `COFFLoader3.c:536` | `extern PVOID __imp_Thread32Next;` |
| `__imp_VariantChangeType` | variable | `COFFLoader3.c:467` | `extern PVOID __imp_VariantChangeType;` |
| `__imp_VariantClear` | variable | `COFFLoader3.c:466` | `extern PVOID __imp_VariantClear;` |
| `__imp_VariantInit` | variable | `COFFLoader3.c:465` | `extern PVOID __imp_VariantInit;` |
| `__imp_VirtualAlloc` | variable | `COFFLoader3.c:374` | `extern PVOID __imp_VirtualAlloc;` |
| `__imp_VirtualFree` | variable | `COFFLoader3.c:375` | `extern PVOID __imp_VirtualFree;` |
| `__imp_VirtualProtect` | variable | `COFFLoader3.c:376` | `extern PVOID __imp_VirtualProtect;` |
| `__imp_VirtualQuery` | variable | `COFFLoader3.c:377` | `extern PVOID __imp_VirtualQuery;` |
| `__imp_WNetCloseEnum` | variable | `COFFLoader3.c:524` | `extern PVOID __imp_WNetCloseEnum;` |
| `__imp_WNetEnumResourceA` | variable | `COFFLoader3.c:522` | `extern PVOID __imp_WNetEnumResourceA;` |
| `__imp_WNetEnumResourceW` | variable | `COFFLoader3.c:523` | `extern PVOID __imp_WNetEnumResourceW;` |
| `__imp_WNetOpenEnumA` | variable | `COFFLoader3.c:520` | `extern PVOID __imp_WNetOpenEnumA;` |
| `__imp_WNetOpenEnumW` | variable | `COFFLoader3.c:521` | `extern PVOID __imp_WNetOpenEnumW;` |
| `__imp_WSACleanup` | variable | `COFFLoader3.c:497` | `extern PVOID __imp_WSACleanup;` |
| `__imp_WSASocketA` | variable | `COFFLoader3.c:494` | `extern PVOID __imp_WSASocketA;` |
| `__imp_WSASocketW` | variable | `COFFLoader3.c:495` | `extern PVOID __imp_WSASocketW;` |
| `__imp_WSAStartup` | variable | `COFFLoader3.c:496` | `extern PVOID __imp_WSAStartup;` |
| `__imp_WideCharToMultiByte` | variable | `COFFLoader3.c:399` | `extern PVOID __imp_WideCharToMultiByte;` |
| `__imp_WriteFile` | variable | `COFFLoader3.c:337` | `extern PVOID __imp_WriteFile;` |
| `__imp__stricmp` | variable | `COFFLoader3.c:525` | `extern PVOID __imp__stricmp;` |
| `__imp_accept` | variable | `COFFLoader3.c:500` | `extern PVOID __imp_accept;` |
| `__imp_bind` | variable | `COFFLoader3.c:498` | `extern PVOID __imp_bind;` |
| `__imp_closesocket` | variable | `COFFLoader3.c:504` | `extern PVOID __imp_closesocket;` |
| `__imp_connect` | variable | `COFFLoader3.c:501` | `extern PVOID __imp_connect;` |
| `__imp_freeaddrinfo` | variable | `COFFLoader3.c:509` | `extern PVOID __imp_freeaddrinfo;` |
| `__imp_getaddrinfo` | variable | `COFFLoader3.c:508` | `extern PVOID __imp_getaddrinfo;` |
| `__imp_gethostbyname` | variable | `COFFLoader3.c:507` | `extern PVOID __imp_gethostbyname;` |
| `__imp_gethostname` | variable | `COFFLoader3.c:506` | `extern PVOID __imp_gethostname;` |
| `__imp_htonl` | variable | `COFFLoader3.c:512` | `extern PVOID __imp_htonl;` |
| `__imp_htons` | variable | `COFFLoader3.c:510` | `extern PVOID __imp_htons;` |
| `__imp_ioctlsocket` | variable | `COFFLoader3.c:505` | `extern PVOID __imp_ioctlsocket;` |
| `__imp_listen` | variable | `COFFLoader3.c:499` | `extern PVOID __imp_listen;` |
| `__imp_lstrcatA` | variable | `COFFLoader3.c:392` | `extern PVOID __imp_lstrcatA;` |
| `__imp_lstrcatW` | variable | `COFFLoader3.c:393` | `extern PVOID __imp_lstrcatW;` |
| `__imp_lstrcmpA` | variable | `COFFLoader3.c:394` | `extern PVOID __imp_lstrcmpA;` |
| `__imp_lstrcmpW` | variable | `COFFLoader3.c:395` | `extern PVOID __imp_lstrcmpW;` |
| `__imp_lstrcmpiA` | variable | `COFFLoader3.c:396` | `extern PVOID __imp_lstrcmpiA;` |
| `__imp_lstrcmpiW` | variable | `COFFLoader3.c:397` | `extern PVOID __imp_lstrcmpiW;` |
| `__imp_lstrcpyA` | variable | `COFFLoader3.c:390` | `extern PVOID __imp_lstrcpyA;` |
| `__imp_lstrcpyW` | variable | `COFFLoader3.c:391` | `extern PVOID __imp_lstrcpyW;` |
| `__imp_lstrlenA` | variable | `COFFLoader3.c:388` | `extern PVOID __imp_lstrlenA;` |
| `__imp_lstrlenW` | variable | `COFFLoader3.c:389` | `extern PVOID __imp_lstrlenW;` |
| `__imp_ntohl` | variable | `COFFLoader3.c:513` | `extern PVOID __imp_ntohl;` |
| `__imp_ntohs` | variable | `COFFLoader3.c:511` | `extern PVOID __imp_ntohs;` |
| `__imp_recv` | variable | `COFFLoader3.c:503` | `extern PVOID __imp_recv;` |
| `__imp_select` | variable | `COFFLoader3.c:530` | `extern PVOID __imp_select;` |
| `__imp_send` | variable | `COFFLoader3.c:502` | `extern PVOID __imp_send;` |
| `bof_find_pin_locked` | function | `COFFLoader3.c:697` | `static bof_pin_entry_t* bof_find_pin_locked(uint32_t id)` |
| `bof_free_resources` | function | `COFFLoader3.c:674` | `static void bof_free_resources(void** sections, int section_count,                               ...` |
| `bof_invocation` | struct | `COFFLoader3.c:640` | `` |
| `bof_invocation_t` | type_alias | `COFFLoader3.c:626` | `typedef struct bof_invocation bof_invocation_t;` |
| `bof_pages_protect` | function | `COFFLoader3.c:687` | `static int bof_pages_protect(void** pages, int page_count, DWORD protection)` |
| `bof_pin_entry_t` | struct | `COFFLoader3.c:629` | `` |
| `bof_pin_lock` | function | `COFFLoader3.c:657` | `static void bof_pin_lock(void)` |
| `bof_pin_unlock` | function | `COFFLoader3.c:670` | `static void bof_pin_unlock(void)` |
| `create_trampoline` | function | `COFFLoader3.c:1102` | `static void* create_trampoline(void* target)` |
| `djb2_hash` | function | `COFFLoader3.c:612` | `static uint32_t djb2_hash(const char* str)` |
| `g_pNtCreateFileUnhooked` | variable | `COFFLoader3.c:541` | `extern PVOID g_pNtCreateFileUnhooked;` |
| `g_pNtCreateThreadExUnhooked` | variable | `COFFLoader3.c:545` | `extern PVOID g_pNtCreateThreadExUnhooked;` |
| `g_pNtProtectVirtualMemoryUnhooked` | variable | `COFFLoader3.c:543` | `extern PVOID g_pNtProtectVirtualMemoryUnhooked;` |
| `g_pNtResumeThreadUnhooked` | variable | `COFFLoader3.c:544` | `extern PVOID g_pNtResumeThreadUnhooked;` |
| `g_pNtWriteVirtualMemoryUnhooked` | variable | `COFFLoader3.c:542` | `extern PVOID g_pNtWriteVirtualMemoryUnhooked;` |
| `get_symbol_name` | function | `COFFLoader3.c:1282` | `static char* get_symbol_name(COFFSymbol* s, char* strtab, uint32_t strtab_size)` |
| `handle_relocation` | function | `COFFLoader3.c:1142` | `BOOL handle_relocation(COFFRelocation* rel, void* patch_addr, void* target,                      ...` |
| `AES_CBC_decrypt_buffer` | function | `aes.c:536` | `void AES_CBC_decrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length)` |
| `AES_CBC_encrypt_buffer` | function | `aes.c:521` | `void AES_CBC_encrypt_buffer(struct AES_ctx *ctx, uint8_t* buf, size_t length)` |
| `AES_CTR_xcrypt_buffer` | function | `aes.c:558` | `void AES_CTR_xcrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length)` |
| `AES_ECB_decrypt` | function | `aes.c:496` | `void AES_ECB_decrypt(const struct AES_ctx* ctx, uint8_t* buf)` |
| `AES_ECB_encrypt` | function | `aes.c:490` | `void AES_ECB_encrypt(const struct AES_ctx* ctx, uint8_t* buf)` |
| `AES_ctx_set_iv` | function | `aes.c:249` | `void AES_ctx_set_iv(struct AES_ctx* ctx, const uint8_t* iv)` |
| `AES_init_ctx` | function | `aes.c:239` | `void AES_init_ctx(struct AES_ctx* ctx, const uint8_t* key)` |
| `AES_init_ctx_iv` | function | `aes.c:244` | `void AES_init_ctx_iv(struct AES_ctx* ctx, const uint8_t* key, const uint8_t* iv)` |
| `AddRoundKey` | function | `aes.c:257` | `static void AddRoundKey(uint8_t round, state_t* state, const uint8_t* RoundKey)` |
| `BLOCKLEN` | macro | `aes.c:11` | `#define BLOCKLEN` |
| `Cipher` | function | `aes.c:433` | `static void Cipher(state_t* state, const uint8_t* RoundKey)` |
| `InvCipher` | function | `aes.c:459` | `static void InvCipher(state_t* state, const uint8_t* RoundKey)` |
| `InvMixColumns` | function | `aes.c:370` | `static void InvMixColumns(state_t* state)` |
| `InvShiftRows` | function | `aes.c:403` | `static void InvShiftRows(state_t* state)` |
| `InvSubBytes` | function | `aes.c:391` | `static void InvSubBytes(state_t* state)` |
| `KEYLEN_256` | macro | `aes.c:9` | `#define KEYLEN_256` |
| `KeyExpansion` | function | `aes.c:166` | `static void KeyExpansion(uint8_t* RoundKey, const uint8_t* Key)` |
| `MULTIPLY_AS_A_FUNCTION` | macro | `aes.c:84` | `#define MULTIPLY_AS_A_FUNCTION` |
| `MixColumns` | function | `aes.c:320` | `static void MixColumns(state_t* state)` |
| `Multiply` | function | `aes.c:340` | `static uint8_t Multiply(uint8_t x, uint8_t y)` |
| `Multiply` | macro | `aes.c:349` | `#define Multiply(x, y)` |
| `Nb` | macro | `aes.c:5` | `#define Nb` |
| `Nb` | macro | `aes.c:67` | `#define Nb` |
| `Nk` | macro | `aes.c:70` | `#define Nk` |
| `Nk` | macro | `aes.c:73` | `#define Nk` |
| `Nk` | macro | `aes.c:76` | `#define Nk` |
| `Nr` | macro | `aes.c:71` | `#define Nr` |
| `Nr` | macro | `aes.c:74` | `#define Nr` |
| `Nr` | macro | `aes.c:77` | `#define Nr` |
| `RKLENGTH` | macro | `aes.c:10` | `#define RKLENGTH` |
| `ShiftRows` | function | `aes.c:286` | `static void ShiftRows(state_t* state)` |
| `SubBytes` | function | `aes.c:271` | `static void SubBytes(state_t* state)` |
| `Td0` | function | `aes.c:57` | `static uint8_t Td0(int x)` |
| `Td1` | function | `aes.c:58` | `static uint8_t Td1(int x)` |
| `Td2` | function | `aes.c:59` | `static uint8_t Td2(int x)` |
| `Td3` | function | `aes.c:60` | `static uint8_t Td3(int x)` |
| `Td4` | function | `aes.c:61` | `static uint8_t Td4(int x)` |
| `XorWithIv` | function | `aes.c:512` | `static void XorWithIv(uint8_t* buf, const uint8_t* Iv)` |
| `getSBoxInvert` | function | `aes.c:35` | `static uint8_t getSBoxInvert(uint8_t num)` |
| `getSBoxInvert` | macro | `aes.c:365` | `#define getSBoxInvert(num)` |
| `getSBoxValue` | function | `aes.c:13` | `static uint8_t getSBoxValue(uint8_t num)` |
| `getSBoxValue` | macro | `aes.c:163` | `#define getSBoxValue(num)` |
| `xtime` | function | `aes.c:314` | `static uint8_t xtime(uint8_t x)` |
| `AES256` | macro | `aes.h:18` | `#define AES256` |
| `AES_BLOCKLEN` | macro | `aes.h:20` | `#define AES_BLOCKLEN` |
| `AES_CBC_decrypt_buffer` | function | `aes.h:54` | `void AES_CBC_decrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length);` |
| `AES_CBC_encrypt_buffer` | function | `aes.h:53` | `void AES_CBC_encrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length);` |
| `AES_CTR_xcrypt_buffer` | function | `aes.h:58` | `void AES_CTR_xcrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length);` |
| `AES_ECB_decrypt` | function | `aes.h:49` | `void AES_ECB_decrypt(const struct AES_ctx* ctx, uint8_t* buf);` |
| `AES_ECB_encrypt` | function | `aes.h:48` | `void AES_ECB_encrypt(const struct AES_ctx* ctx, uint8_t* buf);` |
| `AES_KEYLEN` | macro | `aes.h:23` | `#define AES_KEYLEN` |
| `AES_KEYLEN` | macro | `aes.h:26` | `#define AES_KEYLEN` |
| `AES_KEYLEN` | macro | `aes.h:29` | `#define AES_KEYLEN` |
| `AES_ctx` | struct | `aes.h:33` | `` |
| `AES_ctx_set_iv` | function | `aes.h:44` | `void AES_ctx_set_iv(struct AES_ctx* ctx, const uint8_t* iv);` |
| `AES_init_ctx` | function | `aes.h:41` | `void AES_init_ctx(struct AES_ctx* ctx, const uint8_t* key);` |
| `AES_init_ctx_iv` | function | `aes.h:43` | `void AES_init_ctx_iv(struct AES_ctx* ctx, const uint8_t* key, const uint8_t* iv);` |
| `AES_keyExpSize` | macro | `aes.h:24` | `#define AES_keyExpSize` |
| `AES_keyExpSize` | macro | `aes.h:27` | `#define AES_keyExpSize` |
| `AES_keyExpSize` | macro | `aes.h:30` | `#define AES_keyExpSize` |
| `CBC` | macro | `aes.h:9` | `#define CBC` |
| `CTR` | macro | `aes.h:15` | `#define CTR` |
| `ECB` | macro | `aes.h:12` | `#define ECB` |
| `_AES_H_` | macro | `aes.h:2` | `#define _AES_H_` |
| `ArpScanArgs` | struct | `beacon.c:2386` | `` |
| `BOF_CAPTURE_MAX` | macro | `beacon.c:41` | `#define BOF_CAPTURE_MAX` |
| `BeaconDataSerializeString` | function | `beacon.c:5884` | `void BeaconDataSerializeString(char* buffer, int* offset, const char* str)` |
| `C2_HOST` | macro | `beacon.c:256` | `#define C2_HOST` |
| `C2_PASS` | macro | `beacon.c:259` | `#define C2_PASS` |
| `C2_PATH` | macro | `beacon.c:262` | `#define C2_PATH` |
| `C2_PORT` | macro | `beacon.c:260` | `#define C2_PORT` |
| `C2_URL` | macro | `beacon.c:247` | `#define C2_URL` |
| `C2_USER` | macro | `beacon.c:258` | `#define C2_USER` |
| `CHECK_ERROR` | macro | `beacon.c:340` | `#define CHECK_ERROR(cond, msg)` |
| `CLIENT_ID` | macro | `beacon.c:250` | `#define CLIENT_ID` |
| `CONFIG_PATH` | macro | `beacon.c:261` | `#define CONFIG_PATH` |
| `CreateFileA_Unhooked` | function | `beacon.c:735` | `HANDLE CreateFileA_Unhooked(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, LPSECURI...` |
| `DEBUG` | macro | `beacon.c:243` | `#define DEBUG` |
| `DecryptPacket` | function | `beacon.c:3942` | `BOOL DecryptPacket(BYTE* buffer, DWORD* buffer_len)` |
| `DownloadFromURL` | function | `beacon.c:5648` | `BOOL DownloadFromURL(const char* url, const char* filepath)` |
| `DownloadToBuffer` | function | `beacon.c:5547` | `unsigned char* DownloadToBuffer(const char* url, DWORD* fileSize)` |
| `EarlyBirdInject` | function | `beacon.c:4760` | `BOOL EarlyBirdInject(unsigned char* shellcode, int shellcode_len)` |
| `ExceptionFilter` | function | `beacon.c:862` | `static LONG WINAPI ExceptionFilter(EXCEPTION_POINTERS *ExceptionInfo)` |
| `ExecuteModule` | function | `beacon.c:1467` | `BOOL ExecuteModule(PVOID moduleBase)` |
| `ExecuteTLSCallbacks` | function | `beacon.c:1361` | `void ExecuteTLSCallbacks(PVOID moduleBase)` |
| `ExitStatus` | type_alias | `beacon.c:347` | `typedef struct _PROCESS_BASIC_INFORMATION { LONG ExitStatus;` |
| `FILE_DIRECTORY_FILE` | macro | `beacon.c:199` | `#define FILE_DIRECTORY_FILE` |
| `FILE_NON_DIRECTORY_FILE` | macro | `beacon.c:198` | `#define FILE_NON_DIRECTORY_FILE` |
| `FILE_SYNCHRONOUS_IO_NONALERT` | macro | `beacon.c:196` | `#define FILE_SYNCHRONOUS_IO_NONALERT` |
| `FileExistsA` | function | `beacon.c:3338` | `BOOL FileExistsA(const char* filePath)` |
| `GetC2Command` | function | `beacon.c:5541` | `char* GetC2Command(const char* host, const char* path)` |
| `GetHostname` | function | `beacon.c:4072` | `char* GetHostname()` |
| `GetIPs` | function | `beacon.c:4038` | `char* GetIPs()` |
| `GetJitteredSleep` | function | `beacon.c:2277` | `DWORD GetJitteredSleep(DWORD base_ms)` |
| `GetNtdllBase` | function | `beacon.c:1874` | `HMODULE GetNtdllBase()` |
| `GetProcessIdByName` | function | `beacon.c:1343` | `DWORD GetProcessIdByName(const char* processName)` |
| `GetSyscallNumber` | function | `beacon.c:1180` | `DWORD GetSyscallNumber(PVOID func_addr)` |
| `GetSyscallStub` | function | `beacon.c:518` | `BOOL GetSyscallStub(     LPCSTR functionName,     PIMAGE_EXPORT_DIRECTORY exportDirectory,     LP...` |
| `GetUsefulSoftware` | function | `beacon.c:2282` | `char* GetUsefulSoftware()` |
| `GetUsername` | function | `beacon.c:4088` | `char* GetUsername()` |
| `HellDescent` | function | `beacon.c:1331` | `NTSTATUS HellDescent(     DWORD64 arg1, DWORD64 arg2, DWORD64 arg3,     DWORD64 arg4, DWORD64 arg...` |
| `HellsGate` | function | `beacon.c:1309` | `DWORD HellsGate(DWORD ssn)` |
| `IMAGE_DOS_SIGNATURE` | macro | `beacon.c:315` | `#define IMAGE_DOS_SIGNATURE` |
| `IMAGE_NT_OPTIONAL_HDR32_MAGIC` | macro | `beacon.c:317` | `#define IMAGE_NT_OPTIONAL_HDR32_MAGIC` |
| `IMAGE_NT_OPTIONAL_HDR64_MAGIC` | macro | `beacon.c:318` | `#define IMAGE_NT_OPTIONAL_HDR64_MAGIC` |
| `IMAGE_NT_SIGNATURE` | macro | `beacon.c:316` | `#define IMAGE_NT_SIGNATURE` |
| `INVALID_SOCKET` | macro | `beacon.c:311` | `#define INVALID_SOCKET` |
| `InMemoryOrderLinks` | type_alias | `beacon.c:871` | `typedef struct _LDR_DATA_TABLE_ENTRY { LIST_ENTRY InMemoryOrderLinks;` |
| `InitializeTprtSyscalls` | function | `beacon.c:1222` | `BOOL InitializeTprtSyscalls()` |
| `InitializeUnhookedSyscalls` | function | `beacon.c:553` | `BOOL InitializeUnhookedSyscalls()` |
| `LB2_SERVER_PUBKEY_HEX` | macro | `beacon.c:248` | `#define LB2_SERVER_PUBKEY_HEX` |
| `LC2_HOST` | macro | `beacon.c:257` | `#define LC2_HOST` |
| `LC2_PATH` | macro | `beacon.c:263` | `#define LC2_PATH` |
| `LCLIENT_ID` | macro | `beacon.c:251` | `#define LCLIENT_ID` |
| `LazyDataType` | struct | `beacon.c:388` | `` |
| `Length` | type_alias | `beacon.c:170` | `typedef struct _UNICODE_STRING { USHORT Length;` |
| `Length` | type_alias | `beacon.c:176` | `typedef struct _OBJECT_ATTRIBUTES { ULONG Length;` |
| `Length` | type_alias | `beacon.c:882` | `typedef struct _PEB_LDR_DATA { DWORD Length;` |
| `LoadModuleFromURL` | function | `beacon.c:1512` | `BOOL LoadModuleFromURL(const char* url)` |
| `LoadTprtModule` | function | `beacon.c:1211` | `static HMODULE LoadTprtModule()` |
| `MALEABLE` | macro | `beacon.c:249` | `#define MALEABLE` |
| `MAX_DOWNLOAD_SIZE` | macro | `beacon.c:246` | `#define MAX_DOWNLOAD_SIZE` |
| `MAX_JITTER` | macro | `beacon.c:254` | `#define MAX_JITTER` |
| `MAX_RESPONSE_SIZE` | macro | `beacon.c:245` | `#define MAX_RESPONSE_SIZE` |
| `MAX_RETRIES` | macro | `beacon.c:255` | `#define MAX_RETRIES` |
| `MIN_JITTER` | macro | `beacon.c:253` | `#define MIN_JITTER` |
| `MapDllNameToModule` | function | `beacon.c:1152` | `HMODULE MapDllNameToModule(char* dllName)` |
| `MapModuleToMemory` | function | `beacon.c:1378` | `PVOID MapModuleToMemory(unsigned char* fileBuffer, DWORD fileSize)` |
| `MapPEToMemory` | function | `beacon.c:3869` | `unsigned char* MapPEToMemory(unsigned char* rawPE, DWORD rawSize, DWORD* mappedSize)` |
| `NTSTATUS` | type_alias | `beacon.c:153` | `typedef LONG NTSTATUS;` |
| `NTSTATUS` | type_alias | `beacon.c:159` | `typedef LONG NTSTATUS;` |
| `NTSTATUS` | type_alias | `beacon.c:901` | `typedef LONG NTSTATUS;` |
| `NTSTATUS` | type_alias | `beacon.c:909` | `typedef LONG NTSTATUS;` |
| `NT_SUCCESS` | macro | `beacon.c:163` | `#define NT_SUCCESS(Status)` |
| `NT_SUCCESS` | macro | `beacon.c:905` | `#define NT_SUCCESS(Status)` |
| `NUM_UAS` | macro | `beacon.c:856` | `#define NUM_UAS` |
| `NUM_URLS` | macro | `beacon.c:849` | `#define NUM_URLS` |
| `NUM_USER_AGENTS` | macro | `beacon.c:840` | `#define NUM_USER_AGENTS` |
| `OBJ_CASE_INSENSITIVE` | macro | `beacon.c:194` | `#define OBJ_CASE_INSENSITIVE` |
| `PSAPI_VERSION` | macro | `beacon.c:1` | `#define PSAPI_VERSION` |
| `PacketEncryptionContext` | struct | `beacon.c:934` | `` |
| `PortResult` | struct | `beacon.c:948` | `` |
| `PortScanner` | function | `beacon.c:4692` | `void PortScanner(char* targetIP, int* ports, int numPorts)` |
| `PortScannerArgs` | struct | `beacon.c:381` | `` |
| `PortScannerWrapper` | function | `beacon.c:4737` | `void PortScannerWrapper(void* arg)` |
| `ProcessBasicInformation` | macro | `beacon.c:337` | `#define ProcessBasicInformation` |
| `ProxyListener` | struct | `beacon.c:396` | `` |
| `ProxySession` | struct | `beacon.c:359` | `` |
| `ProxyThreadData` | struct | `beacon.c:367` | `` |
| `RVAtoRawOffset` | function | `beacon.c:512` | `PVOID RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)` |
| `ReadFromProcess` | function | `beacon.c:2203` | `DWORD WINAPI ReadFromProcess(LPVOID lpParam)` |
| `Reserved1` | type_alias | `beacon.c:891` | `typedef struct _PEB { BYTE Reserved1[2];` |
| `ReverseArgs` | struct | `beacon.c:376` | `` |
| `ReverseShell` | function | `beacon.c:2094` | `void __cdecl ReverseShell(void* arg)` |
| `SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE` | macro | `beacon.c:320` | `#define SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE` |
| `SECURITY_FLAG_IGNORE_INVALID_POLICY` | macro | `beacon.c:323` | `#define SECURITY_FLAG_IGNORE_INVALID_POLICY` |
| `SECURITY_FLAG_IGNORE_REVOCATION` | macro | `beacon.c:308` | `#define SECURITY_FLAG_IGNORE_REVOCATION` |
| `SLEEP_BASE` | macro | `beacon.c:252` | `#define SLEEP_BASE` |
| `SYSCALL_ORIGIN_AUTO` | macro | `beacon.c:1273` | `#define SYSCALL_ORIGIN_AUTO` |
| `SYSCALL_ORIGIN_NTDLL` | macro | `beacon.c:1275` | `#define SYSCALL_ORIGIN_NTDLL` |
| `SYSCALL_ORIGIN_TPRT` | macro | `beacon.c:1274` | `#define SYSCALL_ORIGIN_TPRT` |
| `SYSCALL_STUB_SIZE` | macro | `beacon.c:458` | `#define SYSCALL_STUB_SIZE` |
| `SerializeBeaconString` | function | `beacon.c:5875` | `void SerializeBeaconString(char* buffer, int* offset, const char* str)` |
| `SocksConn` | struct | `beacon.c:411` | `` |
| `SocksListener` | struct | `beacon.c:405` | `` |
| `Status` | type_alias | `beacon.c:185` | `typedef struct _IO_STATUS_BLOCK { union { NTSTATUS Status;` |
| `TIMEOUT` | macro | `beacon.c:244` | `#define TIMEOUT` |
| `TPRT_MAX_SSN` | macro | `beacon.c:1199` | `#define TPRT_MAX_SSN` |
| `TPRT_NAME_XOR` | macro | `beacon.c:1200` | `#define TPRT_NAME_XOR` |
| `TprtStub` | function | `beacon.c:1267` | `PVOID TprtStub(DWORD ssn)` |
| `TprtStubForCall` | function | `beacon.c:1304` | `PVOID TprtStubForCall(DWORD ssn)` |
| `USER_AGENT` | macro | `beacon.c:313` | `#define USER_AGENT` |
| `USER_AGENT_A` | macro | `beacon.c:314` | `#define USER_AGENT_A` |
| `UTF8ToWide` | function | `beacon.c:211` | `WCHAR* UTF8ToWide(const char* utf8)` |
| `UploadFileToC2` | function | `beacon.c:3143` | `BOOL UploadFileToC2(const char* url, const char* filePath)` |
| `WIN32_LEAN_AND_MEAN` | macro | `beacon.c:2` | `#define WIN32_LEAN_AND_MEAN` |
| `WriteProcessMemory_Unhooked` | function | `beacon.c:791` | `BOOL WriteProcessMemory_Unhooked(     HANDLE hProcess,     LPVOID lpBaseAddress,     LPCVOID lpBu...` |
| `XOR_KEY` | macro | `beacon.c:242` | `#define XOR_KEY` |
| `_IO_STATUS_BLOCK` | struct | `beacon.c:186` | `` |
| `_LDR_DATA_TABLE_ENTRY` | struct | `beacon.c:873` | `` |
| `_NTSTATUS_DEFINED` | macro | `beacon.c:158` | `#define _NTSTATUS_DEFINED` |
| `_OBJECT_ATTRIBUTES` | struct | `beacon.c:177` | `` |
| `_PEB` | struct | `beacon.c:892` | `` |
| `_PEB_LDR_DATA` | struct | `beacon.c:883` | `` |
| `_PROCESS_BASIC_INFORMATION` | struct | `beacon.c:349` | `` |
| `_PROCESS_BASIC_INFORMATION_` | macro | `beacon.c:329` | `#define _PROCESS_BASIC_INFORMATION_` |
| `_SECURITY_PACKAGE_DEFINITION_` | macro | `beacon.c:326` | `#define _SECURITY_PACKAGE_DEFINITION_` |
| `_SP_LSA_MODE_INITIALIZE_DEFINED_` | macro | `beacon.c:331` | `#define _SP_LSA_MODE_INITIALIZE_DEFINED_` |
| `_UNICODE_STRING` | struct | `beacon.c:171` | `` |
| `__attribute__` | function | `beacon.c:1315` | `__attribute__((naked)) NTSTATUS HellDescentRaw(     DWORD64 arg1, DWORD64 arg2, DWORD64 arg3,    ...` |
| `__declspec` | function | `beacon.c:1024` | `__declspec(dllexport) void BeaconDataParse(datap *parser, char *buffer, int size)` |
| `__declspec` | function | `beacon.c:1041` | `__declspec(dllexport) char * BeaconDataPtr(datap * parser, int size)` |
| `__declspec` | function | `beacon.c:1049` | `__declspec(dllexport) int BeaconDataInt(datap * parser)` |
| `__declspec` | function | `beacon.c:1054` | `__declspec(dllexport) short BeaconDataShort(datap * parser)` |
| `__declspec` | function | `beacon.c:1059` | `__declspec(dllexport) int BeaconDataLength(datap * parser)` |
| `__declspec` | function | `beacon.c:1064` | `__declspec(dllexport) char * BeaconDataExtract(datap * parser, int * size)` |
| `__declspec` | function | `beacon.c:1074` | `__declspec(dllexport) void BeaconPrintf(int type, const char * fmt, ...)` |
| `__declspec` | function | `beacon.c:1126` | `__declspec(dllexport) void BeaconOutput(int type, const char * data, int len)` |
| `anti_analysis` | function | `beacon.c:1563` | `BOOL anti_analysis()` |
| `arp_scan_thread` | function | `beacon.c:2430` | `void WINAPI arp_scan_thread(void* param)` |
| `base64_decode` | function | `beacon.c:2353` | `char* base64_decode(const char* input, size_t* out_len)` |
| `base64_encode` | function | `beacon.c:2317` | `char* base64_encode(const unsigned char* data, size_t inputLen)` |
| `bof_base64_decode` | function | `beacon.c:107` | `static unsigned char *bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)` |
| `bof_capture_append` | function | `beacon.c:80` | `static void bof_capture_append(const char *data, DWORD len)` |
| `bof_capture_debug_line` | function | `beacon.c:71` | `static BOOL bof_capture_debug_line(const char *data, DWORD remaining)` |
| `bof_capture_end` | function | `beacon.c:64` | `static void bof_capture_end(void)` |
| `bof_capture_reset` | function | `beacon.c:47` | `static void bof_capture_reset(void)` |
| `checkDebuggers` | function | `beacon.c:3807` | `BOOL checkDebuggers()` |
| `cleanSystemLogs` | function | `beacon.c:4415` | `void cleanSystemLogs()` |
| `cleanupProxy` | function | `beacon.c:2829` | `void cleanupProxy()` |
| `compressDirectory` | function | `beacon.c:3129` | `BOOL compressDirectory(const char* dirPath)` |
| `create_suspended_process` | function | `beacon.c:4180` | `BOOL create_suspended_process(char* path, PROCESS_INFORMATION* pi)` |
| `deleteFilesDelay` | function | `beacon.c:5709` | `void deleteFilesDelay(void* arg)` |
| `discoverLocalHosts` | function | `beacon.c:2448` | `void discoverLocalHosts()` |
| `discover_worker` | function | `beacon.c:2512` | `void WINAPI discover_worker(void* param)` |

Next: [SYMBOLS_p2.md](SYMBOLS_p2.md)
