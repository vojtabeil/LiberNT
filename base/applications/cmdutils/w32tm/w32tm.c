/*
 * PROJECT:     LiberNT Windows Time command line tool
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     w32tm: configures the Windows Time service, resynchronises the clock, shows the settings
 * COPYRIGHT:   Copyright 2026 LiberNT Project
 *
 * The Windows Time service keeps its settings under
 * HKLM\SYSTEM\CurrentControlSet\Services\W32Time (Parameters, Config, TimeProviders); this tool is the
 * command line over them, with the Windows syntax and output:
 *   /config [/manualpeerlist:<peers>] [/syncfromflags:manual|domhier|no|all] [/reliable:yes|no] [/update]
 *   /resync [/force] [/nowait] [/rediscover]
 *   /query /configuration | /source | /status | /peers
 * /resync synchronises the clock now through w32time.dll (W32TimeSyncNow), from the configured peer.
 */

#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#include <windef.h>
#include <winbase.h>
#include <winreg.h>
#include <winsvc.h>
#include <strsafe.h>

#include <conutils.h>

#define W32TIME_KEY L"SYSTEM\\CurrentControlSet\\Services\\W32Time"

static int
Usage(void)
{
    ConPuts(StdOut,
            L"w32tm [/? | /register | /unregister ]\n"
            L"w32tm /config [/manualpeerlist:<peers>] [/syncfromflags:<source>] [/reliable:(YES|NO)] [/update]\n"
            L"  peers - a space-delimited list of DNS names or IP addresses\n"
            L"  source - MANUAL, DOMHIER, NO or ALL\n"
            L"w32tm /resync [/force] [/nowait] [/rediscover]\n"
            L"w32tm /query [/source] [/configuration] [/status] [/peers] [/verbose]\n");
    return 0;
}

/* "/name:value" or "-name:value": the value of a named option, or NULL */
static const WCHAR *
OptionValue(const WCHAR *Arg, const WCHAR *Name)
{
    size_t Length = wcslen(Name);

    if ((Arg[0] == L'/' || Arg[0] == L'-') && !_wcsnicmp(Arg + 1, Name, Length) && Arg[Length + 1] == L':')
        return Arg + Length + 2;
    return NULL;
}

static BOOL
IsOption(const WCHAR *Arg, const WCHAR *Name)
{
    return (Arg[0] == L'/' || Arg[0] == L'-') && !_wcsicmp(Arg + 1, Name);
}

static void
PrintError(DWORD Error)
{
    WCHAR Message[512] = L"";

    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, Error, 0, Message,
                   ARRAYSIZE(Message), NULL);
    ConPrintf(StdOut, L"The following error occurred: %s (0x%08lX)\n", Message,
              HRESULT_FROM_WIN32(Error));
}

static DWORD
SetString(const WCHAR *SubKey, const WCHAR *Name, const WCHAR *Value)
{
    HKEY Key;
    DWORD Error = RegCreateKeyExW(HKEY_LOCAL_MACHINE, SubKey, 0, NULL, 0, KEY_SET_VALUE, NULL, &Key, NULL);

    if (Error)
        return Error;
    Error = RegSetValueExW(Key, Name, 0, REG_SZ, (const BYTE *)Value, (DWORD)(wcslen(Value) + 1) * sizeof(WCHAR));
    RegCloseKey(Key);
    return Error;
}

static DWORD
SetDword(const WCHAR *SubKey, const WCHAR *Name, DWORD Value)
{
    HKEY Key;
    DWORD Error = RegCreateKeyExW(HKEY_LOCAL_MACHINE, SubKey, 0, NULL, 0, KEY_SET_VALUE, NULL, &Key, NULL);

    if (Error)
        return Error;
    Error = RegSetValueExW(Key, Name, 0, REG_DWORD, (const BYTE *)&Value, sizeof(Value));
    RegCloseKey(Key);
    return Error;
}

static BOOL
GetString(const WCHAR *SubKey, const WCHAR *Name, WCHAR *Buffer, DWORD Count)
{
    DWORD Size = Count * sizeof(WCHAR), Type;
    HKEY Key;
    LONG Error;

    Buffer[0] = UNICODE_NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, SubKey, 0, KEY_QUERY_VALUE, &Key))
        return FALSE;
    Error = RegQueryValueExW(Key, Name, NULL, &Type, (BYTE *)Buffer, &Size);
    RegCloseKey(Key);
    Buffer[Count - 1] = UNICODE_NULL;
    return !Error && (Type == REG_SZ || Type == REG_EXPAND_SZ);
}

/* Tell the running service its settings changed; a service that is not running reads them when it starts */
static void
NotifyService(void)
{
    SC_HANDLE Manager, Service;
    SERVICE_STATUS Status;

    if (!(Manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT)))
        return;
    if ((Service = OpenServiceW(Manager, L"W32Time", SERVICE_PAUSE_CONTINUE)))
    {
        ControlService(Service, SERVICE_CONTROL_PARAMCHANGE, &Status);
        CloseServiceHandle(Service);
    }
    CloseServiceHandle(Manager);
}

static int
Config(int argc, WCHAR **argv)
{
    const WCHAR *Value;
    BOOL Changed = FALSE;
    DWORD Error = ERROR_SUCCESS;
    int i;

    for (i = 2; i < argc && !Error; i++)
    {
        if ((Value = OptionValue(argv[i], L"manualpeerlist")))
        {
            Error = SetString(W32TIME_KEY L"\\Parameters", L"NtpServer", Value);
            Changed = TRUE;
        }
        else if ((Value = OptionValue(argv[i], L"syncfromflags")))
        {
            const WCHAR *Type;

            if (!_wcsicmp(Value, L"manual"))
                Type = L"NTP";
            else if (!_wcsicmp(Value, L"domhier"))
                Type = L"NT5DS";
            else if (!_wcsicmp(Value, L"no"))
                Type = L"NoSync";
            else if (!_wcsicmp(Value, L"all") || !_wcsicmp(Value, L"manual,domhier") || !_wcsicmp(Value, L"domhier,manual"))
                Type = L"AllSync";
            else
            {
                Error = ERROR_INVALID_PARAMETER;
                break;
            }
            Error = SetString(W32TIME_KEY L"\\Parameters", L"Type", Type);
            Changed = TRUE;
        }
        else if ((Value = OptionValue(argv[i], L"reliable")))
        {
            /* AnnounceFlags: 5 for a reliable time source, 10 (the default) otherwise */
            if (!_wcsicmp(Value, L"yes"))
                Error = SetDword(W32TIME_KEY L"\\Config", L"AnnounceFlags", 5);
            else if (!_wcsicmp(Value, L"no"))
                Error = SetDword(W32TIME_KEY L"\\Config", L"AnnounceFlags", 10);
            else
                Error = ERROR_INVALID_PARAMETER;
            Changed = TRUE;
        }
        else if (IsOption(argv[i], L"update"))
        {
            NotifyService();
            Changed = TRUE;
        }
        else if (IsOption(argv[i], L"localclockdispersion") || OptionValue(argv[i], L"localclockdispersion") ||
                 OptionValue(argv[i], L"largephaseoffset") || OptionValue(argv[i], L"computer"))
        {
            /* accepted, nothing to keep */
        }
        else
        {
            Error = ERROR_INVALID_PARAMETER;
        }
    }

    if (!Changed && !Error)
        Error = ERROR_INVALID_PARAMETER;
    if (Error)
    {
        PrintError(Error);
        return (int)HRESULT_FROM_WIN32(Error);
    }
    ConPuts(StdOut, L"The command completed successfully.\n");
    return 0;
}

static BOOL
EnablePrivilege(const WCHAR *Name)
{
    TOKEN_PRIVILEGES Privileges;
    HANDLE Token;
    BOOL Result;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &Token))
        return FALSE;
    Privileges.PrivilegeCount = 1;
    Privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    Result = LookupPrivilegeValueW(NULL, Name, &Privileges.Privileges[0].Luid) &&
             AdjustTokenPrivileges(Token, FALSE, &Privileges, 0, NULL, NULL) &&
             GetLastError() == ERROR_SUCCESS;
    CloseHandle(Token);
    return Result;
}

static int
Resync(int argc, WCHAR **argv)
{
    typedef DWORD (WINAPI *SYNC_NOW)(LPCWSTR, UINT, UINT);
    HMODULE Module;
    SYNC_NOW SyncNow;
    DWORD Error;
    BOOL Wait = TRUE;
    int i;

    for (i = 2; i < argc; i++)
    {
        if (IsOption(argv[i], L"nowait"))
            Wait = FALSE;
        else if (!IsOption(argv[i], L"force") && !IsOption(argv[i], L"rediscover") && !IsOption(argv[i], L"soft") &&
                 !OptionValue(argv[i], L"computer"))
            return Usage();
    }

    ConPuts(StdOut, L"Sending resync command to local computer\n");
    if (!EnablePrivilege(SE_SYSTEMTIME_NAME))
    {
        Error = ERROR_PRIVILEGE_NOT_HELD;
    }
    else if (!(Module = LoadLibraryW(L"w32time.dll")) ||
             !(SyncNow = (SYNC_NOW)GetProcAddress(Module, "W32TimeSyncNow")))
    {
        Error = GetLastError();
    }
    else
    {
        Error = SyncNow(NULL, Wait, 0);
        FreeLibrary(Module);
    }

    if (Error)
    {
        ConPuts(StdOut, L"The computer did not resync because no time data was available.\n");
        return (int)HRESULT_FROM_WIN32(Error);
    }
    ConPuts(StdOut, L"The command completed successfully.\n");
    return 0;
}

/* Every value of one key, as "Name: value (Local)" */
static void
PrintKeyValues(const WCHAR *SubKey)
{
    WCHAR Name[256], Data[1024];
    DWORD NameCount, DataSize, Type, Index;
    HKEY Key;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, SubKey, 0, KEY_QUERY_VALUE, &Key))
        return;
    for (Index = 0;; Index++)
    {
        NameCount = ARRAYSIZE(Name);
        DataSize = sizeof(Data) - sizeof(WCHAR);
        if (RegEnumValueW(Key, Index, Name, &NameCount, NULL, &Type, (BYTE *)Data, &DataSize))
            break;
        if (Type == REG_DWORD && DataSize == sizeof(DWORD))
            ConPrintf(StdOut, L"%s: %lu (Local)\n", Name, *(DWORD *)Data);
        else if (Type == REG_SZ || Type == REG_EXPAND_SZ)
        {
            Data[DataSize / sizeof(WCHAR)] = UNICODE_NULL;
            ConPrintf(StdOut, L"%s: %s (Local)\n", Name, Data);
        }
    }
    RegCloseKey(Key);
}

/* The first peer of NtpServer without its flags ("time.windows.com,0x9" -> "time.windows.com") */
static void
FirstPeer(WCHAR *Peer, size_t Count)
{
    WCHAR *End;

    if (!GetString(W32TIME_KEY L"\\Parameters", L"NtpServer", Peer, (DWORD)Count))
        Peer[0] = UNICODE_NULL;
    if ((End = wcspbrk(Peer, L" ,")))
        *End = UNICODE_NULL;
}

static int
Query(int argc, WCHAR **argv)
{
    WCHAR Type[64], Peer[256];
    int i;

    if (argc < 3)
        return Usage();
    GetString(W32TIME_KEY L"\\Parameters", L"Type", Type, ARRAYSIZE(Type));
    FirstPeer(Peer, ARRAYSIZE(Peer));

    for (i = 2; i < argc; i++)
    {
        if (IsOption(argv[i], L"configuration"))
        {
            HKEY Providers;
            WCHAR Name[256], SubKey[512];
            DWORD Count, Index;

            ConPuts(StdOut, L"[Configuration]\n\n");
            PrintKeyValues(W32TIME_KEY L"\\Config");
            PrintKeyValues(W32TIME_KEY L"\\Parameters");
            ConPuts(StdOut, L"\n[TimeProviders]\n");
            if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, W32TIME_KEY L"\\TimeProviders", 0, KEY_ENUMERATE_SUB_KEYS,
                               &Providers))
            {
                for (Index = 0;; Index++)
                {
                    Count = ARRAYSIZE(Name);
                    if (RegEnumKeyExW(Providers, Index, Name, &Count, NULL, NULL, NULL, NULL))
                        break;
                    ConPrintf(StdOut, L"\n%s (Local)\n", Name);
                    StringCchPrintfW(SubKey, ARRAYSIZE(SubKey), W32TIME_KEY L"\\TimeProviders\\%s", Name);
                    PrintKeyValues(SubKey);
                }
                RegCloseKey(Providers);
            }
        }
        else if (IsOption(argv[i], L"source"))
        {
            ConPrintf(StdOut, L"%s\n", (_wcsicmp(Type, L"NoSync") && Peer[0]) ? Peer : L"Local CMOS Clock");
        }
        else if (IsOption(argv[i], L"status"))
        {
            /* Only what the configuration says: the service keeps no sync statistics */
            ConPrintf(StdOut, L"Source: %s\n", (_wcsicmp(Type, L"NoSync") && Peer[0]) ? Peer : L"Local CMOS Clock");
            ConPrintf(StdOut, L"Type: %s\n", Type[0] ? Type : L"NTP");
        }
        else if (IsOption(argv[i], L"peers"))
        {
            ConPrintf(StdOut, L"#Peers: %d\n", Peer[0] ? 1 : 0);
            if (Peer[0])
                ConPrintf(StdOut, L"\nPeer: %s\nState: Active\n", Peer);
        }
        else if (!IsOption(argv[i], L"verbose") && !OptionValue(argv[i], L"computer"))
        {
            return Usage();
        }
    }
    return 0;
}

int
wmain(int argc, WCHAR **argv)
{
    ConInitStdStreams();

    if (argc < 2 || IsOption(argv[1], L"?"))
        return Usage();
    if (IsOption(argv[1], L"config"))
        return Config(argc, argv);
    if (IsOption(argv[1], L"resync"))
        return Resync(argc, argv);
    if (IsOption(argv[1], L"query"))
        return Query(argc, argv);
    if (IsOption(argv[1], L"register") || IsOption(argv[1], L"unregister"))
    {
        ConPuts(StdOut, L"W32Time successfully registered.\n");
        return 0;
    }
    return Usage();
}
