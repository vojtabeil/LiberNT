/*
 * PROJECT:     LiberNT SystemInfo Command
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Displays the configuration of the operating system and the machine
 * COPYRIGHT:   Copyright 2007 Dmitry Chapyshev <lentind@yandex.ru>
 *              Copyright 2011 Rafal Harabien <rafalh1992@o2.pl>
 *              Copyright 2018 Stanislav Motylkov <x86corez@gmail.com>
 *              Copyright 2026 LiberNT Project
 *
 * The output has the layout of the systeminfo tool of Windows (the LIST, TABLE
 * and CSV formats, the same field names and the same order), because scripts
 * parse it, for example "systeminfo | find "OS Name"". Every value is read from
 * this system: the OS name is the ProductName of this installation, the
 * manufacturer is the LiberNT Project.
 */

#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#define WIN32_NO_STATUS
#include <windef.h>
#include <winbase.h>
#include <winreg.h>
#include <winnls.h>
#include <winuser.h>
#define NTOS_MODE_USER
#include <ndk/exfuncs.h>
#include <ndk/rtlfuncs.h>
#include <ndk/obfuncs.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>

#include <winsock2.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <lm.h>
#include <shlwapi.h>
#include <strsafe.h>

#if defined(_M_IX86) || defined(_M_AMD64)
#include <intrin.h>
#endif

#include <udmihelp.h>
#include <conutils.h>

#include "resource.h"

#define OS_MANUFACTURER L"LiberNT Project"

#define LIST_LABEL_WIDTH 31
#define MAX_VALUE        1024

/* One output field: a label and one or more lines of value */
typedef struct _FIELD
{
    PCWSTR Label;
    ULONG LineCount;
    PWSTR *Lines;
} FIELD, *PFIELD;

typedef enum _OUTPUT_FORMAT
{
    FormatList,
    FormatTable,
    FormatCsv
} OUTPUT_FORMAT;

static FIELD Fields[40];
static ULONG FieldCount = 0;

/* ------------------------------------------------------------------------- */
/* Field collection                                                          */

static PFIELD
NewField(_In_ PCWSTR Label)
{
    PFIELD Field = &Fields[FieldCount++];
    Field->Label = Label;
    Field->LineCount = 0;
    Field->Lines = NULL;
    return Field;
}

static VOID
AddLine(_Inout_ PFIELD Field, _In_ PCWSTR Format, ...)
{
    WCHAR Buffer[MAX_VALUE];
    PWSTR *Lines;
    va_list Args;
    SIZE_T Length;

    va_start(Args, Format);
    StringCchVPrintfW(Buffer, ARRAYSIZE(Buffer), Format, Args);
    va_end(Args);

    Lines = realloc(Field->Lines, (Field->LineCount + 1) * sizeof(PWSTR));
    if (Lines == NULL)
        return;
    Field->Lines = Lines;

    Length = wcslen(Buffer) + 1;
    Field->Lines[Field->LineCount] = malloc(Length * sizeof(WCHAR));
    if (Field->Lines[Field->LineCount] == NULL)
        return;
    StringCchCopyW(Field->Lines[Field->LineCount], Length, Buffer);
    Field->LineCount++;
}

static VOID
AddSimpleField(_In_ PCWSTR Label, _In_opt_ PCWSTR Value)
{
    PFIELD Field = NewField(Label);
    AddLine(Field, L"%s", (Value && *Value) ? Value : L"N/A");
}

/* ------------------------------------------------------------------------- */
/* Helpers                                                                   */

static BOOL
RegReadString(
    _In_ HKEY hRoot,
    _In_opt_ PCWSTR SubKey,
    _In_ PCWSTR ValueName,
    _Out_writes_(cchBuffer) PWSTR Buffer,
    _In_ DWORD cchBuffer)
{
    DWORD Type, Size = (cchBuffer - 1) * sizeof(WCHAR);
    HKEY hKey = hRoot;
    LONG Error;

    Buffer[0] = UNICODE_NULL;

    if (SubKey && RegOpenKeyExW(hRoot, SubKey, 0, KEY_QUERY_VALUE, &hKey) != ERROR_SUCCESS)
        return FALSE;

    Error = RegQueryValueExW(hKey, ValueName, NULL, &Type, (LPBYTE)Buffer, &Size);
    if (SubKey)
        RegCloseKey(hKey);

    if (Error != ERROR_SUCCESS || (Type != REG_SZ && Type != REG_EXPAND_SZ && Type != REG_MULTI_SZ))
    {
        Buffer[0] = UNICODE_NULL;
        return FALSE;
    }

    Buffer[min(Size / sizeof(WCHAR), cchBuffer - 1)] = UNICODE_NULL;
    return TRUE;
}

static BOOL
RegReadBinary(
    _In_ HKEY hRoot,
    _In_ PCWSTR SubKey,
    _In_ PCWSTR ValueName,
    _Out_writes_bytes_(cbData) PVOID Data,
    _In_ DWORD cbData,
    _In_ DWORD ExpectedType)
{
    DWORD Type, Size = cbData;
    HKEY hKey;
    LONG Error;

    if (RegOpenKeyExW(hRoot, SubKey, 0, KEY_QUERY_VALUE, &hKey) != ERROR_SUCCESS)
        return FALSE;

    Error = RegQueryValueExW(hKey, ValueName, NULL, &Type, Data, &Size);
    RegCloseKey(hKey);

    return (Error == ERROR_SUCCESS && Type == ExpectedType && Size == cbData);
}

/* "date, time" in the user's short date and long time format, from a UTC FILETIME */
static VOID
FormatFileTime(
    _In_ const FILETIME *UtcTime,
    _Out_writes_(cchBuffer) PWSTR Buffer,
    _In_ DWORD cchBuffer)
{
    SYSTEMTIME UtcSystemTime, SystemTime;
    int Length;

    /* With the daylight saving rule of that date, not of today */
    if (!FileTimeToSystemTime(UtcTime, &UtcSystemTime) ||
        !SystemTimeToTzSpecificLocalTime(NULL, &UtcSystemTime, &SystemTime))
    {
        StringCchCopyW(Buffer, cchBuffer, L"N/A");
        return;
    }

    Length = GetDateFormatW(LOCALE_USER_DEFAULT, DATE_SHORTDATE, &SystemTime, NULL, Buffer, cchBuffer);
    if (Length <= 0)
    {
        StringCchCopyW(Buffer, cchBuffer, L"N/A");
        return;
    }

    Length--; /* the terminator */
    StringCchCopyW(Buffer + Length, cchBuffer - Length, L", ");
    Length += 2;
    GetTimeFormatW(LOCALE_USER_DEFAULT, 0, &SystemTime, NULL, Buffer + Length, cchBuffer - Length);
}

/* "12,345 MB" with the user's digit grouping */
static VOID
FormatMegabytes(
    _In_ ULONGLONG Bytes,
    _Out_writes_(cchBuffer) PWSTR Buffer,
    _In_ DWORD cchBuffer)
{
    WCHAR Number[32], Grouping[16], Thousand[8], Decimal[8];
    NUMBERFMTW Format;
    int Length;

    StringCchPrintfW(Number, ARRAYSIZE(Number), L"%I64u", (Bytes + 512 * 1024) / (1024 * 1024));

    if (!GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_STHOUSAND, Thousand, ARRAYSIZE(Thousand)))
        StringCchCopyW(Thousand, ARRAYSIZE(Thousand), L",");
    if (!GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SDECIMAL, Decimal, ARRAYSIZE(Decimal)))
        StringCchCopyW(Decimal, ARRAYSIZE(Decimal), L".");
    if (!GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SGROUPING, Grouping, ARRAYSIZE(Grouping)))
        StringCchCopyW(Grouping, ARRAYSIZE(Grouping), L"3;0");

    Format.NumDigits = 0;
    Format.LeadingZero = 0;
    Format.Grouping = (Grouping[0] >= L'0' && Grouping[0] <= L'9') ? (Grouping[0] - L'0') : 3;
    Format.lpDecimalSep = Decimal;
    Format.lpThousandSep = Thousand;
    Format.NegativeOrder = 1;

    Length = GetNumberFormatW(LOCALE_USER_DEFAULT, 0, Number, &Format, Buffer, cchBuffer);
    if (Length <= 0)
        StringCchCopyW(Buffer, cchBuffer, Number);

    StringCchCatW(Buffer, cchBuffer, L" MB");
}

/* "en-us;English (United States)" */
static BOOL
FormatLocale(
    _In_ LCID Locale,
    _Out_writes_(cchBuffer) PWSTR Buffer,
    _In_ DWORD cchBuffer)
{
    WCHAR Name[LOCALE_NAME_MAX_LENGTH], Display[128], Key[16], Value[256];
    PWSTR p;

    if (GetLocaleInfoW(Locale, LOCALE_SNAME, Name, ARRAYSIZE(Name)) &&
        GetLocaleInfoW(Locale, LOCALE_SLANGUAGE, Display, ARRAYSIZE(Display)))
    {
        _wcslwr(Name);
        StringCchPrintfW(Buffer, cchBuffer, L"%s;%s", Name, Display);
        return TRUE;
    }

    /* The MIME database has "name;@resource" for each LCID */
    StringCchPrintfW(Key, ARRAYSIZE(Key), L"%04x", LANGIDFROMLCID(Locale));
    if (RegReadString(HKEY_CLASSES_ROOT, L"MIME\\Database\\Rfc1766", Key, Value, ARRAYSIZE(Value)))
    {
        p = wcschr(Value, L';');
        if (p != NULL)
            SHLoadIndirectString(p + 1, p + 1, ARRAYSIZE(Value) - (DWORD)(p + 1 - Value), NULL);
        StringCchCopyW(Buffer, cchBuffer, Value);
        return TRUE;
    }

    return FALSE;
}

static VOID
FormatIpAddress(
    _In_ const SOCKET_ADDRESS *Address,
    _Out_writes_(cchBuffer) PWSTR Buffer,
    _In_ DWORD cchBuffer)
{
    WCHAR Text[64];

    Text[0] = UNICODE_NULL;
    if (Address->lpSockaddr == NULL)
    {
        /* nothing */
    }
    else if (Address->lpSockaddr->sa_family == AF_INET)
    {
        RtlIpv4AddressToStringW(&((const SOCKADDR_IN *)Address->lpSockaddr)->sin_addr, Text);
    }
    else if (Address->lpSockaddr->sa_family == AF_INET6)
    {
        RtlIpv6AddressToStringW(&((const SOCKADDR_IN6 *)Address->lpSockaddr)->sin6_addr, Text);
    }

    StringCchCopyW(Buffer, cchBuffer, Text[0] ? Text : L"N/A");
}

/* ------------------------------------------------------------------------- */
/* Gathering                                                                 */

static VOID
GatherOperatingSystem(VOID)
{
    WCHAR Buffer[MAX_VALUE], Value[MAX_VALUE];
    RTL_OSVERSIONINFOEXW Version;
    PCWSTR Configuration;
    NETSETUP_JOIN_STATUS JoinStatus = NetSetupUnknownStatus;
    PWSTR JoinName = NULL;
    BOOL Joined;
    DWORD Size;
    DWORD InstallDate;
    ULONGLONG InstallTime;
    FILETIME FileTime;
    SYSTEM_TIMEOFDAY_INFORMATION TimeOfDay;
    const PCWSTR CurrentVersion = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";

    /* Host Name */
    Size = ARRAYSIZE(Buffer);
    if (!GetComputerNameW(Buffer, &Size))
        Buffer[0] = UNICODE_NULL;
    AddSimpleField(L"Host Name", Buffer);

    /* OS Name: what this installation calls itself */
    RegReadString(HKEY_LOCAL_MACHINE, CurrentVersion, L"ProductName", Buffer, ARRAYSIZE(Buffer));
    AddSimpleField(L"OS Name", Buffer);

    /* OS Version */
    ZeroMemory(&Version, sizeof(Version));
    Version.dwOSVersionInfoSize = sizeof(Version);
    RtlGetVersion((PRTL_OSVERSIONINFOW)&Version);
    StringCchPrintfW(Buffer, ARRAYSIZE(Buffer), L"%lu.%lu.%lu %s Build %lu",
                     Version.dwMajorVersion, Version.dwMinorVersion, Version.dwBuildNumber,
                     Version.szCSDVersion[0] ? Version.szCSDVersion : L"N/A",
                     Version.dwBuildNumber);
    AddSimpleField(L"OS Version", Buffer);

    /* OS Manufacturer */
    AddSimpleField(L"OS Manufacturer", OS_MANUFACTURER);

    /* OS Configuration: the product type and whether the machine is in a domain */
    if (NetGetJoinInformation(NULL, &JoinName, &JoinStatus) != NERR_Success)
        JoinStatus = NetSetupUnknownStatus;
    Joined = (JoinStatus == NetSetupDomainName);

    if (Version.wProductType == VER_NT_DOMAIN_CONTROLLER)
        Configuration = L"Primary Domain Controller";
    else if (Version.wProductType == VER_NT_SERVER)
        Configuration = Joined ? L"Member Server" : L"Standalone Server";
    else
        Configuration = Joined ? L"Member Workstation" : L"Standalone Workstation";
    AddSimpleField(L"OS Configuration", Configuration);

    /* OS Build Type */
    RegReadString(HKEY_LOCAL_MACHINE, CurrentVersion, L"CurrentType", Buffer, ARRAYSIZE(Buffer));
    AddSimpleField(L"OS Build Type", Buffer);

    /* Registered Owner and Organization, Product ID */
    RegReadString(HKEY_LOCAL_MACHINE, CurrentVersion, L"RegisteredOwner", Buffer, ARRAYSIZE(Buffer));
    AddSimpleField(L"Registered Owner", Buffer);
    RegReadString(HKEY_LOCAL_MACHINE, CurrentVersion, L"RegisteredOrganization", Buffer, ARRAYSIZE(Buffer));
    AddSimpleField(L"Registered Organization", Buffer);
    RegReadString(HKEY_LOCAL_MACHINE, CurrentVersion, L"ProductId", Buffer, ARRAYSIZE(Buffer));
    AddSimpleField(L"Product ID", Buffer);

    /* Original Install Date: InstallTime (FILETIME) or InstallDate (seconds since 1970) */
    Value[0] = UNICODE_NULL;
    if (RegReadBinary(HKEY_LOCAL_MACHINE, CurrentVersion, L"InstallTime",
                      &InstallTime, sizeof(InstallTime), REG_QWORD) && InstallTime != 0)
    {
        FileTime.dwLowDateTime = (DWORD)InstallTime;
        FileTime.dwHighDateTime = (DWORD)(InstallTime >> 32);
        FormatFileTime(&FileTime, Value, ARRAYSIZE(Value));
    }
    else if (RegReadBinary(HKEY_LOCAL_MACHINE, CurrentVersion, L"InstallDate",
                           &InstallDate, sizeof(InstallDate), REG_DWORD) && InstallDate != 0)
    {
        InstallTime = (ULONGLONG)InstallDate * 10000000ULL + 116444736000000000ULL;
        FileTime.dwLowDateTime = (DWORD)InstallTime;
        FileTime.dwHighDateTime = (DWORD)(InstallTime >> 32);
        FormatFileTime(&FileTime, Value, ARRAYSIZE(Value));
    }
    AddSimpleField(L"Original Install Date", Value);

    /* System Boot Time */
    Value[0] = UNICODE_NULL;
    if (NT_SUCCESS(NtQuerySystemInformation(SystemTimeOfDayInformation,
                                            &TimeOfDay, sizeof(TimeOfDay), NULL)))
    {
        FileTime.dwLowDateTime = TimeOfDay.BootTime.LowPart;
        FileTime.dwHighDateTime = TimeOfDay.BootTime.HighPart;
        FormatFileTime(&FileTime, Value, ARRAYSIZE(Value));
    }
    AddSimpleField(L"System Boot Time", Value);

    if (JoinName != NULL)
        NetApiBufferFree(JoinName);
}

static ULONG
CountProcessorPackages(_Out_writes_(MaxPackages) PULONG FirstProcessor, _In_ ULONG MaxPackages)
{
    PSYSTEM_LOGICAL_PROCESSOR_INFORMATION Info = NULL;
    DWORD Length = 0, i;
    ULONG Count = 0, Bit;

    if (!GetLogicalProcessorInformation(NULL, &Length) &&
        GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
        (Info = malloc(Length)) != NULL &&
        GetLogicalProcessorInformation(Info, &Length))
    {
        for (i = 0; i < Length / sizeof(*Info) && Count < MaxPackages; i++)
        {
            if (Info[i].Relationship != RelationProcessorPackage)
                continue;

            for (Bit = 0; Bit < sizeof(ULONG_PTR) * 8; Bit++)
            {
                if (Info[i].ProcessorMask & ((ULONG_PTR)1 << Bit))
                    break;
            }
            FirstProcessor[Count++] = Bit;
        }
    }

    free(Info);
    return Count;
}

static VOID
GatherHardware(VOID)
{
    WCHAR Buffer[MAX_VALUE], Key[96], Identifier[256], Vendor[64];
    WCHAR SystemDirectory[MAX_PATH];
    SYSTEM_INFO SystemInfo;
    PVOID SMBios;
    PCHAR DmiStrings[ID_STRINGS_MAX] = { 0 };
    PFIELD Field;
    ULONG Packages[64], PackageCount, i;
    DWORD Mhz;
    SIZE_T Length;
    PCWSTR SystemType;

    SMBios = LoadSMBiosData(DmiStrings);

    /* System Manufacturer and Model */
    Buffer[0] = UNICODE_NULL;
    if (SMBios)
        GetSMBiosStringW(DmiStrings[SYS_VENDOR], Buffer, ARRAYSIZE(Buffer), TRUE);
    if (!Buffer[0])
        RegReadString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS",
                      L"SystemManufacturer", Buffer, ARRAYSIZE(Buffer));
    AddSimpleField(L"System Manufacturer", Buffer);

    Buffer[0] = UNICODE_NULL;
    if (SMBios)
        GetSMBiosStringW(DmiStrings[SYS_PRODUCT], Buffer, ARRAYSIZE(Buffer), TRUE);
    if (!Buffer[0])
        RegReadString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS",
                      L"SystemProductName", Buffer, ARRAYSIZE(Buffer));
    AddSimpleField(L"System Model", Buffer);

    /* System Type */
    GetNativeSystemInfo(&SystemInfo);
    switch (SystemInfo.wProcessorArchitecture)
    {
        case PROCESSOR_ARCHITECTURE_INTEL: SystemType = L"X86-based PC"; break;
        case PROCESSOR_ARCHITECTURE_AMD64: SystemType = L"x64-based PC"; break;
        case PROCESSOR_ARCHITECTURE_ARM:   SystemType = L"ARM-based PC"; break;
        case PROCESSOR_ARCHITECTURE_ARM64: SystemType = L"ARM64-based PC"; break;
        case PROCESSOR_ARCHITECTURE_IA64:  SystemType = L"Itanium-based PC"; break;
        default:                           SystemType = L"Unknown"; break;
    }
    AddSimpleField(L"System Type", SystemType);

    /* Processor(s): one line per physical package, as Windows counts them */
    PackageCount = CountProcessorPackages(Packages, ARRAYSIZE(Packages));
    if (PackageCount == 0)
    {
        PackageCount = min(SystemInfo.dwNumberOfProcessors, ARRAYSIZE(Packages));
        for (i = 0; i < PackageCount; i++)
            Packages[i] = i;
    }

    Field = NewField(L"Processor(s)");
    AddLine(Field, L"%lu Processor(s) Installed.", PackageCount);
    for (i = 0; i < PackageCount; i++)
    {
        StringCchPrintfW(Key, ARRAYSIZE(Key), L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\%lu", Packages[i]);
        RegReadString(HKEY_LOCAL_MACHINE, Key, L"Identifier", Identifier, ARRAYSIZE(Identifier));
        RegReadString(HKEY_LOCAL_MACHINE, Key, L"VendorIdentifier", Vendor, ARRAYSIZE(Vendor));
        if (RegReadBinary(HKEY_LOCAL_MACHINE, Key, L"~MHz", &Mhz, sizeof(Mhz), REG_DWORD) && Mhz != 0)
            AddLine(Field, L"[%02lu]: %s %s ~%lu Mhz", i + 1, Identifier, Vendor, Mhz);
        else
            AddLine(Field, L"[%02lu]: %s %s", i + 1, Identifier, Vendor);
    }

    /* BIOS Version: "vendor version, date" */
    Buffer[0] = UNICODE_NULL;
    if (SMBios)
    {
        WCHAR Date[64];
        SYSTEMTIME BiosDate;

        Length = GetSMBiosStringW(DmiStrings[BIOS_VENDOR], Buffer, ARRAYSIZE(Buffer), TRUE);
        if (Length && Length + 1 < ARRAYSIZE(Buffer))
        {
            Buffer[Length++] = L' ';
            Buffer[Length] = UNICODE_NULL;
        }
        GetSMBiosStringW(DmiStrings[BIOS_VERSION], Buffer + Length, ARRAYSIZE(Buffer) - (DWORD)Length, TRUE);

        /* SMBIOS dates are mm/dd/yyyy (or mm/dd/yy) */
        Date[0] = UNICODE_NULL;
        GetSMBiosStringW(DmiStrings[BIOS_DATE], Date, ARRAYSIZE(Date), TRUE);
        if (Date[0])
        {
            unsigned Month = 0, Day = 0, Year = 0;
            WCHAR Formatted[64];

            ZeroMemory(&BiosDate, sizeof(BiosDate));
            if (swscanf(Date, L"%u/%u/%u", &Month, &Day, &Year) == 3 &&
                Month >= 1 && Month <= 12 && Day >= 1 && Day <= 31)
            {
                if (Year < 100)
                    Year += (Year < 80) ? 2000 : 1900;
                BiosDate.wYear = (WORD)Year;
                BiosDate.wMonth = (WORD)Month;
                BiosDate.wDay = (WORD)Day;
                if (GetDateFormatW(LOCALE_USER_DEFAULT, DATE_SHORTDATE, &BiosDate, NULL,
                                   Formatted, ARRAYSIZE(Formatted)) > 0)
                {
                    StringCchCopyW(Date, ARRAYSIZE(Date), Formatted);
                }
            }
            StringCchCatW(Buffer, ARRAYSIZE(Buffer), L", ");
            StringCchCatW(Buffer, ARRAYSIZE(Buffer), Date);
        }
    }
    if (!Buffer[0])
    {
        RegReadString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System",
                      L"SystemBiosVersion", Buffer, ARRAYSIZE(Buffer));
    }
    AddSimpleField(L"BIOS Version", Buffer);

    FreeSMBiosData(SMBios);

    /* Windows Directory, System Directory, Boot Device */
    if (!GetWindowsDirectoryW(Buffer, ARRAYSIZE(Buffer)))
        Buffer[0] = UNICODE_NULL;
    AddSimpleField(L"Windows Directory", Buffer);

    if (!GetSystemDirectoryW(SystemDirectory, ARRAYSIZE(SystemDirectory)))
        SystemDirectory[0] = UNICODE_NULL;
    AddSimpleField(L"System Directory", SystemDirectory);

    RegReadString(HKEY_LOCAL_MACHINE, L"SYSTEM\\Setup", L"SystemPartition", Buffer, ARRAYSIZE(Buffer));
    AddSimpleField(L"Boot Device", Buffer);
}

static VOID
GatherLocaleAndMemory(VOID)
{
    WCHAR Buffer[MAX_VALUE], Layout[32], KeyName[MAX_PATH];
    DYNAMIC_TIME_ZONE_INFORMATION DynamicZone;
    TIME_ZONE_INFORMATION Zone;
    MEMORYSTATUSEX Memory;
    PSYSTEM_PAGEFILE_INFORMATION PageFiles = NULL, PageFile;
    ULONG Size = 0x1000;
    NTSTATUS Status;
    PFIELD Field;
    HKEY hKey;
    DWORD Index, cchName;

    /* System Locale */
    if (!FormatLocale(GetSystemDefaultLCID(), Buffer, ARRAYSIZE(Buffer)))
        Buffer[0] = UNICODE_NULL;
    AddSimpleField(L"System Locale", Buffer);

    /* Input Locale: the first preloaded keyboard layout */
    Buffer[0] = UNICODE_NULL;
    if (RegReadString(HKEY_CURRENT_USER, L"Keyboard Layout\\Preload", L"1", Layout, ARRAYSIZE(Layout)) &&
        wcslen(Layout) == 8)
    {
        LCID Lcid = (LCID)(wcstoul(Layout, NULL, 16) & 0xFFFF);
        FormatLocale(Lcid, Buffer, ARRAYSIZE(Buffer));
    }
    else
    {
        FormatLocale(GetUserDefaultLCID(), Buffer, ARRAYSIZE(Buffer));
    }
    AddSimpleField(L"Input Locale", Buffer);

    /* Time Zone: the Display name of the current zone's key */
    Buffer[0] = UNICODE_NULL;
    ZeroMemory(&DynamicZone, sizeof(DynamicZone));
    if (GetDynamicTimeZoneInformation(&DynamicZone) != TIME_ZONE_ID_INVALID &&
        DynamicZone.TimeZoneKeyName[0])
    {
        StringCchPrintfW(KeyName, ARRAYSIZE(KeyName),
                         L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\%s",
                         DynamicZone.TimeZoneKeyName);
        RegReadString(HKEY_LOCAL_MACHINE, KeyName, L"Display", Buffer, ARRAYSIZE(Buffer));
    }
    if (!Buffer[0] &&
        GetTimeZoneInformation(&Zone) != TIME_ZONE_ID_INVALID &&
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones",
                      0, KEY_READ, &hKey) == ERROR_SUCCESS)
    {
        WCHAR Std[128];

        for (Index = 0; ; Index++)
        {
            cchName = ARRAYSIZE(KeyName);
            if (RegEnumKeyExW(hKey, Index, KeyName, &cchName, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;
            if (RegReadString(hKey, KeyName, L"Std", Std, ARRAYSIZE(Std)) &&
                wcscmp(Std, Zone.StandardName) == 0)
            {
                RegReadString(hKey, KeyName, L"Display", Buffer, ARRAYSIZE(Buffer));
                break;
            }
        }
        RegCloseKey(hKey);
    }
    AddSimpleField(L"Time Zone", Buffer);

    /* Memory: physical, and the commit limit as "virtual memory" */
    Memory.dwLength = sizeof(Memory);
    if (!GlobalMemoryStatusEx(&Memory))
        ZeroMemory(&Memory, sizeof(Memory));

    FormatMegabytes(Memory.ullTotalPhys, Buffer, ARRAYSIZE(Buffer));
    AddSimpleField(L"Total Physical Memory", Buffer);
    FormatMegabytes(Memory.ullAvailPhys, Buffer, ARRAYSIZE(Buffer));
    AddSimpleField(L"Available Physical Memory", Buffer);
    FormatMegabytes(Memory.ullTotalPageFile, Buffer, ARRAYSIZE(Buffer));
    AddSimpleField(L"Virtual Memory: Max Size", Buffer);
    FormatMegabytes(Memory.ullAvailPageFile, Buffer, ARRAYSIZE(Buffer));
    AddSimpleField(L"Virtual Memory: Available", Buffer);
    FormatMegabytes(Memory.ullTotalPageFile - Memory.ullAvailPageFile, Buffer, ARRAYSIZE(Buffer));
    AddSimpleField(L"Virtual Memory: In Use", Buffer);

    /* Page File Location(s): the page files that are in use */
    Field = NewField(L"Page File Location(s)");
    for (;;)
    {
        PageFiles = malloc(Size);
        if (PageFiles == NULL)
            break;
        Status = NtQuerySystemInformation(SystemPageFileInformation, PageFiles, Size, NULL);
        if (Status != STATUS_INFO_LENGTH_MISMATCH || Size >= 0x100000)
            break;
        free(PageFiles);
        PageFiles = NULL;
        Size *= 2;
    }
    if (PageFiles != NULL && NT_SUCCESS(Status))
    {
        PageFile = PageFiles;
        while (PageFile->TotalSize != 0 || PageFile->PageFileName.Length != 0)
        {
            PCWSTR Name = PageFile->PageFileName.Buffer;
            USHORT Chars = PageFile->PageFileName.Length / sizeof(WCHAR);

            if (Name && Chars >= 4 && wcsncmp(Name, L"\\??\\", 4) == 0)
            {
                Name += 4;
                Chars -= 4;
            }
            if (Name && Chars)
                AddLine(Field, L"%.*s", (int)Chars, Name);

            if (PageFile->NextEntryOffset == 0)
                break;
            PageFile = (PSYSTEM_PAGEFILE_INFORMATION)((PUCHAR)PageFile + PageFile->NextEntryOffset);
        }
    }
    free(PageFiles);
    if (Field->LineCount == 0)
        AddLine(Field, L"N/A");
}

static VOID
GatherNetworkIdentity(VOID)
{
    WCHAR Buffer[MAX_VALUE];
    NETSETUP_JOIN_STATUS JoinStatus;
    PWSTR JoinName = NULL;
    HKEY hKey;
    DWORD Index, cchName;
    PFIELD Field;
    ULONG Count = 0;

    /* Domain: the domain or workgroup the machine is in */
    Buffer[0] = UNICODE_NULL;
    if (NetGetJoinInformation(NULL, &JoinName, &JoinStatus) == NERR_Success)
    {
        if (JoinStatus == NetSetupWorkgroupName || JoinStatus == NetSetupDomainName)
            StringCchCopyW(Buffer, ARRAYSIZE(Buffer), JoinName);
        NetApiBufferFree(JoinName);
    }
    AddSimpleField(L"Domain", Buffer);

    /* Logon Server */
    if (!GetEnvironmentVariableW(L"LOGONSERVER", Buffer, ARRAYSIZE(Buffer)))
        Buffer[0] = UNICODE_NULL;
    AddSimpleField(L"Logon Server", Buffer);

    /* Hotfix(s): the updates registered under CurrentVersion\Hotfix */
    Field = NewField(L"Hotfix(s)");
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Hotfix",
                      0, KEY_ENUMERATE_SUB_KEYS, &hKey) == ERROR_SUCCESS)
    {
        for (Index = 0; ; Index++)
        {
            cchName = ARRAYSIZE(Buffer);
            if (RegEnumKeyExW(hKey, Index, Buffer, &cchName, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;
            Count++;
        }
        if (Count != 0)
        {
            AddLine(Field, L"%lu Hotfix(s) Installed.", Count);
            for (Index = 0; Index < Count; Index++)
            {
                cchName = ARRAYSIZE(Buffer);
                if (RegEnumKeyExW(hKey, Index, Buffer, &cchName, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                    break;
                AddLine(Field, L"[%02lu]: %s", Index + 1, Buffer);
            }
        }
        RegCloseKey(hKey);
    }
    if (Field->LineCount == 0)
        AddLine(Field, L"N/A");
}

static VOID
GatherNetworkCards(VOID)
{
    PIP_ADAPTER_ADDRESSES Adapters = NULL, Adapter;
    PIP_ADAPTER_INFO AdapterInfos = NULL, AdapterInfo;
    PIP_ADAPTER_UNICAST_ADDRESS Unicast;
    ULONG Size = 16 * 1024, InfoSize = 16 * 1024, Count = 0, Number, AddressNumber, Pass;
    DWORD Result;
    WCHAR Address[64];
    PFIELD Field;

    for (;;)
    {
        Adapters = malloc(Size);
        if (Adapters == NULL)
            break;
        Result = GetAdaptersAddresses(AF_UNSPEC,
                                      GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                      NULL, Adapters, &Size);
        if (Result != ERROR_BUFFER_OVERFLOW)
            break;
        free(Adapters);
        Adapters = NULL;
    }
    if (Adapters != NULL && Result != ERROR_SUCCESS)
    {
        free(Adapters);
        Adapters = NULL;
    }

    /* The DHCP state and server come from the IPv4 adapter list */
    for (;;)
    {
        AdapterInfos = malloc(InfoSize);
        if (AdapterInfos == NULL)
            break;
        Result = GetAdaptersInfo(AdapterInfos, &InfoSize);
        if (Result != ERROR_BUFFER_OVERFLOW)
            break;
        free(AdapterInfos);
        AdapterInfos = NULL;
    }
    if (AdapterInfos != NULL && Result != ERROR_SUCCESS)
    {
        free(AdapterInfos);
        AdapterInfos = NULL;
    }

    for (Adapter = Adapters; Adapter; Adapter = Adapter->Next)
    {
        if (Adapter->IfType != IF_TYPE_SOFTWARE_LOOPBACK && Adapter->IfType != IF_TYPE_TUNNEL)
            Count++;
    }

    Field = NewField(L"Network Card(s)");
    if (Count == 0)
    {
        AddLine(Field, L"N/A");
        goto done;
    }

    AddLine(Field, L"%lu NIC(s) Installed.", Count);

    Number = 0;
    for (Adapter = Adapters; Adapter; Adapter = Adapter->Next)
    {
        BOOL DhcpEnabled = !!(Adapter->Flags & IP_ADAPTER_DHCP_ENABLED);
        PCSTR DhcpServer = NULL;
        WCHAR Description[256];
        PWSTR Hash;

        if (Adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK || Adapter->IfType == IF_TYPE_TUNNEL)
            continue;

        for (AdapterInfo = AdapterInfos; AdapterInfo; AdapterInfo = AdapterInfo->Next)
        {
            if (Adapter->AdapterName && strcmp(AdapterInfo->AdapterName, Adapter->AdapterName) == 0)
            {
                DhcpEnabled = !!AdapterInfo->DhcpEnabled;
                DhcpServer = AdapterInfo->DhcpServer.IpAddress.String;
                break;
            }
        }

        /* The product name: "Intel(R) PRO/1000 MT Network Connection", without the " #2" of a second card */
        StringCchCopyW(Description, ARRAYSIZE(Description), Adapter->Description ? Adapter->Description : L"");
        Hash = wcsrchr(Description, L'#');
        if (Hash && Hash > Description && Hash[-1] == L' ' && Hash[1] && wcsspn(Hash + 1, L"0123456789") == wcslen(Hash + 1))
            Hash[-1] = UNICODE_NULL;
        AddLine(Field, L"[%02lu]: %s", ++Number, Description);
        AddLine(Field, L"      Connection Name: %s", Adapter->FriendlyName ? Adapter->FriendlyName : L"");

        if (Adapter->OperStatus == IfOperStatusDown || Adapter->OperStatus == IfOperStatusNotPresent ||
            Adapter->OperStatus == IfOperStatusLowerLayerDown)
        {
            AddLine(Field, L"      Status:          Media disconnected");
            continue;
        }

        AddLine(Field, L"      DHCP Enabled:    %s", DhcpEnabled ? L"Yes" : L"No");
        if (DhcpEnabled)
        {
            if (DhcpServer && DhcpServer[0] && strcmp(DhcpServer, "0.0.0.0") != 0)
                AddLine(Field, L"      DHCP Server:     %S", DhcpServer);
            else
                AddLine(Field, L"      DHCP Server:     N/A");
        }

        /* IPv4 addresses first, then IPv6, as Windows lists them */
        AddLine(Field, L"      IP address(es)");
        AddressNumber = 0;
        for (Pass = 0; Pass < 2; Pass++)
        {
            for (Unicast = Adapter->FirstUnicastAddress; Unicast; Unicast = Unicast->Next)
            {
                USHORT Family = Unicast->Address.lpSockaddr ? Unicast->Address.lpSockaddr->sa_family : 0;

                if ((Pass == 0 && Family != AF_INET) || (Pass == 1 && Family != AF_INET6))
                    continue;

                FormatIpAddress(&Unicast->Address, Address, ARRAYSIZE(Address));
                AddLine(Field, L"      [%02lu]: %s", ++AddressNumber, Address);
            }
        }
    }

done:
    free(Adapters);
    free(AdapterInfos);
}

static VOID
GatherSecurityAndHypervisor(VOID)
{
    PFIELD Field;

    /* LiberNT has no virtualization-based security */
    Field = NewField(L"Virtualization-based security");
    AddLine(Field, L"Status: Not enabled");

    Field = NewField(L"Hyper-V Requirements");
#if defined(_M_IX86) || defined(_M_AMD64)
    {
        int Regs[4];
        BOOL VmMonitor = FALSE;

        __cpuid(Regs, 1);
        if (Regs[2] & (1 << 31))
        {
            AddLine(Field, L"A hypervisor has been detected. Features required for Hyper-V will not be displayed.");
            return;
        }

        /* VMX (Intel) or SVM (AMD) */
        if (Regs[2] & (1 << 5))
        {
            VmMonitor = TRUE;
        }
        else
        {
            __cpuid(Regs, 0x80000000);
            if ((unsigned)Regs[0] >= 0x80000001)
            {
                __cpuid(Regs, 0x80000001);
                VmMonitor = !!(Regs[2] & (1 << 2));
            }
        }

        AddLine(Field, L"VM Monitor Mode Extensions: %s", VmMonitor ? L"Yes" : L"No");
    }
#endif
    AddLine(Field, L"Virtualization Enabled In Firmware: %s",
            IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED) ? L"Yes" : L"No");
    AddLine(Field, L"Second Level Address Translation: %s",
            IsProcessorFeaturePresent(PF_SECOND_LEVEL_ADDRESS_TRANSLATION) ? L"Yes" : L"No");
    AddLine(Field, L"Data Execution Prevention Available: %s",
            IsProcessorFeaturePresent(PF_NX_ENABLED) ? L"Yes" : L"No");
}

/* ------------------------------------------------------------------------- */
/* Output                                                                    */

static VOID
PrintList(VOID)
{
    WCHAR Label[128];
    ULONG i, j;

    ConPuts(StdOut, L"\n");
    for (i = 0; i < FieldCount; i++)
    {
        StringCchPrintfW(Label, ARRAYSIZE(Label), L"%s:", Fields[i].Label);
        for (j = 0; j < Fields[i].LineCount; j++)
        {
            if (j == 0)
            {
                if (wcslen(Label) < LIST_LABEL_WIDTH)
                    ConPrintf(StdOut, L"%-*s%s\n", LIST_LABEL_WIDTH, Label, Fields[i].Lines[j]);
                else
                    ConPrintf(StdOut, L"%s %s\n", Label, Fields[i].Lines[j]);
            }
            else
            {
                ConPrintf(StdOut, L"%*s%s\n", LIST_LABEL_WIDTH, L"", Fields[i].Lines[j]);
            }
        }
    }
}

/* The value of a field on one line: its lines joined with commas */
static SIZE_T
JoinedLength(_In_ const FIELD *Field)
{
    SIZE_T Length = 0;
    ULONG j;

    for (j = 0; j < Field->LineCount; j++)
        Length += wcslen(Field->Lines[j]) + (j ? 1 : 0);
    return Length;
}

static VOID
PrintJoined(_In_ const FIELD *Field, _In_ BOOL Quoted)
{
    ULONG j;

    if (Quoted)
        ConPuts(StdOut, L"\"");
    for (j = 0; j < Field->LineCount; j++)
    {
        if (j)
            ConPuts(StdOut, L",");
        ConPuts(StdOut, Field->Lines[j]);
    }
    if (Quoted)
        ConPuts(StdOut, L"\"");
}

static VOID
PrintCsv(_In_ BOOL NoHeader)
{
    ULONG i;

    if (!NoHeader)
    {
        for (i = 0; i < FieldCount; i++)
            ConPrintf(StdOut, L"%s\"%s\"", i ? L"," : L"", Fields[i].Label);
        ConPuts(StdOut, L"\n");
    }

    for (i = 0; i < FieldCount; i++)
    {
        if (i)
            ConPuts(StdOut, L",");
        PrintJoined(&Fields[i], TRUE);
    }
    ConPuts(StdOut, L"\n");
}

static VOID
PrintTable(_In_ BOOL NoHeader)
{
    SIZE_T Widths[ARRAYSIZE(Fields)], Length, k;
    ULONG i;

    for (i = 0; i < FieldCount; i++)
    {
        Widths[i] = max(wcslen(Fields[i].Label), JoinedLength(&Fields[i])) + 1;
    }

    ConPuts(StdOut, L"\n");
    if (!NoHeader)
    {
        for (i = 0; i < FieldCount; i++)
            ConPrintf(StdOut, L"%-*s", (int)Widths[i], Fields[i].Label);
        ConPuts(StdOut, L"\n");
        for (i = 0; i < FieldCount; i++)
        {
            for (k = 0; k + 1 < Widths[i]; k++)
                ConPuts(StdOut, L"=");
            ConPuts(StdOut, L" ");
        }
        ConPuts(StdOut, L"\n");
    }

    for (i = 0; i < FieldCount; i++)
    {
        PrintJoined(&Fields[i], FALSE);
        Length = JoinedLength(&Fields[i]);
        for (k = Length; k < Widths[i]; k++)
            ConPuts(StdOut, L" ");
    }
    ConPuts(StdOut, L"\n");
}

/* ------------------------------------------------------------------------- */

static int
InvalidArgument(_In_ PCWSTR Argument)
{
    ConResPrintf(StdErr, IDS_ERROR_INVALID_ARGUMENT, Argument);
    return 1;
}

static BOOL
IsLocalSystem(_In_ PCWSTR System)
{
    WCHAR Name[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD Size = ARRAYSIZE(Name);

    while (*System == L'\\')
        System++;

    if (!_wcsicmp(System, L".") || !_wcsicmp(System, L"localhost") ||
        !_wcsicmp(System, L"127.0.0.1") || !_wcsicmp(System, L"::1"))
        return TRUE;

    return GetComputerNameW(Name, &Size) && !_wcsicmp(System, Name);
}

int wmain(int argc, wchar_t *argv[])
{
    OUTPUT_FORMAT Format = FormatList;
    BOOL NoHeader = FALSE;
    int i;

    ConInitStdStreams();

    for (i = 1; i < argc; i++)
    {
        PCWSTR Arg = argv[i];

        if (Arg[0] != L'/' && Arg[0] != L'-')
            return InvalidArgument(Arg);

        if (!_wcsicmp(Arg + 1, L"?"))
        {
            ConResPuts(StdOut, IDS_USAGE);
            return 0;
        }
        else if (!_wcsicmp(Arg + 1, L"FO"))
        {
            if (++i >= argc)
            {
                ConResPrintf(StdErr, IDS_ERROR_MISSING_VALUE, Arg);
                return 1;
            }
            if (!_wcsicmp(argv[i], L"LIST"))
                Format = FormatList;
            else if (!_wcsicmp(argv[i], L"TABLE"))
                Format = FormatTable;
            else if (!_wcsicmp(argv[i], L"CSV"))
                Format = FormatCsv;
            else
            {
                ConResPrintf(StdErr, IDS_ERROR_INVALID_VALUE, argv[i], Arg);
                return 1;
            }
        }
        else if (!_wcsicmp(Arg + 1, L"NH"))
        {
            NoHeader = TRUE;
        }
        else if (!_wcsicmp(Arg + 1, L"S"))
        {
            if (++i >= argc)
            {
                ConResPrintf(StdErr, IDS_ERROR_MISSING_VALUE, Arg);
                return 1;
            }
            if (!IsLocalSystem(argv[i]))
            {
                ConResPuts(StdErr, IDS_ERROR_REMOTE);
                return 1;
            }
        }
        else if (!_wcsicmp(Arg + 1, L"U") || !_wcsicmp(Arg + 1, L"P"))
        {
            /* Credentials only apply to a remote system */
            if (!_wcsicmp(Arg + 1, L"U") && ++i >= argc)
            {
                ConResPrintf(StdErr, IDS_ERROR_MISSING_VALUE, Arg);
                return 1;
            }
            if (!_wcsicmp(Arg + 1, L"P") && i + 1 < argc && argv[i + 1][0] != L'/')
                i++;
            ConResPuts(StdErr, IDS_WARNING_LOCAL_CREDENTIALS);
        }
        else
        {
            return InvalidArgument(Arg);
        }
    }

    if (NoHeader && Format == FormatList)
    {
        ConResPuts(StdErr, IDS_ERROR_NH_LIST);
        return 1;
    }

    GatherOperatingSystem();
    GatherHardware();
    GatherLocaleAndMemory();
    GatherNetworkIdentity();
    GatherNetworkCards();
    GatherSecurityAndHypervisor();

    switch (Format)
    {
        case FormatList:  PrintList(); break;
        case FormatTable: PrintTable(NoHeader); break;
        case FormatCsv:   PrintCsv(NoHeader); break;
    }

    return 0;
}

/* EOF */
