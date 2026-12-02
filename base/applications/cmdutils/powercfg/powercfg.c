/*
 * PROJECT:     LiberNT Power Configuration command line tool
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     powercfg: lists, selects and changes the power schemes
 * COPYRIGHT:   Copyright 2026 LiberNT Project
 *
 * The schemes, their settings and the active scheme are kept by powrprof
 * (PowerGetActiveScheme, PowerSetActiveScheme, Power*ValueIndex); this tool
 * is the command line over them, with the Windows syntax and output format:
 *   /list, /getactivescheme, /setactive, /change, /query,
 *   /setacvalueindex, /setdcvalueindex
 * Without it, "powercfg" in PowerShell resolved to powercfg.cpl and opened
 * the Control Panel applet, which waited for a user who was not there.
 */

#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#include <windef.h>
#include <winbase.h>
#include <winreg.h>
#include <powrprof.h>
#include <strsafe.h>

#include <conutils.h>

static const GUID SchemeMin = { 0x8C5E7FDA, 0xE8BF, 0x4A96, { 0x9A, 0x85, 0xA6, 0xE2, 0x3A, 0x8C, 0x63, 0x5C } };
static const GUID SchemeMax = { 0xA1841308, 0x3541, 0x4FAB, { 0xBC, 0x81, 0xF7, 0x15, 0x56, 0xF2, 0x0B, 0x4A } };
static const GUID SchemeBalanced = { 0x381B4222, 0xF694, 0x41F0, { 0x96, 0x85, 0xFF, 0x5B, 0xB2, 0x60, 0xDF, 0x2E } };

static const GUID SubVideo = { 0x7516B95F, 0xF776, 0x4464, { 0x8C, 0x53, 0x06, 0x16, 0x7F, 0x40, 0xCC, 0x99 } };
static const GUID SubSleep = { 0x238C9FA8, 0x0AAD, 0x41ED, { 0x83, 0xF4, 0x97, 0xBE, 0x24, 0x2C, 0x8F, 0x20 } };
static const GUID SubDisk = { 0x0012EE47, 0x9041, 0x4B5D, { 0x9B, 0x77, 0x53, 0x5F, 0xBA, 0x8B, 0x14, 0x42 } };
static const GUID SubProcessor = { 0x54533251, 0x82BE, 0x4824, { 0x96, 0xC1, 0x47, 0xB6, 0x0B, 0x74, 0x0D, 0x00 } };

static const GUID VideoIdle = { 0x3C0BC021, 0xC8A8, 0x4E07, { 0xA9, 0x73, 0x6B, 0x14, 0xCB, 0xCB, 0x2B, 0x7E } };
static const GUID StandbyIdle = { 0x29F6C1DB, 0x86DA, 0x48C5, { 0x9F, 0xDB, 0xF2, 0xB6, 0x7B, 0x1F, 0x44, 0xDA } };
static const GUID HibernateIdle = { 0x9D7815A6, 0x7EE4, 0x497E, { 0x88, 0x88, 0x51, 0x5A, 0x05, 0xF0, 0x23, 0x64 } };
static const GUID DiskIdle = { 0x6738E2C4, 0xE8A5, 0x4A42, { 0xB1, 0x6A, 0xE0, 0x40, 0xE7, 0x69, 0x75, 0x6E } };
static const GUID ProcThrottleMin = { 0x893DEE8E, 0x2BEF, 0x41E0, { 0x89, 0xC6, 0xB5, 0x5D, 0x09, 0x29, 0x96, 0x4C } };
static const GUID ProcThrottleMax = { 0xBC5038F7, 0x23E0, 0x4960, { 0x96, 0xDA, 0x33, 0xAB, 0xAF, 0x59, 0x35, 0xEC } };

typedef struct _ALIAS
{
    const GUID *Guid;
    PCWSTR Alias;
    PCWSTR Name;
} ALIAS;

static const ALIAS Schemes[] =
{
    { &SchemeMin, L"SCHEME_MIN", L"High performance" },
    { &SchemeMax, L"SCHEME_MAX", L"Power saver" },
    { &SchemeBalanced, L"SCHEME_BALANCED", L"Balanced" },
};

static const ALIAS Subgroups[] =
{
    { &SubDisk, L"SUB_DISK", L"Hard disk" },
    { &SubSleep, L"SUB_SLEEP", L"Sleep" },
    { &SubProcessor, L"SUB_PROCESSOR", L"Processor power management" },
    { &SubVideo, L"SUB_VIDEO", L"Display" },
};

typedef struct _SETTING
{
    const GUID *Subgroup;
    const GUID *Guid;
    PCWSTR Alias;
    PCWSTR Name;
    DWORD Maximum;
    PCWSTR Units;
} SETTING;

static const SETTING Settings[] =
{
    { &SubDisk, &DiskIdle, L"DISKIDLE", L"Turn off hard disk after", 0xFFFFFFFF, L"Seconds" },
    { &SubSleep, &StandbyIdle, L"STANDBYIDLE", L"Sleep after", 0xFFFFFFFF, L"Seconds" },
    { &SubSleep, &HibernateIdle, L"HIBERNATEIDLE", L"Hibernate after", 0xFFFFFFFF, L"Seconds" },
    { &SubProcessor, &ProcThrottleMin, L"PROCTHROTTLEMIN", L"Minimum processor state", 100, L"%" },
    { &SubProcessor, &ProcThrottleMax, L"PROCTHROTTLEMAX", L"Maximum processor state", 100, L"%" },
    { &SubVideo, &VideoIdle, L"VIDEOIDLE", L"Turn off display after", 0xFFFFFFFF, L"Seconds" },
};

/* /change names: the subgroup and setting each one writes, and AC or DC */
typedef struct _CHANGE
{
    PCWSTR Name;
    const GUID *Subgroup;
    const GUID *Setting;
    BOOL Ac;
} CHANGE;

static const CHANGE Changes[] =
{
    { L"monitor-timeout-ac", &SubVideo, &VideoIdle, TRUE },
    { L"monitor-timeout-dc", &SubVideo, &VideoIdle, FALSE },
    { L"disk-timeout-ac", &SubDisk, &DiskIdle, TRUE },
    { L"disk-timeout-dc", &SubDisk, &DiskIdle, FALSE },
    { L"standby-timeout-ac", &SubSleep, &StandbyIdle, TRUE },
    { L"standby-timeout-dc", &SubSleep, &StandbyIdle, FALSE },
    { L"hibernate-timeout-ac", &SubSleep, &HibernateIdle, TRUE },
    { L"hibernate-timeout-dc", &SubSleep, &HibernateIdle, FALSE },
};

static void
FormatGuid(_Out_writes_(37) PWSTR Buffer, _In_ const GUID *Guid)
{
    StringCchPrintfW(Buffer, 37, L"%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                     Guid->Data1, Guid->Data2, Guid->Data3,
                     Guid->Data4[0], Guid->Data4[1], Guid->Data4[2], Guid->Data4[3],
                     Guid->Data4[4], Guid->Data4[5], Guid->Data4[6], Guid->Data4[7]);
}

static int
HexDigit(WCHAR Char)
{
    if (Char >= L'0' && Char <= L'9')
        return Char - L'0';
    if (Char >= L'a' && Char <= L'f')
        return Char - L'a' + 10;
    if (Char >= L'A' && Char <= L'F')
        return Char - L'A' + 10;
    return -1;
}

/* xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx, with or without braces */
static BOOL
ParseGuid(_In_ PCWSTR Text, _Out_ GUID *Guid)
{
    BYTE Bytes[16];
    SIZE_T Length = wcslen(Text);
    UINT i, Byte = 0;

    if (Length == 38 && Text[0] == L'{' && Text[37] == L'}')
    {
        Text++;
        Length = 36;
    }
    if (Length != 36)
        return FALSE;
    for (i = 0; i < 36;)
    {
        int High, Low;

        if (i == 8 || i == 13 || i == 18 || i == 23)
        {
            if (Text[i] != L'-')
                return FALSE;
            i++;
            continue;
        }
        High = HexDigit(Text[i]);
        Low = HexDigit(Text[i + 1]);
        if (High < 0 || Low < 0)
            return FALSE;
        Bytes[Byte++] = (BYTE)((High << 4) | Low);
        i += 2;
    }
    Guid->Data1 = ((DWORD)Bytes[0] << 24) | ((DWORD)Bytes[1] << 16) | ((DWORD)Bytes[2] << 8) | Bytes[3];
    Guid->Data2 = (WORD)((Bytes[4] << 8) | Bytes[5]);
    Guid->Data3 = (WORD)((Bytes[6] << 8) | Bytes[7]);
    CopyMemory(Guid->Data4, &Bytes[8], 8);
    return TRUE;
}

static const ALIAS *
FindAlias(_In_ const ALIAS *Table, _In_ SIZE_T Count, _In_ const GUID *Guid)
{
    SIZE_T i;

    for (i = 0; i < Count; i++)
    {
        if (IsEqualGUID(Table[i].Guid, Guid))
            return &Table[i];
    }
    return NULL;
}

static const SETTING *
FindSetting(_In_ const GUID *Subgroup, _In_ const GUID *Setting)
{
    SIZE_T i;

    for (i = 0; i < _countof(Settings); i++)
    {
        if (IsEqualGUID(Settings[i].Subgroup, Subgroup) && IsEqualGUID(Settings[i].Guid, Setting))
            return &Settings[i];
    }
    return NULL;
}

/* A GUID or one of the table's aliases; SCHEME_CURRENT is handled by the caller */
static BOOL
ResolveAlias(_In_ PCWSTR Text, _In_ const ALIAS *Table, _In_ SIZE_T Count, _Out_ GUID *Guid)
{
    SIZE_T i;

    for (i = 0; i < Count; i++)
    {
        if (_wcsicmp(Text, Table[i].Alias) == 0)
        {
            *Guid = *Table[i].Guid;
            return TRUE;
        }
    }
    return ParseGuid(Text, Guid);
}

static BOOL
ResolveSettingAlias(_In_ PCWSTR Text, _Out_ GUID *Guid)
{
    SIZE_T i;

    for (i = 0; i < _countof(Settings); i++)
    {
        if (_wcsicmp(Text, Settings[i].Alias) == 0)
        {
            *Guid = *Settings[i].Guid;
            return TRUE;
        }
    }
    return ParseGuid(Text, Guid);
}

static DWORD
GetActive(_Out_ GUID *Scheme)
{
    GUID *Active = NULL;
    DWORD Error;

    Error = PowerGetActiveScheme(NULL, &Active);
    if (Error != ERROR_SUCCESS)
        return Error;
    *Scheme = *Active;
    LocalFree(Active);
    return ERROR_SUCCESS;
}

static BOOL
ResolveScheme(_In_ PCWSTR Text, _Out_ GUID *Scheme)
{
    if (_wcsicmp(Text, L"SCHEME_CURRENT") == 0)
        return GetActive(Scheme) == ERROR_SUCCESS;
    return ResolveAlias(Text, Schemes, _countof(Schemes), Scheme);
}

static void
SchemeName(_In_ const GUID *Scheme, _Out_writes_(cchName) PWSTR Name, _In_ DWORD cchName)
{
    const ALIAS *Alias;
    DWORD Size = cchName * sizeof(WCHAR);

    if (PowerReadFriendlyName(NULL, Scheme, NULL, NULL, (PUCHAR)Name, &Size) == ERROR_SUCCESS && Name[0])
        return;
    Alias = FindAlias(Schemes, _countof(Schemes), Scheme);
    StringCchCopyW(Name, cchName, Alias ? Alias->Name : L"");
}

static void
PrintSchemeLine(_In_ const GUID *Scheme, _In_ BOOL MarkActive)
{
    WCHAR GuidText[37], Name[128];

    FormatGuid(GuidText, Scheme);
    SchemeName(Scheme, Name, _countof(Name));
    ConPrintf(StdOut, L"Power Scheme GUID: %s  (%s)%s\n", GuidText, Name, MarkActive ? L" *" : L"");
}

static int
Fail(_In_ DWORD Error)
{
    if (Error == ERROR_FILE_NOT_FOUND || Error == ERROR_PATH_NOT_FOUND)
        ConPrintf(StdErr, L"The power scheme, subgroup or setting specified does not exist.\n");
    else if (Error == ERROR_ACCESS_DENIED)
        ConPrintf(StdErr, L"You do not have permission to enable this setting.\n");
    else
        ConPrintf(StdErr, L"An unexpected error condition has occurred (error %lu).\n", Error);
    return 1;
}

static int
InvalidParameters(void)
{
    ConPrintf(StdErr, L"Invalid Parameters -- try \"/?\" for help\n");
    return 1;
}

static int
DoList(void)
{
    GUID Active, Scheme;
    DWORD Index, Size;
    BOOL HaveActive = (GetActive(&Active) == ERROR_SUCCESS);

    ConPrintf(StdOut, L"\nExisting Power Schemes (* Active)\n-----------------------------------\n");
    for (Index = 0;; Index++)
    {
        Size = sizeof(Scheme);
        if (PowerEnumerate(NULL, NULL, NULL, ACCESS_SCHEME, Index, (UCHAR *)&Scheme, &Size) != ERROR_SUCCESS)
            break;
        PrintSchemeLine(&Scheme, HaveActive && IsEqualGUID(&Scheme, &Active));
    }
    return 0;
}

static int
DoGetActive(void)
{
    GUID Active;
    DWORD Error = GetActive(&Active);

    if (Error != ERROR_SUCCESS)
        return Fail(Error);
    PrintSchemeLine(&Active, FALSE);
    return 0;
}

static int
DoSetActive(_In_ PCWSTR Text)
{
    GUID Scheme;
    DWORD Error;

    if (!ResolveScheme(Text, &Scheme))
        return InvalidParameters();
    Error = PowerSetActiveScheme(NULL, &Scheme);
    return (Error == ERROR_SUCCESS) ? 0 : Fail(Error);
}

static DWORD
WriteIndex(_In_ const GUID *Scheme, _In_ const GUID *Subgroup, _In_ const GUID *Setting, _In_ BOOL Ac, _In_ DWORD Value)
{
    return Ac ? PowerWriteACValueIndex(NULL, Scheme, Subgroup, Setting, Value)
              : PowerWriteDCValueIndex(NULL, Scheme, Subgroup, Setting, Value);
}

/* A change to the active scheme takes effect when the scheme is applied again, as on Windows */
static DWORD
ReapplyIfActive(_In_ const GUID *Scheme)
{
    GUID Active;

    if (GetActive(&Active) == ERROR_SUCCESS && IsEqualGUID(&Active, Scheme))
        return PowerSetActiveScheme(NULL, Scheme);
    return ERROR_SUCCESS;
}

static BOOL
ParseNumber(_In_ PCWSTR Text, _Out_ DWORD *Value)
{
    PWSTR End;
    unsigned long Number;

    if (!Text[0])
        return FALSE;
    Number = wcstoul(Text, &End, 0);
    if (*End)
        return FALSE;
    *Value = (DWORD)Number;
    return TRUE;
}

static int
DoChange(_In_ PCWSTR Name, _In_ PCWSTR ValueText)
{
    GUID Scheme;
    DWORD Minutes, Error;
    SIZE_T i;

    if (!ParseNumber(ValueText, &Minutes) || Minutes > 0xFFFFFFFF / 60)
        return InvalidParameters();
    for (i = 0; i < _countof(Changes); i++)
    {
        if (_wcsicmp(Name, Changes[i].Name) == 0)
            break;
    }
    if (i == _countof(Changes))
        return InvalidParameters();
    Error = GetActive(&Scheme);
    if (Error == ERROR_SUCCESS)
        Error = WriteIndex(&Scheme, Changes[i].Subgroup, Changes[i].Setting, Changes[i].Ac, Minutes * 60);
    if (Error == ERROR_SUCCESS)
        Error = ReapplyIfActive(&Scheme);
    return (Error == ERROR_SUCCESS) ? 0 : Fail(Error);
}

static int
DoSetValueIndex(_In_ BOOL Ac, _In_ PCWSTR SchemeText, _In_ PCWSTR SubgroupText, _In_ PCWSTR SettingText, _In_ PCWSTR ValueText)
{
    GUID Scheme, Subgroup, Setting;
    DWORD Value, Error;

    if (!ResolveScheme(SchemeText, &Scheme) ||
        !ResolveAlias(SubgroupText, Subgroups, _countof(Subgroups), &Subgroup) ||
        !ResolveSettingAlias(SettingText, &Setting) ||
        !ParseNumber(ValueText, &Value))
    {
        return InvalidParameters();
    }
    Error = WriteIndex(&Scheme, &Subgroup, &Setting, Ac, Value);
    if (Error == ERROR_SUCCESS)
        Error = ReapplyIfActive(&Scheme);
    return (Error == ERROR_SUCCESS) ? 0 : Fail(Error);
}

static void
PrintSubgroupHeader(_In_ const GUID *Subgroup)
{
    WCHAR GuidText[37];
    const ALIAS *Alias = FindAlias(Subgroups, _countof(Subgroups), Subgroup);

    FormatGuid(GuidText, Subgroup);
    ConPrintf(StdOut, L"  Subgroup GUID: %s  (%s)\n", GuidText, Alias ? Alias->Name : L"");
    if (Alias)
        ConPrintf(StdOut, L"    GUID Alias: %s\n", Alias->Alias);
}

static DWORD
PrintSetting(_In_ const GUID *Scheme, _In_ const SETTING *Setting)
{
    WCHAR GuidText[37];
    DWORD Ac, Dc, Error;

    Error = PowerReadACValueIndex(NULL, Scheme, Setting->Subgroup, Setting->Guid, &Ac);
    if (Error == ERROR_SUCCESS)
        Error = PowerReadDCValueIndex(NULL, Scheme, Setting->Subgroup, Setting->Guid, &Dc);
    if (Error != ERROR_SUCCESS)
        return Error;
    FormatGuid(GuidText, Setting->Guid);
    ConPrintf(StdOut, L"    Power Setting GUID: %s  (%s)\n", GuidText, Setting->Name);
    ConPrintf(StdOut, L"      GUID Alias: %s\n", Setting->Alias);
    ConPrintf(StdOut, L"      Minimum Possible Setting:        0x%08lx\n", 0UL);
    ConPrintf(StdOut, L"      Maximum Possible Setting:        0x%08lx\n", Setting->Maximum);
    ConPrintf(StdOut, L"      Possible Settings increment:     0x%08lx\n", 1UL);
    ConPrintf(StdOut, L"      Possible Settings units:         %s\n", Setting->Units);
    ConPrintf(StdOut, L"    Current AC Power Setting Index: 0x%08lx\n", Ac);
    ConPrintf(StdOut, L"    Current DC Power Setting Index: 0x%08lx\n\n", Dc);
    return ERROR_SUCCESS;
}

static int
DoQuery(_In_opt_ PCWSTR SchemeText, _In_opt_ PCWSTR SubgroupText, _In_opt_ PCWSTR SettingText)
{
    GUID Scheme, Subgroup, SettingGuid;
    const SETTING *Setting;
    SIZE_T s, i;
    DWORD Error;
    BOOL Printed = FALSE;

    if (SchemeText ? !ResolveScheme(SchemeText, &Scheme) : (GetActive(&Scheme) != ERROR_SUCCESS))
        return InvalidParameters();
    if (SubgroupText && !ResolveAlias(SubgroupText, Subgroups, _countof(Subgroups), &Subgroup))
        return InvalidParameters();
    if (SettingText)
    {
        if (!SubgroupText || !ResolveSettingAlias(SettingText, &SettingGuid))
            return InvalidParameters();
        Setting = FindSetting(&Subgroup, &SettingGuid);
        if (!Setting)
            return Fail(ERROR_FILE_NOT_FOUND);
    }

    PrintSchemeLine(&Scheme, FALSE);
    for (s = 0; s < _countof(Subgroups); s++)
    {
        BOOL Header = FALSE;

        if (SubgroupText && !IsEqualGUID(Subgroups[s].Guid, &Subgroup))
            continue;
        for (i = 0; i < _countof(Settings); i++)
        {
            if (!IsEqualGUID(Settings[i].Subgroup, Subgroups[s].Guid))
                continue;
            if (SettingText && !IsEqualGUID(Settings[i].Guid, &SettingGuid))
                continue;
            if (!Header)
            {
                PrintSubgroupHeader(Subgroups[s].Guid);
                Header = TRUE;
            }
            Error = PrintSetting(&Scheme, &Settings[i]);
            if (Error != ERROR_SUCCESS)
                return Fail(Error);
            Printed = TRUE;
        }
    }
    if (SubgroupText && !Printed)
        return Fail(ERROR_FILE_NOT_FOUND);
    return 0;
}

static int
Usage(void)
{
    ConPrintf(StdOut,
        L"\nPOWERCFG <COMMAND LINE OPTIONS>\n\n"
        L"Description:\n"
        L"  Enables users to control power settings on a local system.\n\n"
        L"Command Line Options:\n"
        L" /LIST, /L          Lists all power schemes.\n"
        L" /QUERY, /Q [SCHEME [SUB [SETTING]]]\n"
        L"                    Displays the contents of a power scheme.\n"
        L" /CHANGE, /X SETTING VALUE\n"
        L"                    Modifies a setting value in the current power scheme.\n"
        L"                    SETTING: monitor-timeout-ac/-dc, disk-timeout-ac/-dc,\n"
        L"                    standby-timeout-ac/-dc, hibernate-timeout-ac/-dc;\n"
        L"                    VALUE in minutes (0 = never).\n"
        L" /SETACTIVE, /S SCHEME\n"
        L"                    Makes the specified power scheme active on the system.\n"
        L" /GETACTIVESCHEME   Retrieves the currently active power scheme.\n"
        L" /SETACVALUEINDEX SCHEME SUB SETTING VALUE\n"
        L" /SETDCVALUEINDEX SCHEME SUB SETTING VALUE\n"
        L"                    Sets the value of a setting when on AC or DC power.\n"
        L" /?, -HELP          Displays this help.\n\n"
        L"Aliases: SCHEME_MIN, SCHEME_MAX, SCHEME_BALANCED, SCHEME_CURRENT, SUB_VIDEO,\n"
        L"VIDEOIDLE, SUB_SLEEP, STANDBYIDLE, HIBERNATEIDLE, SUB_DISK, DISKIDLE,\n"
        L"SUB_PROCESSOR, PROCTHROTTLEMIN, PROCTHROTTLEMAX.\n");
    return 0;
}

static BOOL
IsOption(_In_ PCWSTR Arg, _In_ PCWSTR Long, _In_opt_ PCWSTR Short)
{
    if (Arg[0] != L'/' && Arg[0] != L'-')
        return FALSE;
    Arg++;
    return _wcsicmp(Arg, Long) == 0 || (Short && _wcsicmp(Arg, Short) == 0);
}

int wmain(int argc, wchar_t *argv[])
{
    ConInitStdStreams();

    if (argc < 2 || IsOption(argv[1], L"?", L"help"))
        return Usage();
    if (IsOption(argv[1], L"list", L"l") && argc == 2)
        return DoList();
    if (IsOption(argv[1], L"getactivescheme", NULL) && argc == 2)
        return DoGetActive();
    if (IsOption(argv[1], L"setactive", L"s") && argc == 3)
        return DoSetActive(argv[2]);
    if (IsOption(argv[1], L"change", L"x") && argc == 4)
        return DoChange(argv[2], argv[3]);
    if (IsOption(argv[1], L"query", L"q") && argc <= 5)
        return DoQuery(argc > 2 ? argv[2] : NULL, argc > 3 ? argv[3] : NULL, argc > 4 ? argv[4] : NULL);
    if (IsOption(argv[1], L"setacvalueindex", NULL) && argc == 6)
        return DoSetValueIndex(TRUE, argv[2], argv[3], argv[4], argv[5]);
    if (IsOption(argv[1], L"setdcvalueindex", NULL) && argc == 6)
        return DoSetValueIndex(FALSE, argv[2], argv[3], argv[4], argv[5]);
    return InvalidParameters();
}
