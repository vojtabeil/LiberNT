/*
 * PROJECT:     LiberNT Windows Firewall NetSh helper
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     "netsh advfirewall firewall" add/delete/set/show rule
 * COPYRIGHT:   Copyright 2026 LiberNT Project
 *
 * The rules live where the firewall service (mpssvc) reads them:
 *   HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules
 * one REG_SZ value per rule, "v2.30|Field=Value|...|". The service watches
 * the key and reloads its filters when a rule changes.
 */

#define WIN32_NO_STATUS
#include <stdarg.h>
#include <stdio.h>
#include <windows.h>
#include <ntstatus.h>
#include <objbase.h>
#include <shlwapi.h>
#include <strsafe.h>
#include <initguid.h>

#include <netsh.h>
#include <netsh_undoc.h>

#include "resource.h"

#define RULES_KEY L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules"
#define RULE_VERSION L"v2.30"
#define MAX_RULE_TEXT 4096
#define MAX_FIELDS 64

/* {6C3F0A51-2C7E-4D1B-9A3E-5B2F1E0C7A11} */
DEFINE_GUID(GUID_AUTHFWCFG_ADVFIREWALL, 0x6c3f0a51, 0x2c7e, 0x4d1b, 0x9a, 0x3e, 0x5b, 0x2f, 0x1e, 0x0c, 0x7a, 0x11);
/* {6C3F0A52-2C7E-4D1B-9A3E-5B2F1E0C7A11} */
DEFINE_GUID(GUID_AUTHFWCFG_FIREWALL, 0x6c3f0a52, 0x2c7e, 0x4d1b, 0x9a, 0x3e, 0x5b, 0x2f, 0x1e, 0x0c, 0x7a, 0x11);

static HINSTANCE hDllInstance;

/* ------------------------------------------------------------------------- */
/* Rule text                                                                 */

typedef struct _FIELD
{
    WCHAR Key[32];
    PWSTR Value;
} FIELD, *PFIELD;

typedef struct _RULE
{
    WCHAR ValueName[256];
    WCHAR Version[16];
    ULONG Count;
    FIELD Fields[MAX_FIELDS];
} RULE, *PRULE;

typedef struct _RULE_SET
{
    ULONG Count;
    PRULE *Rules;
} RULE_SET, *PRULE_SET;

/* The order the fields are written in; the firewall service needs Protocol before the ports */
static const PCWSTR FieldOrder[] =
{
    L"Action", L"Active", L"Dir", L"Protocol", L"Profile", L"ICMP4", L"ICMP6",
    L"LPort", L"LPort2_10", L"LPort2_20", L"RPort", L"RPort2_10",
    L"LA4", L"LA6", L"RA4", L"RA6", L"App", L"Svc", L"IFType", L"Edge", L"Defer",
    L"Security", L"Name", L"Desc", L"EmbedCtxt"
};

static ULONG
FieldRank(_In_ PCWSTR Key)
{
    ULONG i;

    for (i = 0; i < ARRAYSIZE(FieldOrder); i++)
    {
        if (!_wcsicmp(FieldOrder[i], Key))
            return i;
    }
    return ARRAYSIZE(FieldOrder);
}

static PWSTR
DupString(_In_ PCWSTR Text, _In_ SIZE_T Length)
{
    PWSTR Copy = HeapAlloc(GetProcessHeap(), 0, (Length + 1) * sizeof(WCHAR));

    if (Copy)
    {
        CopyMemory(Copy, Text, Length * sizeof(WCHAR));
        Copy[Length] = UNICODE_NULL;
    }
    return Copy;
}

static VOID
FreeRule(_In_opt_ PRULE Rule)
{
    ULONG i;

    if (Rule == NULL)
        return;
    for (i = 0; i < Rule->Count; i++)
        HeapFree(GetProcessHeap(), 0, Rule->Fields[i].Value);
    HeapFree(GetProcessHeap(), 0, Rule);
}

static PRULE
NewRule(VOID)
{
    PRULE Rule = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(RULE));

    if (Rule)
        StringCchCopyW(Rule->Version, ARRAYSIZE(Rule->Version), RULE_VERSION);
    return Rule;
}

static BOOL
AppendField(_Inout_ PRULE Rule, _In_ PCWSTR Key, _In_ PCWSTR Value, _In_ SIZE_T ValueLength)
{
    if (Rule->Count == MAX_FIELDS)
        return FALSE;
    StringCchCopyW(Rule->Fields[Rule->Count].Key, ARRAYSIZE(Rule->Fields[0].Key), Key);
    Rule->Fields[Rule->Count].Value = DupString(Value, ValueLength);
    if (Rule->Fields[Rule->Count].Value == NULL)
        return FALSE;
    Rule->Count++;
    return TRUE;
}

static PCWSTR
GetField(_In_ const RULE *Rule, _In_ PCWSTR Key)
{
    ULONG i;

    for (i = 0; i < Rule->Count; i++)
    {
        if (!_wcsicmp(Rule->Fields[i].Key, Key))
            return Rule->Fields[i].Value;
    }
    return NULL;
}

static VOID
RemoveField(_Inout_ PRULE Rule, _In_ PCWSTR Key)
{
    ULONG i = 0;

    while (i < Rule->Count)
    {
        if (!_wcsicmp(Rule->Fields[i].Key, Key))
        {
            HeapFree(GetProcessHeap(), 0, Rule->Fields[i].Value);
            MoveMemory(&Rule->Fields[i], &Rule->Fields[i + 1], (Rule->Count - i - 1) * sizeof(FIELD));
            Rule->Count--;
            continue;
        }
        i++;
    }
}

/* Replaces every Key field; a comma-separated Value gives one field per item */
static BOOL
SetFieldList(_Inout_ PRULE Rule, _In_ PCWSTR Key, _In_opt_ PCWSTR Value)
{
    PCWSTR Start, End;

    RemoveField(Rule, Key);
    if (Value == NULL)
        return TRUE;

    Start = Value;
    for (;;)
    {
        End = wcschr(Start, L',');
        if (End == NULL)
            End = Start + wcslen(Start);
        if (End > Start && !AppendField(Rule, Key, Start, End - Start))
            return FALSE;
        if (*End == UNICODE_NULL)
            break;
        Start = End + 1;
    }
    return TRUE;
}

static BOOL
SetField(_Inout_ PRULE Rule, _In_ PCWSTR Key, _In_opt_ PCWSTR Value)
{
    RemoveField(Rule, Key);
    if (Value == NULL)
        return TRUE;
    return AppendField(Rule, Key, Value, wcslen(Value));
}

/* "LA4=a|LA4=b" -> "a,b" in Buffer */
static PCWSTR
JoinField(_In_ const RULE *Rule, _In_ PCWSTR Key, _Out_writes_(cchBuffer) PWSTR Buffer, _In_ SIZE_T cchBuffer)
{
    ULONG i;

    Buffer[0] = UNICODE_NULL;
    for (i = 0; i < Rule->Count; i++)
    {
        if (_wcsicmp(Rule->Fields[i].Key, Key))
            continue;
        if (Buffer[0])
            StringCchCatW(Buffer, cchBuffer, L",");
        StringCchCatW(Buffer, cchBuffer, Rule->Fields[i].Value);
    }
    return Buffer[0] ? Buffer : NULL;
}

static PRULE
ParseRule(_In_ PCWSTR ValueName, _In_ PCWSTR Text)
{
    PRULE Rule;
    PCWSTR p, End, Equals;
    WCHAR Key[32];

    Rule = NewRule();
    if (Rule == NULL)
        return NULL;

    StringCchCopyW(Rule->ValueName, ARRAYSIZE(Rule->ValueName), ValueName);

    End = wcschr(Text, L'|');
    if (End == NULL || Text[0] != L'v')
    {
        FreeRule(Rule);
        return NULL;
    }
    StringCchCopyNW(Rule->Version, ARRAYSIZE(Rule->Version), Text, End - Text);

    p = End + 1;
    while (*p)
    {
        End = wcschr(p, L'|');
        if (End == NULL)
            End = p + wcslen(p);

        Equals = p;
        while (Equals < End && *Equals != L'=')
            Equals++;

        if (Equals < End && (SIZE_T)(Equals - p) < ARRAYSIZE(Key))
        {
            StringCchCopyNW(Key, ARRAYSIZE(Key), p, Equals - p);
            if (!AppendField(Rule, Key, Equals + 1, End - Equals - 1))
            {
                FreeRule(Rule);
                return NULL;
            }
        }

        if (*End == UNICODE_NULL)
            break;
        p = End + 1;
    }

    return Rule;
}

static BOOL
FormatRule(_In_ const RULE *Rule, _Out_writes_(cchBuffer) PWSTR Buffer, _In_ SIZE_T cchBuffer)
{
    ULONG Rank, i;
    HRESULT hr;

    hr = StringCchPrintfW(Buffer, cchBuffer, L"%s|", Rule->Version);

    /* Known fields in their order, the others after them as they were */
    for (Rank = 0; Rank <= ARRAYSIZE(FieldOrder) && SUCCEEDED(hr); Rank++)
    {
        for (i = 0; i < Rule->Count && SUCCEEDED(hr); i++)
        {
            if (FieldRank(Rule->Fields[i].Key) != Rank)
                continue;
            hr = StringCchCatW(Buffer, cchBuffer, Rule->Fields[i].Key);
            if (SUCCEEDED(hr))
                hr = StringCchCatW(Buffer, cchBuffer, L"=");
            if (SUCCEEDED(hr))
                hr = StringCchCatW(Buffer, cchBuffer, Rule->Fields[i].Value);
            if (SUCCEEDED(hr))
                hr = StringCchCatW(Buffer, cchBuffer, L"|");
        }
    }
    return SUCCEEDED(hr);
}

/* ------------------------------------------------------------------------- */
/* The store                                                                 */

static DWORD
OpenRulesKey(_In_ BOOL Write, _Out_ PHKEY Key)
{
    if (Write)
    {
        return RegCreateKeyExW(HKEY_LOCAL_MACHINE, RULES_KEY, 0, NULL, 0,
                               KEY_QUERY_VALUE | KEY_SET_VALUE, NULL, Key, NULL);
    }
    return RegOpenKeyExW(HKEY_LOCAL_MACHINE, RULES_KEY, 0, KEY_QUERY_VALUE, Key);
}

static VOID
FreeRuleSet(_Inout_ PRULE_SET Set)
{
    ULONG i;

    for (i = 0; i < Set->Count; i++)
        FreeRule(Set->Rules[i]);
    if (Set->Rules)
        HeapFree(GetProcessHeap(), 0, Set->Rules);
    Set->Rules = NULL;
    Set->Count = 0;
}

static DWORD
LoadRules(_In_ HKEY Key, _Out_ PRULE_SET Set)
{
    DWORD Values = 0, Index, Error, NameLength, DataSize, Type;
    WCHAR Name[256];
    PWSTR Text;
    PRULE Rule;

    Set->Count = 0;
    Set->Rules = NULL;

    Error = RegQueryInfoKeyW(Key, NULL, NULL, NULL, NULL, NULL, NULL, &Values, NULL, NULL, NULL, NULL);
    if (Error != ERROR_SUCCESS)
        return Error;
    if (Values == 0)
        return ERROR_SUCCESS;

    Set->Rules = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, Values * sizeof(PRULE));
    Text = HeapAlloc(GetProcessHeap(), 0, (MAX_RULE_TEXT + 1) * sizeof(WCHAR));
    if (Set->Rules == NULL || Text == NULL)
    {
        if (Text)
            HeapFree(GetProcessHeap(), 0, Text);
        FreeRuleSet(Set);
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    for (Index = 0; Index < Values; Index++)
    {
        NameLength = ARRAYSIZE(Name);
        DataSize = MAX_RULE_TEXT * sizeof(WCHAR);
        Error = RegEnumValueW(Key, Index, Name, &NameLength, NULL, &Type, (LPBYTE)Text, &DataSize);
        if (Error == ERROR_NO_MORE_ITEMS)
            break;
        if (Error != ERROR_SUCCESS || Type != REG_SZ)
            continue;
        Text[DataSize / sizeof(WCHAR)] = UNICODE_NULL;

        Rule = ParseRule(Name, Text);
        if (Rule)
            Set->Rules[Set->Count++] = Rule;
    }

    HeapFree(GetProcessHeap(), 0, Text);
    return ERROR_SUCCESS;
}

static DWORD
StoreRule(_In_ HKEY Key, _In_ const RULE *Rule)
{
    PWSTR Text;
    DWORD Error;

    Text = HeapAlloc(GetProcessHeap(), 0, (MAX_RULE_TEXT + 1) * sizeof(WCHAR));
    if (Text == NULL)
        return ERROR_NOT_ENOUGH_MEMORY;

    if (!FormatRule(Rule, Text, MAX_RULE_TEXT + 1))
    {
        HeapFree(GetProcessHeap(), 0, Text);
        return ERROR_BUFFER_OVERFLOW;
    }

    Error = RegSetValueExW(Key, Rule->ValueName, 0, REG_SZ, (const BYTE *)Text,
                           (DWORD)((wcslen(Text) + 1) * sizeof(WCHAR)));
    HeapFree(GetProcessHeap(), 0, Text);
    return Error;
}

/* ------------------------------------------------------------------------- */
/* Arguments                                                                 */

typedef struct _ARG
{
    PCWSTR Key;
    WCHAR Value[1024];
    BOOL Present;
} ARG;

enum
{
    A_NAME, A_DIR, A_ACTION, A_PROGRAM, A_SERVICE, A_DESCRIPTION, A_ENABLE, A_PROFILE,
    A_LOCALIP, A_REMOTEIP, A_LOCALPORT, A_REMOTEPORT, A_PROTOCOL, A_INTERFACETYPE,
    A_RMTCOMPUTERGRP, A_RMTUSRGRP, A_EDGE, A_SECURITY, A_GROUP, A_TYPE, A_VERBOSE,
    A_COUNT
};

static const PCWSTR ArgNames[A_COUNT] =
{
    L"name", L"dir", L"action", L"program", L"service", L"description", L"enable", L"profile",
    L"localip", L"remoteip", L"localport", L"remoteport", L"protocol", L"interfacetype",
    L"rmtcomputergrp", L"rmtusrgrp", L"edge", L"security", L"group", L"type", L"verbose"
};

typedef struct _ARGS
{
    ARG Items[A_COUNT];
} ARGS, *PARGS;

static VOID
InitArgs(_Out_ PARGS Args)
{
    ULONG i;

    ZeroMemory(Args, sizeof(*Args));
    for (i = 0; i < A_COUNT; i++)
        Args->Items[i].Key = ArgNames[i];
}

/* Parses "key=value" from argv[*Index] on, up to the end or to "new" */
static BOOL
ParseArgs(_In_ LPWSTR *argv, _Inout_ PDWORD Index, _In_ DWORD Count, _Out_ PARGS Args,
          _In_ BOOL StopAtNew)
{
    PCWSTR Arg, Equals, Value;
    SIZE_T Length;
    ULONG i;

    InitArgs(Args);

    for (; *Index < Count; (*Index)++)
    {
        Arg = argv[*Index];

        if (StopAtNew && !_wcsicmp(Arg, L"new"))
            return TRUE;

        if (!_wcsicmp(Arg, L"verbose"))
        {
            Args->Items[A_VERBOSE].Present = TRUE;
            continue;
        }

        Equals = wcschr(Arg, L'=');
        if (Equals == NULL)
            return FALSE;

        for (i = 0; i < A_COUNT; i++)
        {
            if (wcslen(ArgNames[i]) == (SIZE_T)(Equals - Arg) && !_wcsnicmp(ArgNames[i], Arg, Equals - Arg))
                break;
        }
        if (i == A_COUNT || Args->Items[i].Present)
            return FALSE;

        /* Quotes the command line left behind, e.g. a stray one at the end */
        Value = Equals + 1;
        while (*Value == L'"')
            Value++;
        StringCchCopyW(Args->Items[i].Value, ARRAYSIZE(Args->Items[i].Value), Value);
        Length = wcslen(Args->Items[i].Value);
        while (Length && Args->Items[i].Value[Length - 1] == L'"')
            Args->Items[i].Value[--Length] = UNICODE_NULL;

        Args->Items[i].Present = TRUE;
    }
    return TRUE;
}

static PCWSTR
ArgValue(_In_ const ARGS *Args, _In_ ULONG Id)
{
    return Args->Items[Id].Present ? Args->Items[Id].Value : NULL;
}

/* Splits a comma-separated list in place: returns the next item or NULL */
static PWSTR
NextItem(_Inout_ PWSTR *Context)
{
    PWSTR Item = *Context, Comma;

    if (Item == NULL || *Item == UNICODE_NULL)
        return NULL;
    Comma = wcschr(Item, L',');
    if (Comma)
    {
        *Comma = UNICODE_NULL;
        *Context = Comma + 1;
    }
    else
    {
        *Context = NULL;
    }
    return Item;
}

static BOOL
IsAny(_In_opt_ PCWSTR Value)
{
    return Value == NULL || !_wcsicmp(Value, L"any");
}

static VOID
PrintId(_In_ DWORD Id, ...)
{
    WCHAR Format[1024];
    va_list ap;

    if (!LoadStringW(hDllInstance, Id, Format, ARRAYSIZE(Format)))
        return;
    va_start(ap, Id);
    {
        WCHAR Text[1024];
        StringCchVPrintfW(Text, ARRAYSIZE(Text), Format, ap);
        PrintMessage(L"%s", Text);
    }
    va_end(ap);
}

static DWORD
ReportError(_In_ DWORD Error)
{
    if (Error == ERROR_ACCESS_DENIED)
        PrintId(IDS_ERR_ELEVATION);
    else
        PrintError(NULL, Error);
    return ERROR_SUPPRESS_OUTPUT;
}

static DWORD
InvalidValue(_In_ PCWSTR Key, _In_ PCWSTR Value)
{
    PrintId(IDS_ERR_INVALID_VALUE, Value, Key);
    return ERROR_SUPPRESS_OUTPUT;
}

/* tcp, udp, icmpv4, icmpv6, any or 0-255 -> number, or -1 for any */
static BOOL
ParseProtocol(_In_ PCWSTR Value, _Out_ PLONG Protocol)
{
    PWSTR End;
    ULONG Number;

    if (IsAny(Value))
        *Protocol = -1;
    else if (!_wcsicmp(Value, L"tcp"))
        *Protocol = 6;
    else if (!_wcsicmp(Value, L"udp"))
        *Protocol = 17;
    else if (!_wcsnicmp(Value, L"icmpv4", 6))
        *Protocol = 1;
    else if (!_wcsnicmp(Value, L"icmpv6", 6))
        *Protocol = 58;
    else
    {
        Number = wcstoul(Value, &End, 10);
        if (End == Value || *End || Number > 255)
            return FALSE;
        *Protocol = (LONG)Number;
    }
    return TRUE;
}

static PCWSTR
ProtocolName(_In_opt_ PCWSTR Number, _Out_writes_(16) PWSTR Buffer)
{
    if (Number == NULL)
        return L"Any";
    if (!wcscmp(Number, L"6"))
        return L"TCP";
    if (!wcscmp(Number, L"17"))
        return L"UDP";
    if (!wcscmp(Number, L"1"))
        return L"ICMPv4";
    if (!wcscmp(Number, L"58"))
        return L"ICMPv6";
    StringCchCopyW(Buffer, 16, Number);
    return Buffer;
}

static BOOL
ParseYesNo(_In_ PCWSTR Value, _Out_ PBOOL Result)
{
    if (!_wcsicmp(Value, L"yes") || !_wcsicmp(Value, L"true"))
        *Result = TRUE;
    else if (!_wcsicmp(Value, L"no") || !_wcsicmp(Value, L"false"))
        *Result = FALSE;
    else
        return FALSE;
    return TRUE;
}

/* "public,private" -> mask 1 domain, 2 private, 4 public */
static BOOL
ParseProfiles(_In_ PCWSTR Value, _Out_ PULONG Mask)
{
    WCHAR Copy[256];
    PWSTR Item, Context = NULL;

    *Mask = 0;
    if (IsAny(Value))
    {
        *Mask = 7;
        return TRUE;
    }

    StringCchCopyW(Copy, ARRAYSIZE(Copy), Value);
    for (Context = Copy, Item = NextItem(&Context); Item; Item = NextItem(&Context))
    {
        if (!_wcsicmp(Item, L"domain"))
            *Mask |= 1;
        else if (!_wcsicmp(Item, L"private"))
            *Mask |= 2;
        else if (!_wcsicmp(Item, L"public"))
            *Mask |= 4;
        else if (!_wcsicmp(Item, L"any"))
            *Mask |= 7;
        else
            return FALSE;
    }
    return *Mask != 0;
}

static ULONG
RuleProfiles(_In_ const RULE *Rule)
{
    ULONG i, Mask = 0;

    for (i = 0; i < Rule->Count; i++)
    {
        if (_wcsicmp(Rule->Fields[i].Key, L"Profile"))
            continue;
        if (!_wcsicmp(Rule->Fields[i].Value, L"Domain"))
            Mask |= 1;
        else if (!_wcsicmp(Rule->Fields[i].Value, L"Private"))
            Mask |= 2;
        else if (!_wcsicmp(Rule->Fields[i].Value, L"Public"))
            Mask |= 4;
    }
    return Mask ? Mask : 7;
}

/* Ports: any, a number, a range a-b, or keywords, separated by commas */
static BOOL
ValidPorts(_In_ PCWSTR Value)
{
    WCHAR Copy[512];
    PWSTR Item, Context = NULL, End;
    ULONG First, Last;

    StringCchCopyW(Copy, ARRAYSIZE(Copy), Value);
    for (Context = Copy, Item = NextItem(&Context); Item; Item = NextItem(&Context))
    {
        if (!_wcsicmp(Item, L"RPC") || !_wcsicmp(Item, L"RPC-EPMap") || !_wcsicmp(Item, L"IPHTTPS") ||
            !_wcsicmp(Item, L"IPHTTPSIn") || !_wcsicmp(Item, L"IPHTTPSOut") || !_wcsicmp(Item, L"Teredo") ||
            !_wcsicmp(Item, L"Ply2Disc") || !_wcsicmp(Item, L"mDNS"))
            continue;
        First = wcstoul(Item, &End, 10);
        if (End == Item || First > 65535)
            return FALSE;
        if (*End == L'-')
        {
            Item = End + 1;
            Last = wcstoul(Item, &End, 10);
            if (End == Item || Last > 65535 || Last < First)
                return FALSE;
        }
        if (*End)
            return FALSE;
    }
    return TRUE;
}

static BOOL
IsAddressKeyword(_In_ PCWSTR Item)
{
    return !_wcsicmp(Item, L"LocalSubnet") || !_wcsicmp(Item, L"DNS") || !_wcsicmp(Item, L"DHCP") ||
           !_wcsicmp(Item, L"WINS") || !_wcsicmp(Item, L"DefaultGateway") || !_wcsicmp(Item, L"Intranet") ||
           !_wcsicmp(Item, L"RmtIntranet") || !_wcsicmp(Item, L"Internet") || !_wcsicmp(Item, L"Ply2Renders");
}

/* Writes an address list as LA4/LA6 (or RA4/RA6) fields */
static BOOL
SetAddresses(_Inout_ PRULE Rule, _In_ BOOL Local, _In_opt_ PCWSTR Value)
{
    WCHAR Copy[1024];
    PWSTR Item, Context = NULL;
    PCWSTR Key4 = Local ? L"LA4" : L"RA4", Key6 = Local ? L"LA6" : L"RA6";

    RemoveField(Rule, Key4);
    RemoveField(Rule, Key6);
    if (IsAny(Value))
        return TRUE;

    StringCchCopyW(Copy, ARRAYSIZE(Copy), Value);
    for (Context = Copy, Item = NextItem(&Context); Item; Item = NextItem(&Context))
    {
        if (IsAddressKeyword(Item))
        {
            if (!AppendField(Rule, Key4, Item, wcslen(Item)) || !AppendField(Rule, Key6, Item, wcslen(Item)))
                return FALSE;
        }
        else if (wcschr(Item, L':'))
        {
            if (!AppendField(Rule, Key6, Item, wcslen(Item)))
                return FALSE;
        }
        else if (iswdigit(Item[0]))
        {
            if (!AppendField(Rule, Key4, Item, wcslen(Item)))
                return FALSE;
        }
        else
        {
            return FALSE;
        }
    }
    return TRUE;
}

static PCWSTR
Resolve(_In_opt_ PCWSTR Value, _Out_writes_(cchBuffer) PWSTR Buffer, _In_ UINT cchBuffer)
{
    if (Value == NULL)
        return L"";
    if (Value[0] == L'@' && SUCCEEDED(SHLoadIndirectString(Value, Buffer, cchBuffer, NULL)))
        return Buffer;
    return Value;
}

static BOOL
TextMatches(_In_opt_ PCWSTR Stored, _In_ PCWSTR Wanted)
{
    WCHAR Resolved[512];

    if (Stored == NULL)
        return FALSE;
    if (!_wcsicmp(Stored, Wanted))
        return TRUE;
    return !_wcsicmp(Resolve(Stored, Resolved, ARRAYSIZE(Resolved)), Wanted);
}

/* Applies "dir=", "action=" ... to Rule (for add, and for "set ... new") */
static DWORD
ApplyArgs(_Inout_ PRULE Rule, _In_ const ARGS *Args)
{
    PCWSTR Value;
    LONG Protocol;
    ULONG Mask;
    BOOL Flag;
    WCHAR Number[16];
    PCWSTR CurrentProtocol;

    if ((Value = ArgValue(Args, A_NAME)) != NULL)
    {
        if (!Value[0] || !_wcsicmp(Value, L"all") || wcschr(Value, L'|'))
            return InvalidValue(L"name", Value);
        SetField(Rule, L"Name", Value);
    }

    if ((Value = ArgValue(Args, A_DIR)) != NULL)
    {
        if (!_wcsicmp(Value, L"in"))
            SetField(Rule, L"Dir", L"In");
        else if (!_wcsicmp(Value, L"out"))
            SetField(Rule, L"Dir", L"Out");
        else
            return InvalidValue(L"dir", Value);
    }

    if ((Value = ArgValue(Args, A_ACTION)) != NULL)
    {
        if (!_wcsicmp(Value, L"allow"))
            SetField(Rule, L"Action", L"Allow");
        else if (!_wcsicmp(Value, L"block"))
            SetField(Rule, L"Action", L"Block");
        else if (!_wcsicmp(Value, L"bypass"))
            SetField(Rule, L"Action", L"ByPass");
        else
            return InvalidValue(L"action", Value);
    }

    if ((Value = ArgValue(Args, A_ENABLE)) != NULL)
    {
        if (!ParseYesNo(Value, &Flag))
            return InvalidValue(L"enable", Value);
        SetField(Rule, L"Active", Flag ? L"TRUE" : L"FALSE");
    }

    if ((Value = ArgValue(Args, A_PROTOCOL)) != NULL)
    {
        if (!ParseProtocol(Value, &Protocol))
            return InvalidValue(L"protocol", Value);
        if (Protocol < 0)
        {
            SetField(Rule, L"Protocol", NULL);
        }
        else
        {
            StringCchPrintfW(Number, ARRAYSIZE(Number), L"%ld", Protocol);
            SetField(Rule, L"Protocol", Number);
        }
        /* Ports belong to TCP and UDP only */
        if (Protocol != 6 && Protocol != 17)
        {
            RemoveField(Rule, L"LPort");
            RemoveField(Rule, L"RPort");
        }
    }

    CurrentProtocol = GetField(Rule, L"Protocol");

    if ((Value = ArgValue(Args, A_LOCALPORT)) != NULL)
    {
        if (IsAny(Value))
            SetField(Rule, L"LPort", NULL);
        else if (!ValidPorts(Value))
            return InvalidValue(L"localport", Value);
        else if (CurrentProtocol == NULL || (wcscmp(CurrentProtocol, L"6") && wcscmp(CurrentProtocol, L"17")))
        {
            PrintId(IDS_ERR_PORT_PROTOCOL);
            return ERROR_SUPPRESS_OUTPUT;
        }
        else
            SetFieldList(Rule, L"LPort", Value);
    }

    if ((Value = ArgValue(Args, A_REMOTEPORT)) != NULL)
    {
        if (IsAny(Value))
            SetField(Rule, L"RPort", NULL);
        else if (!ValidPorts(Value))
            return InvalidValue(L"remoteport", Value);
        else if (CurrentProtocol == NULL || (wcscmp(CurrentProtocol, L"6") && wcscmp(CurrentProtocol, L"17")))
        {
            PrintId(IDS_ERR_PORT_PROTOCOL);
            return ERROR_SUPPRESS_OUTPUT;
        }
        else
            SetFieldList(Rule, L"RPort", Value);
    }

    if ((Value = ArgValue(Args, A_PROFILE)) != NULL)
    {
        if (!ParseProfiles(Value, &Mask))
            return InvalidValue(L"profile", Value);
        RemoveField(Rule, L"Profile");
        if (Mask != 7)
        {
            if (Mask & 1)
                AppendField(Rule, L"Profile", L"Domain", 6);
            if (Mask & 2)
                AppendField(Rule, L"Profile", L"Private", 7);
            if (Mask & 4)
                AppendField(Rule, L"Profile", L"Public", 6);
        }
    }

    if ((Value = ArgValue(Args, A_LOCALIP)) != NULL && !SetAddresses(Rule, TRUE, Value))
        return InvalidValue(L"localip", Value);
    if ((Value = ArgValue(Args, A_REMOTEIP)) != NULL && !SetAddresses(Rule, FALSE, Value))
        return InvalidValue(L"remoteip", Value);

    if ((Value = ArgValue(Args, A_PROGRAM)) != NULL)
        SetField(Rule, L"App", IsAny(Value) ? NULL : Value);

    if ((Value = ArgValue(Args, A_SERVICE)) != NULL)
        SetField(Rule, L"Svc", !_wcsicmp(Value, L"any") ? L"*" : Value);

    if ((Value = ArgValue(Args, A_DESCRIPTION)) != NULL)
    {
        if (wcschr(Value, L'|'))
            return InvalidValue(L"description", Value);
        SetField(Rule, L"Desc", Value[0] ? Value : NULL);
    }

    if ((Value = ArgValue(Args, A_INTERFACETYPE)) != NULL)
    {
        RemoveField(Rule, L"IFType");
        if (!_wcsicmp(Value, L"lan"))
            SetField(Rule, L"IFType", L"Lan");
        else if (!_wcsicmp(Value, L"wireless"))
            SetField(Rule, L"IFType", L"Wireless");
        else if (!_wcsicmp(Value, L"ras"))
            SetField(Rule, L"IFType", L"RemoteAccess");
        else if (!IsAny(Value))
            return InvalidValue(L"interfacetype", Value);
    }

    if ((Value = ArgValue(Args, A_EDGE)) != NULL)
    {
        RemoveField(Rule, L"Edge");
        RemoveField(Rule, L"Defer");
        if (!_wcsicmp(Value, L"yes"))
            SetField(Rule, L"Edge", L"TRUE");
        else if (!_wcsicmp(Value, L"deferapp"))
            SetField(Rule, L"Defer", L"App");
        else if (!_wcsicmp(Value, L"deferuser"))
            SetField(Rule, L"Defer", L"User");
        else if (_wcsicmp(Value, L"no"))
            return InvalidValue(L"edge", Value);
    }

    if ((Value = ArgValue(Args, A_SECURITY)) != NULL)
    {
        if (!_wcsicmp(Value, L"notrequired"))
            SetField(Rule, L"Security", NULL);
        else if (!_wcsicmp(Value, L"authenticate"))
            SetField(Rule, L"Security", L"Authenticate");
        else if (!_wcsicmp(Value, L"authenc"))
            SetField(Rule, L"Security", L"AuthenticateEncrypt");
        else if (!_wcsicmp(Value, L"authdynenc"))
            SetField(Rule, L"Security", L"AuthenticateWithEncryptionNegotiation");
        else if (!_wcsicmp(Value, L"authnoencap"))
            SetField(Rule, L"Security", L"AuthenticateNoEncapsulation");
        else
            return InvalidValue(L"security", Value);
    }

    return ERROR_SUCCESS;
}

/* Does Rule match the selection of delete/set/show? */
static BOOL
RuleMatches(_In_ const RULE *Rule, _In_ const ARGS *Args)
{
    PCWSTR Value, Stored;
    WCHAR Joined[1024];
    LONG Protocol;
    ULONG Mask;

    if ((Value = ArgValue(Args, A_NAME)) != NULL && _wcsicmp(Value, L"all") &&
        !TextMatches(GetField(Rule, L"Name"), Value))
        return FALSE;

    if ((Value = ArgValue(Args, A_GROUP)) != NULL && !TextMatches(GetField(Rule, L"EmbedCtxt"), Value))
        return FALSE;

    if ((Value = ArgValue(Args, A_DIR)) != NULL)
    {
        Stored = GetField(Rule, L"Dir");
        if (Stored == NULL || _wcsicmp(Stored, Value))
            return FALSE;
    }

    if ((Value = ArgValue(Args, A_PROFILE)) != NULL && ParseProfiles(Value, &Mask) && Mask != 7 &&
        !(RuleProfiles(Rule) & Mask))
        return FALSE;

    if ((Value = ArgValue(Args, A_PROGRAM)) != NULL)
    {
        Stored = GetField(Rule, L"App");
        if (Stored == NULL || _wcsicmp(Stored, Value))
            return FALSE;
    }

    if ((Value = ArgValue(Args, A_SERVICE)) != NULL)
    {
        Stored = GetField(Rule, L"Svc");
        if (Stored == NULL || _wcsicmp(Stored, !_wcsicmp(Value, L"any") ? L"*" : Value))
            return FALSE;
    }

    if ((Value = ArgValue(Args, A_PROTOCOL)) != NULL && ParseProtocol(Value, &Protocol) && Protocol >= 0)
    {
        Stored = GetField(Rule, L"Protocol");
        if (Stored == NULL || _wtol(Stored) != Protocol)
            return FALSE;
    }

    if ((Value = ArgValue(Args, A_LOCALPORT)) != NULL && !IsAny(Value))
    {
        if (!JoinField(Rule, L"LPort", Joined, ARRAYSIZE(Joined)) || _wcsicmp(Joined, Value))
            return FALSE;
    }

    if ((Value = ArgValue(Args, A_REMOTEPORT)) != NULL && !IsAny(Value))
    {
        if (!JoinField(Rule, L"RPort", Joined, ARRAYSIZE(Joined)) || _wcsicmp(Joined, Value))
            return FALSE;
    }

    if ((Value = ArgValue(Args, A_LOCALIP)) != NULL && !IsAny(Value))
    {
        if (!JoinField(Rule, wcschr(Value, L':') ? L"LA6" : L"LA4", Joined, ARRAYSIZE(Joined)) ||
            _wcsicmp(Joined, Value))
            return FALSE;
    }

    if ((Value = ArgValue(Args, A_REMOTEIP)) != NULL && !IsAny(Value))
    {
        if (!JoinField(Rule, wcschr(Value, L':') ? L"RA6" : L"RA4", Joined, ARRAYSIZE(Joined)) ||
            _wcsicmp(Joined, Value))
            return FALSE;
    }

    return TRUE;
}

/* ------------------------------------------------------------------------- */
/* Commands                                                                  */

static DWORD WINAPI
FirewallAddRule(LPCWSTR pwszMachine, LPWSTR *argv, DWORD dwCurrentIndex, DWORD dwArgCount,
                DWORD dwFlags, LPCVOID pvData, BOOL *pbDone)
{
    ARGS Args;
    PRULE Rule;
    HKEY Key;
    GUID Guid;
    DWORD Error;
    DWORD Index = dwCurrentIndex;

    if (!ParseArgs(argv, &Index, dwArgCount, &Args, FALSE) ||
        !ArgValue(&Args, A_NAME) || !ArgValue(&Args, A_DIR) || !ArgValue(&Args, A_ACTION) ||
        ArgValue(&Args, A_GROUP) || ArgValue(&Args, A_TYPE) || Args.Items[A_VERBOSE].Present)
        return ERROR_SHOW_USAGE;

    Rule = NewRule();
    if (Rule == NULL)
        return ReportError(ERROR_NOT_ENOUGH_MEMORY);

    /* Enabled unless told otherwise */
    SetField(Rule, L"Active", L"TRUE");

    Error = ApplyArgs(Rule, &Args);
    if (Error != ERROR_SUCCESS)
    {
        FreeRule(Rule);
        return Error;
    }

    if (FAILED(CoCreateGuid(&Guid)) || !StringFromGUID2(&Guid, Rule->ValueName, ARRAYSIZE(Rule->ValueName)))
    {
        FreeRule(Rule);
        return ReportError(ERROR_GEN_FAILURE);
    }

    Error = OpenRulesKey(TRUE, &Key);
    if (Error == ERROR_SUCCESS)
    {
        Error = StoreRule(Key, Rule);
        RegCloseKey(Key);
    }
    FreeRule(Rule);

    if (Error != ERROR_SUCCESS)
        return ReportError(Error);

    PrintId(IDS_OK);
    return ERROR_SUCCESS;
}

static DWORD WINAPI
FirewallDeleteRule(LPCWSTR pwszMachine, LPWSTR *argv, DWORD dwCurrentIndex, DWORD dwArgCount,
                   DWORD dwFlags, LPCVOID pvData, BOOL *pbDone)
{
    ARGS Args;
    RULE_SET Set;
    HKEY Key;
    DWORD Error, Deleted = 0, Index = dwCurrentIndex;
    ULONG i;

    if (!ParseArgs(argv, &Index, dwArgCount, &Args, FALSE) || !ArgValue(&Args, A_NAME) ||
        ArgValue(&Args, A_ACTION) || ArgValue(&Args, A_GROUP) || ArgValue(&Args, A_ENABLE) ||
        ArgValue(&Args, A_DESCRIPTION) || Args.Items[A_VERBOSE].Present)
        return ERROR_SHOW_USAGE;

    Error = OpenRulesKey(TRUE, &Key);
    if (Error != ERROR_SUCCESS)
        return ReportError(Error);

    Error = LoadRules(Key, &Set);
    if (Error != ERROR_SUCCESS)
    {
        RegCloseKey(Key);
        return ReportError(Error);
    }

    for (i = 0; i < Set.Count; i++)
    {
        if (!RuleMatches(Set.Rules[i], &Args))
            continue;
        Error = RegDeleteValueW(Key, Set.Rules[i]->ValueName);
        if (Error != ERROR_SUCCESS)
            break;
        Deleted++;
    }

    FreeRuleSet(&Set);
    RegCloseKey(Key);

    if (Error != ERROR_SUCCESS)
        return ReportError(Error);

    if (Deleted == 0)
    {
        PrintId(IDS_NO_MATCH);
        return ERROR_SUPPRESS_OUTPUT;
    }

    PrintId(IDS_DELETED, Deleted);
    PrintId(IDS_OK);
    return ERROR_SUCCESS;
}

static DWORD WINAPI
FirewallSetRule(LPCWSTR pwszMachine, LPWSTR *argv, DWORD dwCurrentIndex, DWORD dwArgCount,
                DWORD dwFlags, LPCVOID pvData, BOOL *pbDone)
{
    ARGS Select, New;
    RULE_SET Set;
    HKEY Key;
    DWORD Error, Updated = 0, Index = dwCurrentIndex;
    ULONG i;

    if (!ParseArgs(argv, &Index, dwArgCount, &Select, TRUE) || Index >= dwArgCount)
        return ERROR_SHOW_USAGE;
    /* A rule is chosen by name or by group, never both */
    if ((ArgValue(&Select, A_NAME) != NULL) == (ArgValue(&Select, A_GROUP) != NULL) ||
        ArgValue(&Select, A_ACTION) || ArgValue(&Select, A_ENABLE) || Select.Items[A_VERBOSE].Present)
        return ERROR_SHOW_USAGE;

    Index++; /* "new" */
    if (Index >= dwArgCount || !ParseArgs(argv, &Index, dwArgCount, &New, FALSE) ||
        ArgValue(&New, A_GROUP) || ArgValue(&New, A_TYPE) || New.Items[A_VERBOSE].Present)
        return ERROR_SHOW_USAGE;

    Error = OpenRulesKey(TRUE, &Key);
    if (Error != ERROR_SUCCESS)
        return ReportError(Error);

    Error = LoadRules(Key, &Set);
    if (Error != ERROR_SUCCESS)
    {
        RegCloseKey(Key);
        return ReportError(Error);
    }

    for (i = 0; i < Set.Count; i++)
    {
        if (!RuleMatches(Set.Rules[i], &Select))
            continue;
        Error = ApplyArgs(Set.Rules[i], &New);
        if (Error != ERROR_SUCCESS)
            break;
        Error = StoreRule(Key, Set.Rules[i]);
        if (Error != ERROR_SUCCESS)
        {
            Error = ReportError(Error);
            break;
        }
        Updated++;
    }

    FreeRuleSet(&Set);
    RegCloseKey(Key);

    if (Error != ERROR_SUCCESS)
        return Error;

    if (Updated == 0)
    {
        PrintId(IDS_NO_MATCH);
        return ERROR_SUPPRESS_OUTPUT;
    }

    PrintId(IDS_UPDATED, Updated);
    PrintId(IDS_OK);
    return ERROR_SUCCESS;
}

static VOID
ShowLine(_In_ PCWSTR Label, _In_ PCWSTR Value)
{
    PrintMessage(L"%-38s%s\n", Label, Value);
}

static VOID
ShowRule(_In_ const RULE *Rule, _In_ BOOL Verbose)
{
    WCHAR Resolved[512], Joined[1024], Number[16];
    PCWSTR Value, Protocol;
    ULONG Mask;

    PrintMessage(L"\n");
    ShowLine(L"Rule Name:", Resolve(GetField(Rule, L"Name"), Resolved, ARRAYSIZE(Resolved)));
    PrintMessage(L"----------------------------------------------------------------------\n");

    if (Verbose && (Value = GetField(Rule, L"Desc")) != NULL)
        ShowLine(L"Description:", Resolve(Value, Resolved, ARRAYSIZE(Resolved)));

    Value = GetField(Rule, L"Active");
    ShowLine(L"Enabled:", (Value && !_wcsicmp(Value, L"TRUE")) ? L"Yes" : L"No");

    Value = GetField(Rule, L"Dir");
    ShowLine(L"Direction:", (Value && !_wcsicmp(Value, L"Out")) ? L"Out" : L"In");

    Mask = RuleProfiles(Rule);
    Joined[0] = UNICODE_NULL;
    if (Mask & 1)
        StringCchCatW(Joined, ARRAYSIZE(Joined), L"Domain");
    if (Mask & 2)
        StringCchCatW(Joined, ARRAYSIZE(Joined), Joined[0] ? L",Private" : L"Private");
    if (Mask & 4)
        StringCchCatW(Joined, ARRAYSIZE(Joined), Joined[0] ? L",Public" : L"Public");
    ShowLine(L"Profiles:", Joined);

    ShowLine(L"Grouping:", Resolve(GetField(Rule, L"EmbedCtxt"), Resolved, ARRAYSIZE(Resolved)));

    Value = JoinField(Rule, L"LA4", Joined, ARRAYSIZE(Joined));
    ShowLine(L"LocalIP:", Value ? Value : L"Any");
    Value = JoinField(Rule, L"RA4", Joined, ARRAYSIZE(Joined));
    ShowLine(L"RemoteIP:", Value ? Value : L"Any");

    Value = GetField(Rule, L"Protocol");
    Protocol = ProtocolName(Value, Number);
    ShowLine(L"Protocol:", Protocol);
    if (Value && (!wcscmp(Value, L"6") || !wcscmp(Value, L"17")))
    {
        Value = JoinField(Rule, L"LPort", Joined, ARRAYSIZE(Joined));
        ShowLine(L"LocalPort:", Value ? Value : L"Any");
        Value = JoinField(Rule, L"RPort", Joined, ARRAYSIZE(Joined));
        ShowLine(L"RemotePort:", Value ? Value : L"Any");
    }

    if (GetField(Rule, L"Edge") && !_wcsicmp(GetField(Rule, L"Edge"), L"TRUE"))
        ShowLine(L"Edge traversal:", L"Yes");
    else if ((Value = GetField(Rule, L"Defer")) != NULL)
        ShowLine(L"Edge traversal:", !_wcsicmp(Value, L"User") ? L"Defer to user" : L"Defer to application");
    else
        ShowLine(L"Edge traversal:", L"No");

    if (Verbose)
    {
        if ((Value = GetField(Rule, L"App")) != NULL)
        {
            ExpandEnvironmentStringsW(Value, Joined, ARRAYSIZE(Joined));
            ShowLine(L"Program:", Joined);
        }
        if ((Value = GetField(Rule, L"Svc")) != NULL)
            ShowLine(L"Service:", !wcscmp(Value, L"*") ? L"Any" : Value);

        Value = GetField(Rule, L"IFType");
        ShowLine(L"InterfaceTypes:", Value ? (!_wcsicmp(Value, L"RemoteAccess") ? L"RAS" : Value) : L"Any");

        Value = GetField(Rule, L"Security");
        ShowLine(L"Security:", Value ? Value : L"NotRequired");
        ShowLine(L"Rule source:", L"Local Setting");
    }

    Value = GetField(Rule, L"Action");
    ShowLine(L"Action:", Value ? (!_wcsicmp(Value, L"ByPass") ? L"Bypass" : Value) : L"Allow");
}

static DWORD WINAPI
FirewallShowRule(LPCWSTR pwszMachine, LPWSTR *argv, DWORD dwCurrentIndex, DWORD dwArgCount,
                 DWORD dwFlags, LPCVOID pvData, BOOL *pbDone)
{
    ARGS Args;
    RULE_SET Set;
    HKEY Key;
    DWORD Error, Shown = 0, Index = dwCurrentIndex;
    ULONG i;

    if (!ParseArgs(argv, &Index, dwArgCount, &Args, FALSE) || !ArgValue(&Args, A_NAME))
        return ERROR_SHOW_USAGE;

    /* Rules added by programs at run time are not kept; there are only static ones */
    if (ArgValue(&Args, A_TYPE) && !_wcsicmp(ArgValue(&Args, A_TYPE), L"dynamic"))
    {
        PrintId(IDS_NO_MATCH);
        return ERROR_SUPPRESS_OUTPUT;
    }

    Set.Count = 0;
    Set.Rules = NULL;
    Error = OpenRulesKey(FALSE, &Key);
    if (Error == ERROR_SUCCESS)
    {
        Error = LoadRules(Key, &Set);
        RegCloseKey(Key);
    }
    else if (Error == ERROR_FILE_NOT_FOUND)
    {
        Error = ERROR_SUCCESS;
    }
    if (Error != ERROR_SUCCESS)
        return ReportError(Error);

    for (i = 0; i < Set.Count; i++)
    {
        if (!RuleMatches(Set.Rules[i], &Args))
            continue;
        ShowRule(Set.Rules[i], Args.Items[A_VERBOSE].Present);
        Shown++;
    }
    FreeRuleSet(&Set);

    if (Shown == 0)
    {
        PrintId(IDS_NO_MATCH);
        return ERROR_SUPPRESS_OUTPUT;
    }

    PrintId(IDS_OK);
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/* Registration                                                              */

static CMD_ENTRY FirewallAddCommands[] =
{
    { L"rule", FirewallAddRule, IDS_HLP_ADD_RULE, IDS_HLP_ADD_RULE_EX, 0, NULL }
};

static CMD_ENTRY FirewallDeleteCommands[] =
{
    { L"rule", FirewallDeleteRule, IDS_HLP_DELETE_RULE, IDS_HLP_DELETE_RULE_EX, 0, NULL }
};

static CMD_ENTRY FirewallSetCommands[] =
{
    { L"rule", FirewallSetRule, IDS_HLP_SET_RULE, IDS_HLP_SET_RULE_EX, 0, NULL }
};

static CMD_ENTRY FirewallShowCommands[] =
{
    { L"rule", FirewallShowRule, IDS_HLP_SHOW_RULE, IDS_HLP_SHOW_RULE_EX, 0, NULL }
};

static CMD_GROUP_ENTRY FirewallGroups[] =
{
    { L"add",    IDS_HLP_ADD,    ARRAYSIZE(FirewallAddCommands),    0, FirewallAddCommands,    NULL },
    { L"delete", IDS_HLP_DELETE, ARRAYSIZE(FirewallDeleteCommands), 0, FirewallDeleteCommands, NULL },
    { L"set",    IDS_HLP_SET,    ARRAYSIZE(FirewallSetCommands),    0, FirewallSetCommands,    NULL },
    { L"show",   IDS_HLP_SHOW,   ARRAYSIZE(FirewallShowCommands),   0, FirewallShowCommands,   NULL },
};

static DWORD WINAPI
AdvFirewallStart(_In_ const GUID *pguidParent, _In_ DWORD dwVersion)
{
    NS_CONTEXT_ATTRIBUTES Attributes;

    ZeroMemory(&Attributes, sizeof(Attributes));
    Attributes.dwVersion = 1;
    Attributes.pwszContext = L"advfirewall";
    Attributes.guidHelper = GUID_AUTHFWCFG_ADVFIREWALL;
    return RegisterContext(&Attributes);
}

static DWORD WINAPI
FirewallStart(_In_ const GUID *pguidParent, _In_ DWORD dwVersion)
{
    NS_CONTEXT_ATTRIBUTES Attributes;

    ZeroMemory(&Attributes, sizeof(Attributes));
    Attributes.dwVersion = 1;
    Attributes.pwszContext = L"firewall";
    Attributes.guidHelper = GUID_AUTHFWCFG_FIREWALL;
    Attributes.ulNumGroups = ARRAYSIZE(FirewallGroups);
    Attributes.pCmdGroups = FirewallGroups;
    return RegisterContext(&Attributes);
}

DWORD WINAPI
InitHelperDll(_In_ DWORD dwNetshVersion, _Out_ PVOID pReserved)
{
    NS_HELPER_ATTRIBUTES Helper;
    GUID Parent = GUID_AUTHFWCFG_ADVFIREWALL;
    DWORD Error;

    ZeroMemory(&Helper, sizeof(Helper));
    Helper.dwVersion = 1;
    Helper.guidHelper = GUID_AUTHFWCFG_ADVFIREWALL;
    Helper.pfnStart = AdvFirewallStart;
    Error = RegisterHelper(NULL, &Helper);
    if (Error != ERROR_SUCCESS)
        return Error;

    ZeroMemory(&Helper, sizeof(Helper));
    Helper.dwVersion = 1;
    Helper.guidHelper = GUID_AUTHFWCFG_FIREWALL;
    Helper.pfnStart = FirewallStart;
    return RegisterHelper(&Parent, &Helper);
}

BOOL WINAPI
DllMain(_In_ HINSTANCE hinstDLL, _In_ DWORD dwReason, _In_ LPVOID lpvReserved)
{
    if (dwReason == DLL_PROCESS_ATTACH)
    {
        hDllInstance = hinstDLL;
        DisableThreadLibraryCalls(hinstDLL);
    }
    return TRUE;
}

/* EOF */
