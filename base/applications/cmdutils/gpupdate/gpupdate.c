/*
 * PROJECT:     LiberNT Group Policy Update
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     gpupdate: applies the local Group Policy registry settings
 * COPYRIGHT:   Copyright 2026 LiberNT Project
 *
 * LiberNT has no Group Policy client service and cannot join a domain, so the
 * only policy there is to refresh is the local one:
 *   %SystemRoot%\System32\GroupPolicy\Machine\Registry.pol  -> HKEY_LOCAL_MACHINE
 *   %SystemRoot%\System32\GroupPolicy\User\Registry.pol     -> HKEY_CURRENT_USER
 * (the registry policy file format: "PReg", version 1, then
 * [key;value;type;size;data] records). The local security policy (password,
 * lockout, audit, user rights) is applied by secedit directly to SAM and LSA
 * and needs no refresh.
 */

#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#include <windef.h>
#include <winbase.h>
#include <winreg.h>
#include <strsafe.h>

#include <conutils.h>

#include "resource.h"

#define TARGET_COMPUTER 1
#define TARGET_USER     2

typedef struct _POL_READER
{
    const BYTE *Data;
    SIZE_T Size;
    SIZE_T Offset;
} POL_READER;

static BOOL
ReadChar(_Inout_ POL_READER *Reader, _In_ WCHAR Expected)
{
    WCHAR Char;

    if (Reader->Offset + sizeof(WCHAR) > Reader->Size)
        return FALSE;
    CopyMemory(&Char, Reader->Data + Reader->Offset, sizeof(WCHAR));
    if (Char != Expected)
        return FALSE;
    Reader->Offset += sizeof(WCHAR);
    return TRUE;
}

/* A zero-terminated string; returns a pointer into a copy */
static BOOL
ReadString(_Inout_ POL_READER *Reader, _Out_writes_(cchBuffer) PWSTR Buffer, _In_ SIZE_T cchBuffer)
{
    SIZE_T i = 0;
    WCHAR Char;

    for (;;)
    {
        if (Reader->Offset + sizeof(WCHAR) > Reader->Size || i + 1 >= cchBuffer)
            return FALSE;
        CopyMemory(&Char, Reader->Data + Reader->Offset, sizeof(WCHAR));
        Reader->Offset += sizeof(WCHAR);
        if (Char == UNICODE_NULL)
            break;
        Buffer[i++] = Char;
    }
    Buffer[i] = UNICODE_NULL;
    return TRUE;
}

static BOOL
ReadDword(_Inout_ POL_READER *Reader, _Out_ PDWORD Value)
{
    if (Reader->Offset + sizeof(DWORD) > Reader->Size)
        return FALSE;
    CopyMemory(Value, Reader->Data + Reader->Offset, sizeof(DWORD));
    Reader->Offset += sizeof(DWORD);
    return TRUE;
}

static VOID
DeleteAllValues(_In_ HKEY hKey)
{
    WCHAR Name[16384];
    DWORD cchName;

    for (;;)
    {
        cchName = ARRAYSIZE(Name);
        if (RegEnumValueW(hKey, 0, Name, &cchName, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
            break;
        if (RegDeleteValueW(hKey, Name) != ERROR_SUCCESS)
            break;
    }
}

/* Applies one registry policy file; returns the number of records not applied */
static ULONG
ApplyPolicyFile(_In_ PCWSTR Path, _In_ HKEY Root, _Out_ PULONG Applied)
{
    HANDLE File;
    DWORD Size, Read, Signature, Version, Type, DataSize;
    PBYTE Data;
    POL_READER Reader;
    WCHAR Key[1024], Value[1024];
    HKEY hKey;
    ULONG Failed = 0;
    LONG Error;
    PCWSTR Name;

    *Applied = 0;

    File = CreateFileW(Path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (File == INVALID_HANDLE_VALUE)
        return 0; /* no policy of this kind */

    Size = GetFileSize(File, NULL);
    Data = (Size != INVALID_FILE_SIZE) ? malloc(Size) : NULL;
    if (Data == NULL || !ReadFile(File, Data, Size, &Read, NULL) || Read != Size)
    {
        free(Data);
        CloseHandle(File);
        return 1;
    }
    CloseHandle(File);

    Reader.Data = Data;
    Reader.Size = Size;
    Reader.Offset = 0;

    if (!ReadDword(&Reader, &Signature) || Signature != 0x67655250 /* "PReg" */ ||
        !ReadDword(&Reader, &Version) || Version != 1)
    {
        free(Data);
        return 1;
    }

    while (Reader.Offset < Reader.Size)
    {
        PBYTE ValueData;

        if (!ReadChar(&Reader, L'[') ||
            !ReadString(&Reader, Key, ARRAYSIZE(Key)) || !ReadChar(&Reader, L';') ||
            !ReadString(&Reader, Value, ARRAYSIZE(Value)) || !ReadChar(&Reader, L';') ||
            !ReadDword(&Reader, &Type) || !ReadChar(&Reader, L';') ||
            !ReadDword(&Reader, &DataSize) || !ReadChar(&Reader, L';') ||
            Reader.Offset + DataSize > Reader.Size)
        {
            Failed++;
            break;
        }
        ValueData = (PBYTE)Reader.Data + Reader.Offset;
        Reader.Offset += DataSize;
        if (!ReadChar(&Reader, L']'))
        {
            Failed++;
            break;
        }

        Error = RegCreateKeyExW(Root, Key, 0, NULL, 0, KEY_SET_VALUE | KEY_QUERY_VALUE, NULL, &hKey, NULL);
        if (Error != ERROR_SUCCESS)
        {
            Failed++;
            continue;
        }

        if (Value[0] == UNICODE_NULL)
        {
            /* Only creates the key */
            Error = ERROR_SUCCESS;
        }
        else if (!_wcsnicmp(Value, L"**del.", 6))
        {
            Error = RegDeleteValueW(hKey, Value + 6);
            if (Error == ERROR_FILE_NOT_FOUND)
                Error = ERROR_SUCCESS;
        }
        else if (!_wcsicmp(Value, L"**delvals."))
        {
            DeleteAllValues(hKey);
            Error = ERROR_SUCCESS;
        }
        else if (!_wcsnicmp(Value, L"**soft.", 7))
        {
            /* Set only when the value does not exist yet */
            Name = Value + 7;
            if (RegQueryValueExW(hKey, Name, NULL, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND)
                Error = RegSetValueExW(hKey, Name, 0, Type, ValueData, DataSize);
            else
                Error = ERROR_SUCCESS;
        }
        else if (!_wcsnicmp(Value, L"**", 2))
        {
            /* **DeleteValues, **DeleteKeys, **SecureKey: not handled */
            Error = ERROR_NOT_SUPPORTED;
        }
        else
        {
            Error = RegSetValueExW(hKey, Value, 0, Type, ValueData, DataSize);
        }

        RegCloseKey(hKey);

        if (Error == ERROR_SUCCESS)
            (*Applied)++;
        else
            Failed++;
    }

    free(Data);
    return Failed;
}

static BOOL
RefreshTarget(_In_ ULONG Target)
{
    WCHAR Path[MAX_PATH];
    ULONG Applied, Failed;

    GetSystemDirectoryW(Path, ARRAYSIZE(Path));
    StringCchCatW(Path, ARRAYSIZE(Path),
                  (Target == TARGET_COMPUTER) ? L"\\GroupPolicy\\Machine\\Registry.pol"
                                              : L"\\GroupPolicy\\User\\Registry.pol");

    Failed = ApplyPolicyFile(Path, (Target == TARGET_COMPUTER) ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER,
                             &Applied);

    if (Failed != 0)
    {
        ConResPrintf(StdOut, (Target == TARGET_COMPUTER) ? IDS_COMPUTER_FAILED : IDS_USER_FAILED,
                     Failed, Path);
        return FALSE;
    }

    ConResPuts(StdOut, (Target == TARGET_COMPUTER) ? IDS_COMPUTER_DONE : IDS_USER_DONE);
    return TRUE;
}

int wmain(int argc, wchar_t *argv[])
{
    ULONG Targets = TARGET_COMPUTER | TARGET_USER;
    BOOL Ok = TRUE;
    int i;

    ConInitStdStreams();

    for (i = 1; i < argc; i++)
    {
        PCWSTR Arg = argv[i];

        if (Arg[0] != L'/' && Arg[0] != L'-')
            goto invalid;
        Arg++;

        if (!_wcsicmp(Arg, L"?"))
        {
            ConResPuts(StdOut, IDS_USAGE);
            return 0;
        }
        else if (!_wcsnicmp(Arg, L"target:", 7))
        {
            if (!_wcsicmp(Arg + 7, L"computer"))
                Targets = TARGET_COMPUTER;
            else if (!_wcsicmp(Arg + 7, L"user"))
                Targets = TARGET_USER;
            else
                goto invalid;
        }
        else if (!_wcsicmp(Arg, L"force") || !_wcsicmp(Arg, L"sync") ||
                 !_wcsnicmp(Arg, L"wait:", 5))
        {
            /* Everything is applied at once and synchronously */
        }
        else if (!_wcsicmp(Arg, L"logoff") || !_wcsicmp(Arg, L"boot"))
        {
            /* No policy here needs a logoff or a restart */
        }
        else
        {
            goto invalid;
        }
    }

    ConResPuts(StdOut, IDS_UPDATING);

    if (Targets & TARGET_COMPUTER)
        Ok = RefreshTarget(TARGET_COMPUTER) && Ok;
    if (Targets & TARGET_USER)
        Ok = RefreshTarget(TARGET_USER) && Ok;

    return Ok ? 0 : 1;

invalid:
    ConResPrintf(StdErr, IDS_INVALID_ARGUMENT, argv[i]);
    return 1;
}

/* EOF */
