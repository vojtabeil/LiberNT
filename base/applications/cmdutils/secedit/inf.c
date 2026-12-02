/*
 * PROJECT:     LiberNT Security Configuration Editor
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Reading and writing security templates
 * COPYRIGHT:   Copyright 2026 LiberNT Project
 */

#include "secedit.h"

static PWSTR
DuplicateString(_In_ PCWSTR Text, _In_ SIZE_T Length)
{
    PWSTR Copy = malloc((Length + 1) * sizeof(WCHAR));

    if (Copy)
    {
        CopyMemory(Copy, Text, Length * sizeof(WCHAR));
        Copy[Length] = UNICODE_NULL;
    }
    return Copy;
}

VOID
InfInit(_Out_ PINF_FILE Inf)
{
    Inf->Count = 0;
    Inf->Sections = NULL;
}

VOID
InfFree(_Inout_ PINF_FILE Inf)
{
    SIZE_T i, j;

    for (i = 0; i < Inf->Count; i++)
    {
        for (j = 0; j < Inf->Sections[i].Count; j++)
        {
            free(Inf->Sections[i].Entries[j].Key);
            free(Inf->Sections[i].Entries[j].Value);
        }
        free(Inf->Sections[i].Entries);
        free(Inf->Sections[i].Name);
    }
    free(Inf->Sections);
    InfInit(Inf);
}

PINF_SECTION
InfFindSection(_In_ const INF_FILE *Inf, _In_ PCWSTR Name)
{
    SIZE_T i;

    for (i = 0; i < Inf->Count; i++)
    {
        if (!_wcsicmp(Inf->Sections[i].Name, Name))
            return &Inf->Sections[i];
    }
    return NULL;
}

PINF_SECTION
InfAddSection(_Inout_ PINF_FILE Inf, _In_ PCWSTR Name)
{
    PINF_SECTION Sections, Section = InfFindSection(Inf, Name);

    if (Section)
        return Section;

    Sections = realloc(Inf->Sections, (Inf->Count + 1) * sizeof(INF_SECTION));
    if (Sections == NULL)
    {
        /* Out of memory: there is nothing sensible to continue with */
        ConPuts(StdErr, L"Out of memory.\n");
        ExitProcess(1);
    }
    Inf->Sections = Sections;

    Section = &Inf->Sections[Inf->Count++];
    Section->Name = DuplicateString(Name, wcslen(Name));
    Section->Count = 0;
    Section->Entries = NULL;
    return Section;
}

PCWSTR
InfGetValue(_In_ const INF_SECTION *Section, _In_ PCWSTR Key)
{
    SIZE_T i;

    for (i = 0; i < Section->Count; i++)
    {
        if (!_wcsicmp(Section->Entries[i].Key, Key))
            return Section->Entries[i].Value;
    }
    return NULL;
}

VOID
InfSetValueRaw(_Inout_ PINF_SECTION Section, _In_ PCWSTR Key, _In_ PCWSTR Value, _In_ BOOL Spaced)
{
    PINF_ENTRY Entries;
    SIZE_T i;

    for (i = 0; i < Section->Count; i++)
    {
        if (!_wcsicmp(Section->Entries[i].Key, Key))
        {
            free(Section->Entries[i].Value);
            Section->Entries[i].Value = DuplicateString(Value, wcslen(Value));
            return;
        }
    }

    Entries = realloc(Section->Entries, (Section->Count + 1) * sizeof(INF_ENTRY));
    if (Entries == NULL)
    {
        ConPuts(StdErr, L"Out of memory.\n");
        ExitProcess(1);
    }
    Section->Entries = Entries;
    Section->Entries[Section->Count].Key = DuplicateString(Key, wcslen(Key));
    Section->Entries[Section->Count].Value = DuplicateString(Value, wcslen(Value));
    Section->Entries[Section->Count].Spaced = Spaced;
    Section->Count++;
}

VOID
InfSetValue(_Inout_ PINF_SECTION Section, _In_ PCWSTR Key, _In_ PCWSTR Value)
{
    InfSetValueRaw(Section, Key, Value, TRUE);
}

VOID
InfSetNumber(_Inout_ PINF_SECTION Section, _In_ PCWSTR Key, _In_ LONG Number)
{
    WCHAR Text[16];

    StringCchPrintfW(Text, ARRAYSIZE(Text), L"%ld", Number);
    InfSetValueRaw(Section, Key, Text, TRUE);
}

/* The entries of Section win over those already in Inf */
VOID
InfMergeSection(_Inout_ PINF_FILE Inf, _In_ const INF_SECTION *Section)
{
    PINF_SECTION Target = InfAddSection(Inf, Section->Name);
    SIZE_T i;

    for (i = 0; i < Section->Count; i++)
    {
        InfSetValueRaw(Target,
                       Section->Entries[i].Key,
                       Section->Entries[i].Value,
                       Section->Entries[i].Spaced);
    }
}

static PWSTR
TrimInPlace(_Inout_ PWSTR Start, _Inout_ PWSTR End)
{
    while (Start < End && (*Start == L' ' || *Start == L'\t'))
        Start++;
    while (End > Start && (End[-1] == L' ' || End[-1] == L'\t'))
        End--;
    *End = UNICODE_NULL;
    return Start;
}

/* UTF-16 (with BOM), UTF-8 (with or without BOM) or the ANSI code page */
static PWSTR
DecodeFile(_In_ PBYTE Data, _In_ DWORD Size)
{
    PWSTR Text;
    UINT CodePage = CP_ACP;
    int Chars;

    if (Size >= 2 && Data[0] == 0xFF && Data[1] == 0xFE)
    {
        Text = malloc(Size);
        if (Text)
        {
            CopyMemory(Text, Data + 2, Size - 2);
            Text[(Size - 2) / sizeof(WCHAR)] = UNICODE_NULL;
        }
        return Text;
    }

    if (Size >= 3 && Data[0] == 0xEF && Data[1] == 0xBB && Data[2] == 0xBF)
    {
        Data += 3;
        Size -= 3;
        CodePage = CP_UTF8;
    }
    else if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (PCSTR)Data, Size, NULL, 0) > 0)
    {
        CodePage = CP_UTF8;
    }

    Chars = MultiByteToWideChar(CodePage, 0, (PCSTR)Data, Size, NULL, 0);
    Text = malloc((Chars + 1) * sizeof(WCHAR));
    if (Text)
    {
        MultiByteToWideChar(CodePage, 0, (PCSTR)Data, Size, Text, Chars);
        Text[Chars] = UNICODE_NULL;
    }
    return Text;
}

DWORD
InfReadFile(_In_ PCWSTR Path, _Out_ PINF_FILE Inf)
{
    HANDLE File;
    DWORD Size, Read;
    PBYTE Data;
    PWSTR Text, Line, Next, End, Equals, Key, Value;
    PINF_SECTION Section = NULL;
    BOOL Spaced;

    InfInit(Inf);

    File = CreateFileW(Path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (File == INVALID_HANDLE_VALUE)
        return GetLastError();

    Size = GetFileSize(File, NULL);
    if (Size == INVALID_FILE_SIZE || Size > 16 * 1024 * 1024)
    {
        CloseHandle(File);
        return ERROR_INVALID_DATA;
    }

    Data = malloc(Size + 2);
    if (Data == NULL)
    {
        CloseHandle(File);
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    if (!ReadFile(File, Data, Size, &Read, NULL) || Read != Size)
    {
        DWORD Error = GetLastError();
        free(Data);
        CloseHandle(File);
        return Error ? Error : ERROR_READ_FAULT;
    }
    CloseHandle(File);

    Text = DecodeFile(Data, Size);
    free(Data);
    if (Text == NULL)
        return ERROR_NOT_ENOUGH_MEMORY;

    for (Line = Text; Line && *Line; Line = Next)
    {
        End = Line;
        while (*End && *End != L'\r' && *End != L'\n')
            End++;
        Next = End;
        while (*Next == L'\r' || *Next == L'\n')
            Next++;

        Line = TrimInPlace(Line, End);
        if (*Line == UNICODE_NULL || *Line == L';')
            continue;

        if (*Line == L'[')
        {
            PWSTR Close = wcschr(Line, L']');
            if (Close == NULL)
                continue;
            *Close = UNICODE_NULL;
            Section = InfAddSection(Inf, TrimInPlace(Line + 1, Close));
            continue;
        }

        if (Section == NULL)
            continue;

        Equals = wcschr(Line, L'=');
        if (Equals == NULL)
        {
            InfSetValueRaw(Section, Line, L"", FALSE);
            continue;
        }

        Spaced = (Equals > Line && Equals[-1] == L' ') || Equals[1] == L' ';
        *Equals = UNICODE_NULL;
        Key = TrimInPlace(Line, Equals);
        Value = TrimInPlace(Equals + 1, Equals + 1 + wcslen(Equals + 1));
        InfSetValueRaw(Section, Key, Value, Spaced);
    }

    free(Text);
    return ERROR_SUCCESS;
}

static BOOL
WriteText(_In_ HANDLE File, _In_ PCWSTR Text)
{
    DWORD Written, Size = (DWORD)(wcslen(Text) * sizeof(WCHAR));

    return WriteFile(File, Text, Size, &Written, NULL) && Written == Size;
}

DWORD
InfWriteFile(_In_ PCWSTR Path, _In_ const INF_FILE *Inf)
{
    static const BYTE Bom[2] = { 0xFF, 0xFE };
    HANDLE File;
    DWORD Written;
    SIZE_T i, j;
    BOOL Ok;

    File = CreateFileW(Path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (File == INVALID_HANDLE_VALUE)
        return GetLastError();

    Ok = WriteFile(File, Bom, sizeof(Bom), &Written, NULL);
    for (i = 0; Ok && i < Inf->Count; i++)
    {
        const INF_SECTION *Section = &Inf->Sections[i];

        Ok = WriteText(File, L"[") && WriteText(File, Section->Name) && WriteText(File, L"]\r\n");
        for (j = 0; Ok && j < Section->Count; j++)
        {
            Ok = WriteText(File, Section->Entries[j].Key) &&
                 WriteText(File, Section->Entries[j].Spaced ? L" = " : L"=") &&
                 WriteText(File, Section->Entries[j].Value) &&
                 WriteText(File, L"\r\n");
        }
    }

    if (!Ok)
    {
        DWORD Error = GetLastError();
        CloseHandle(File);
        return Error ? Error : ERROR_WRITE_FAULT;
    }

    CloseHandle(File);
    return ERROR_SUCCESS;
}
