/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Tests for find.exe on ANSI and UTF-16 text
 * COPYRIGHT:   Copyright 2026 Vojta Beil <vojtabeil@centrum.cz>
 */

#include "precomp.h"
#include <strsafe.h>

#define FIND_OUTPUT_SIZE 4096

static WCHAR FindRoot[MAX_PATH];

static DWORD
RunFind(PCWSTR Arguments, PCWSTR InputFile, PSTR Output)
{
    SECURITY_ATTRIBUTES Attributes = { sizeof(Attributes), NULL, TRUE };
    STARTUPINFOW Startup = { sizeof(Startup) };
    PROCESS_INFORMATION Process;
    WCHAR Command[MAX_PATH * 2], Path[MAX_PATH];
    HANDLE OutRead, OutWrite, Input = INVALID_HANDLE_VALUE;
    DWORD Chunk, Length, ExitCode = 0xdeadbeef;
    PSTR Src, Dst;

    Output[0] = 0;
    StringCchPrintfW(Command, _countof(Command), L"find.exe %s", Arguments);
    if (InputFile)
    {
        StringCchPrintfW(Path, _countof(Path), L"%s\\%s", FindRoot, InputFile);
        Input = CreateFileW(Path, GENERIC_READ, FILE_SHARE_READ, &Attributes, OPEN_EXISTING, 0, NULL);
        ok(Input != INVALID_HANDLE_VALUE, "CreateFile(%ls) failed: %lu\n", Path, GetLastError());
    }
    if (!CreatePipe(&OutRead, &OutWrite, &Attributes, 0))
        return ExitCode;
    SetHandleInformation(OutRead, HANDLE_FLAG_INHERIT, 0);
    Startup.dwFlags = STARTF_USESTDHANDLES;
    Startup.hStdInput = (Input != INVALID_HANDLE_VALUE) ? Input : GetStdHandle(STD_INPUT_HANDLE);
    Startup.hStdOutput = OutWrite;
    Startup.hStdError = OutWrite;
    if (!CreateProcessW(NULL, Command, NULL, NULL, TRUE, 0, NULL, FindRoot, &Startup, &Process))
    {
        ok(FALSE, "CreateProcess(%ls) failed: %lu\n", Command, GetLastError());
        CloseHandle(OutRead);
        CloseHandle(OutWrite);
        if (Input != INVALID_HANDLE_VALUE)
            CloseHandle(Input);
        return ExitCode;
    }
    CloseHandle(OutWrite);
    if (Input != INVALID_HANDLE_VALUE)
        CloseHandle(Input);
    for (Length = 0; Length < FIND_OUTPUT_SIZE - 1 &&
         ReadFile(OutRead, Output + Length, FIND_OUTPUT_SIZE - 1 - Length, &Chunk, NULL) && Chunk != 0;
         Length += Chunk);
    Output[Length] = 0;
    ok(WaitForSingleObject(Process.hProcess, 10000) == WAIT_OBJECT_0, "find.exe %ls did not exit\n", Arguments);
    GetExitCodeProcess(Process.hProcess, &ExitCode);
    CloseHandle(Process.hProcess);
    CloseHandle(Process.hThread);
    CloseHandle(OutRead);

    /* Compare without carriage returns */
    for (Src = Dst = Output; *Src; Src++)
    {
        if (*Src != '\r')
            *Dst++ = *Src;
    }
    *Dst = 0;
    return ExitCode;
}

static void
MakeFile(PCWSTR Name, const void *Data, DWORD Size)
{
    WCHAR Path[MAX_PATH];
    HANDLE File;
    DWORD Written;

    StringCchPrintfW(Path, _countof(Path), L"%s\\%s", FindRoot, Name);
    File = CreateFileW(Path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    ok(File != INVALID_HANDLE_VALUE, "CreateFile(%ls) failed: %lu\n", Path, GetLastError());
    if (File == INVALID_HANDLE_VALUE)
        return;
    ok(WriteFile(File, Data, Size, &Written, NULL) && Written == Size, "WriteFile(%ls) failed: %lu\n", Path, GetLastError());
    CloseHandle(File);
}

static void
RemoveFile(PCWSTR Name)
{
    WCHAR Path[MAX_PATH];

    StringCchPrintfW(Path, _countof(Path), L"%s\\%s", FindRoot, Name);
    DeleteFileW(Path);
}

START_TEST(find)
{
    static const WCHAR Unicode[] = L"\xFEFF" L"alpha one\r\nBeta two\r\ngamma three\r\nlast alpha";
    static const WCHAR UnicodeNoBom[] = L"alpha one\r\nBeta two\r\n";
    static const CHAR Ansi[] = "alpha one\r\nBeta two\r\nlast alpha\r\n";
    CHAR Output[FIND_OUTPUT_SIZE];
    WCHAR Temp[MAX_PATH];
    DWORD ExitCode;

    GetTempPathW(_countof(Temp), Temp);
    StringCchPrintfW(FindRoot, _countof(FindRoot), L"%sfind-%lu", Temp, GetCurrentProcessId());
    ok(CreateDirectoryW(FindRoot, NULL), "CreateDirectory(%ls) failed: %lu\n", FindRoot, GetLastError());
    MakeFile(L"u16.txt", Unicode, sizeof(Unicode) - sizeof(WCHAR));
    MakeFile(L"u16nobom.txt", UnicodeNoBom, sizeof(UnicodeNoBom) - sizeof(WCHAR));
    MakeFile(L"ansi.txt", Ansi, sizeof(Ansi) - 1);

    ExitCode = RunFind(L"\"alpha\" u16.txt", NULL, Output);
    ok(ExitCode == 0, "UTF-16 file: exit %lu\n", ExitCode);
    ok(!strcmp(Output, "\n---------- U16.TXT\nalpha one\nlast alpha\n"), "UTF-16 file: output '%s'\n", Output);

    ExitCode = RunFind(L"/c \"alpha\" u16.txt", NULL, Output);
    ok(ExitCode == 0, "UTF-16 count: exit %lu\n", ExitCode);
    ok(!strcmp(Output, "\n---------- U16.TXT: 2\n"), "UTF-16 count: output '%s'\n", Output);

    ExitCode = RunFind(L"/n /i \"BETA\" u16.txt", NULL, Output);
    ok(ExitCode == 0, "UTF-16 /n /i: exit %lu\n", ExitCode);
    ok(!strcmp(Output, "\n---------- U16.TXT\n[2]Beta two\n"), "UTF-16 /n /i: output '%s'\n", Output);

    ExitCode = RunFind(L"/c \"alpha\" u16nobom.txt", NULL, Output);
    ok(ExitCode == 0, "UTF-16 without BOM: exit %lu\n", ExitCode);
    ok(!strcmp(Output, "\n---------- U16NOBOM.TXT: 1\n"), "UTF-16 without BOM: output '%s'\n", Output);

    ExitCode = RunFind(L"\"alpha\"", L"u16.txt", Output);
    ok(ExitCode == 0, "UTF-16 stdin: exit %lu\n", ExitCode);
    ok(!strcmp(Output, "alpha one\nlast alpha\n"), "UTF-16 stdin: output '%s'\n", Output);

    ExitCode = RunFind(L"\"missing\" u16.txt", NULL, Output);
    ok(ExitCode == 1, "UTF-16 no match: exit %lu\n", ExitCode);
    ok(!strcmp(Output, "\n---------- U16.TXT\n"), "UTF-16 no match: output '%s'\n", Output);

    ExitCode = RunFind(L"/c \"alpha\" ansi.txt", NULL, Output);
    ok(ExitCode == 0, "ANSI count: exit %lu\n", ExitCode);
    ok(!strcmp(Output, "\n---------- ANSI.TXT: 2\n"), "ANSI count: output '%s'\n", Output);

    ExitCode = RunFind(L"/v \"alpha\"", L"ansi.txt", Output);
    ok(ExitCode == 0, "ANSI stdin /v: exit %lu\n", ExitCode);
    ok(!strcmp(Output, "Beta two\n"), "ANSI stdin /v: output '%s'\n", Output);

    RemoveFile(L"u16.txt");
    RemoveFile(L"u16nobom.txt");
    RemoveFile(L"ansi.txt");
    RemoveDirectoryW(FindRoot);
}
