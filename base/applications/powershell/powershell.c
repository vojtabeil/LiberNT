/*
 * PROJECT:     LiberNT Windows PowerShell host
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     powershell.exe: runs the Windows PowerShell command line on PowerShell 7
 *
 * Programs and scripts written for Windows start "powershell.exe" from
 * %SystemRoot%\System32\WindowsPowerShell\v1.0 with the Windows PowerShell 5.1
 * command line (-NoProfile, -NonInteractive, -ExecutionPolicy, -Command,
 * -EncodedCommand, -File, -WindowStyle, ...). PowerShell 7 (pwsh.exe) accepts the
 * same parameters, so this host finds pwsh.exe and runs it with the caller's
 * command line unchanged: same standard handles, same console, same exit code.
 *
 * pwsh.exe is found the way its own MSI records it
 * (HKLM\SOFTWARE\Microsoft\PowerShellCore\InstalledVersions\*\InstallLocation,
 * highest SemanticVersion first), then in %ProgramFiles%\PowerShell\7.
 * PowerShell 7 is an optional component (System Tools > Optional Components).
 */

#include <windows.h>
#include <stdio.h>
#include <wchar.h>

#define PWSH_KEY L"SOFTWARE\\Microsoft\\PowerShellCore\\InstalledVersions"

/* Compares two dotted versions such as 7.7.0 and 7.10.1, ignoring any -preview suffix. */
static int CompareVersions(const WCHAR *a, const WCHAR *b)
{
    while (*a || *b)
    {
        unsigned long va = wcstoul(a, (WCHAR **)&a, 10);
        unsigned long vb = wcstoul(b, (WCHAR **)&b, 10);
        if (va != vb)
            return va < vb ? -1 : 1;
        if (*a != L'.' && *b != L'.')
            break;
        if (*a == L'.') a++;
        if (*b == L'.') b++;
    }
    return 0;
}

static BOOL FileExists(const WCHAR *path)
{
    DWORD attributes = GetFileAttributesW(path);
    return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_DIRECTORY);
}

/* The newest PowerShell 7 the MSI registered, as a full path to pwsh.exe. */
static BOOL FindRegisteredPwsh(WCHAR *path, DWORD cch)
{
    HKEY root;
    WCHAR best[64] = L"";
    DWORD index;
    BOOL found = FALSE;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, PWSH_KEY, 0, KEY_READ | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS)
        return FALSE;

    for (index = 0; ; index++)
    {
        WCHAR name[128], version[64], location[MAX_PATH], candidate[MAX_PATH];
        DWORD cchName = ARRAYSIZE(name), cb;
        HKEY key;

        if (RegEnumKeyExW(root, index, name, &cchName, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
            break;
        if (RegOpenKeyExW(root, name, 0, KEY_READ, &key) != ERROR_SUCCESS)
            continue;

        cb = sizeof(version);
        if (RegQueryValueExW(key, L"SemanticVersion", NULL, NULL, (BYTE *)version, &cb) != ERROR_SUCCESS)
            version[0] = L'0', version[1] = 0;
        cb = sizeof(location);
        if (RegQueryValueExW(key, L"InstallLocation", NULL, NULL, (BYTE *)location, &cb) == ERROR_SUCCESS)
        {
            size_t len;
            location[ARRAYSIZE(location) - 1] = 0;
            len = wcslen(location);
            _snwprintf(candidate, ARRAYSIZE(candidate), L"%s%spwsh.exe", location,
                       (len && location[len - 1] == L'\\') ? L"" : L"\\");
            candidate[ARRAYSIZE(candidate) - 1] = 0;
            if (FileExists(candidate) && (!found || CompareVersions(version, best) > 0))
            {
                wcsncpy(best, version, ARRAYSIZE(best) - 1);
                wcsncpy(path, candidate, cch - 1);
                path[cch - 1] = 0;
                found = TRUE;
            }
        }
        RegCloseKey(key);
    }

    RegCloseKey(root);
    return found;
}

static BOOL FindPwsh(WCHAR *path, DWORD cch)
{
    WCHAR expanded[MAX_PATH];

    if (FindRegisteredPwsh(path, cch))
        return TRUE;

    if (ExpandEnvironmentStringsW(L"%ProgramW6432%\\PowerShell\\7\\pwsh.exe", expanded, ARRAYSIZE(expanded)) &&
        FileExists(expanded))
    {
        wcsncpy(path, expanded, cch - 1);
        path[cch - 1] = 0;
        return TRUE;
    }
    if (ExpandEnvironmentStringsW(L"%ProgramFiles%\\PowerShell\\7\\pwsh.exe", expanded, ARRAYSIZE(expanded)) &&
        FileExists(expanded))
    {
        wcsncpy(path, expanded, cch - 1);
        path[cch - 1] = 0;
        return TRUE;
    }
    return FALSE;
}

/* The caller's arguments: the command line after the program name, exactly as given. */
static const WCHAR *SkipProgramName(const WCHAR *cmd)
{
    if (*cmd == L'"')
    {
        cmd++;
        while (*cmd && *cmd != L'"')
            cmd++;
        if (*cmd == L'"')
            cmd++;
    }
    else
    {
        while (*cmd && *cmd != L' ' && *cmd != L'\t')
            cmd++;
    }
    while (*cmd == L' ' || *cmd == L'\t')
        cmd++;
    return cmd;
}

static BOOL WINAPI IgnoreCtrl(DWORD type)
{
    /* The child shares the console and handles Ctrl+C itself. */
    return type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT;
}

int wmain(void)
{
    WCHAR pwsh[MAX_PATH];
    const WCHAR *args = SkipProgramName(GetCommandLineW());
    WCHAR *commandLine;
    size_t cch;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD exitCode = 1;

    if (!FindPwsh(pwsh, ARRAYSIZE(pwsh)))
    {
        fwprintf(stderr,
                 L"powershell.exe: PowerShell 7 is not installed. Install it from System Tools >"
                 L" Optional Components, or from https://github.com/PowerShell/PowerShell/releases.\n");
        return 1;
    }

    cch = wcslen(pwsh) + wcslen(args) + 4;
    commandLine = HeapAlloc(GetProcessHeap(), 0, cch * sizeof(WCHAR));
    if (!commandLine)
        return 1;
    _snwprintf(commandLine, cch, L"\"%s\"%s%s", pwsh, *args ? L" " : L"", args);
    commandLine[cch - 1] = 0;

    GetStartupInfoW(&si);
    si.cb = sizeof(si);
    si.lpReserved = NULL;
    si.lpReserved2 = NULL;
    si.cbReserved2 = 0;

    SetConsoleCtrlHandler(IgnoreCtrl, TRUE);

    if (!CreateProcessW(pwsh, commandLine, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi))
    {
        fwprintf(stderr, L"powershell.exe: cannot start %s (error %lu)\n", pwsh, GetLastError());
        HeapFree(GetProcessHeap(), 0, commandLine);
        return 1;
    }

    CloseHandle(pi.hThread);
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hProcess);
    HeapFree(GetProcessHeap(), 0, commandLine);
    return (int)exitCode;
}
