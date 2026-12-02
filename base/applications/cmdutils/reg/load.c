/*
 * PROJECT:     LiberNT Registry Console Tool
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     REG LOAD and REG UNLOAD: mount a hive file under HKLM or HKU, and remove it
 * COPYRIGHT:   Copyright 2026 LiberNT Project
 *
 *   REG LOAD KeyName FileName      KeyName is HKLM\<name> or HKU\<name>
 *   REG UNLOAD KeyName
 *
 * As on Windows, the caller needs the backup and restore privileges (administrators
 * hold them); they are enabled for the call. Installers use this to change the
 * Default user profile (C:\Users\Default\NTUSER.DAT) for accounts created later.
 */

#include "reg.h"

static void enable_privilege(const WCHAR *name)
{
    HANDLE token;
    TOKEN_PRIVILEGES privileges;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return;
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(NULL, name, &privileges.Privileges[0].Luid))
        AdjustTokenPrivileges(token, FALSE, &privileges, 0, NULL, NULL);
    CloseHandle(token);
}

/* Windows prints the system message for the error, prefixed with "ERROR: " */
static int report_error(LONG error)
{
    WCHAR *message = NULL;

    if (FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ALLOCATE_BUFFER |
                       FORMAT_MESSAGE_IGNORE_INSERTS, NULL, error, 0, (WCHAR *)&message, 0, NULL) && message)
    {
        output_string(L"ERROR: %1", message);
        LocalFree(message);
    }
    else
    {
        output_string(L"ERROR: %1!lu!\n", (ULONG)error);
    }
    return 1;
}

/* Only HKLM\<name> and HKU\<name>, one level below the root, as on Windows */
static BOOL parse_hive_key(WCHAR *key, HKEY *root, WCHAR **name)
{
    if (!parse_registry_key(key, root, name))
        return FALSE;
    if ((*root != HKEY_LOCAL_MACHINE && *root != HKEY_USERS) || !*name || wcschr(*name, L'\\'))
    {
        output_message(STRING_INVALID_SYSTEM_KEY);
        return FALSE;
    }
    return TRUE;
}

int reg_load(int argc, WCHAR *argvW[])
{
    HKEY root;
    WCHAR *name;
    LONG error;

    if (argc != 4)
    {
        output_message(STRING_INVALID_SYNTAX);
        output_message(STRING_FUNC_HELP, wcsupr(argvW[1]));
        return 1;
    }

    if (!parse_hive_key(argvW[2], &root, &name))
        return 1;

    enable_privilege(SE_RESTORE_NAME);
    enable_privilege(SE_BACKUP_NAME);
    error = RegLoadKeyW(root, name, argvW[3]);
    if (error != ERROR_SUCCESS)
        return report_error(error);

    output_message(STRING_SUCCESS);
    return 0;
}

int reg_unload(int argc, WCHAR *argvW[])
{
    HKEY root;
    WCHAR *name;
    LONG error;

    if (argc != 3)
    {
        output_message(STRING_INVALID_SYNTAX);
        output_message(STRING_FUNC_HELP, wcsupr(argvW[1]));
        return 1;
    }

    if (!parse_hive_key(argvW[2], &root, &name))
        return 1;

    enable_privilege(SE_RESTORE_NAME);
    enable_privilege(SE_BACKUP_NAME);
    error = RegUnLoadKeyW(root, name);
    if (error != ERROR_SUCCESS)
        return report_error(error);

    output_message(STRING_SUCCESS);
    return 0;
}
