/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Test that NetUserAdd makes a new account a member of the Users alias
 * COPYRIGHT:   Copyright 2026 LiberNT contributors
 */

#include <apitest.h>

#define WIN32_NO_STATUS
#include <windef.h>
#include <winbase.h>
#include <lmcons.h>
#include <lmaccess.h>
#include <lmapibuf.h>
#include <lmerr.h>

static const WCHAR TestUser[] = L"NetUserAddTst";

static BOOL
IsInBuiltinUsers(PCWSTR User)
{
    LOCALGROUP_USERS_INFO_0 *Groups = NULL;
    BYTE UsersSid[SECURITY_MAX_SID_SIZE];
    DWORD Size = sizeof(UsersSid), Read = 0, Total = 0, i;
    NET_API_STATUS Status;
    BOOL Found = FALSE;

    if (!CreateWellKnownSid(WinBuiltinUsersSid, NULL, (PSID)UsersSid, &Size))
        return FALSE;

    Status = NetUserGetLocalGroups(NULL, User, 0, 0, (LPBYTE *)&Groups, MAX_PREFERRED_LENGTH, &Read, &Total);
    ok(Status == NERR_Success, "NetUserGetLocalGroups failed: %lu\n", Status);
    for (i = 0; Status == NERR_Success && i < Read; i++)
    {
        BYTE Sid[SECURITY_MAX_SID_SIZE];
        WCHAR Domain[DNLEN + 1];
        DWORD SidSize = sizeof(Sid), DomainSize = ARRAYSIZE(Domain);
        SID_NAME_USE Use;

        if (LookupAccountNameW(NULL, Groups[i].lgrui0_name, (PSID)Sid, &SidSize, Domain, &DomainSize, &Use) &&
            EqualSid((PSID)Sid, (PSID)UsersSid))
        {
            Found = TRUE;
        }
    }
    if (Groups)
        NetApiBufferFree(Groups);
    return Found;
}

START_TEST(NetUserAdd)
{
    USER_INFO_1 Info = { 0 };
    NET_API_STATUS Status;
    DWORD Error = 0;

    NetUserDel(NULL, TestUser);

    Info.usri1_name = (LPWSTR)TestUser;
    Info.usri1_password = (LPWSTR)L"Rfix!Passw0rd";
    Info.usri1_priv = USER_PRIV_USER;
    Info.usri1_flags = UF_SCRIPT | UF_DONT_EXPIRE_PASSWD;

    Status = NetUserAdd(NULL, 1, (LPBYTE)&Info, &Error);
    if (Status == ERROR_ACCESS_DENIED)
    {
        skip("NetUserAdd needs an administrator\n");
        return;
    }
    ok(Status == NERR_Success, "NetUserAdd failed: %lu (parameter %lu)\n", Status, Error);
    if (Status != NERR_Success)
        return;

    /* As on Windows, the new account is a member of BUILTIN\Users */
    ok(IsInBuiltinUsers(TestUser), "%ls is not a member of Users\n", TestUser);

    Status = NetUserDel(NULL, TestUser);
    ok(Status == NERR_Success, "NetUserDel failed: %lu\n", Status);
}
