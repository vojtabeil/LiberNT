/*
 * PROJECT:     LiberNT Security Configuration Editor
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     secedit: export, import, validate and configure the local
 *              security policy from security templates (.inf)
 * COPYRIGHT:   Copyright 2026 LiberNT Project
 *
 * The settings are read from and written to the real stores of the system:
 *   [System Access]    the SAM account domain (password, lockout and logoff
 *                      policy) and the built-in Administrator and Guest accounts
 *   [Event Audit]      the LSA audit policy
 *   [Privilege Rights] the LSA account rights
 *   [Registry Values]  the registry
 * A "security database" (/db) is a security template file that collects the
 * templates imported into it; it is LiberNT's own format.
 */

#include "secedit.h"

/* ------------------------------------------------------------------------- */
/* Areas                                                                     */

#define AREA_SECURITYPOLICY 0x01
#define AREA_GROUP_MGMT     0x02
#define AREA_USER_RIGHTS    0x04
#define AREA_REGKEYS        0x08
#define AREA_FILESTORE      0x10
#define AREA_SERVICES       0x20
#define AREA_ALL            0x3F

static const struct
{
    PCWSTR Name;
    ULONG Area;
} AreaNames[] =
{
    { L"SECURITYPOLICY", AREA_SECURITYPOLICY },
    { L"GROUP_MGMT",     AREA_GROUP_MGMT },
    { L"USER_RIGHTS",    AREA_USER_RIGHTS },
    { L"REGKEYS",        AREA_REGKEYS },
    { L"FILESTORE",      AREA_FILESTORE },
    { L"SERVICES",       AREA_SERVICES },
};

static const struct
{
    PCWSTR Section;
    ULONG Area;
} SectionAreas[] =
{
    { L"System Access",           AREA_SECURITYPOLICY },
    { L"Event Audit",             AREA_SECURITYPOLICY },
    { L"Registry Values",         AREA_SECURITYPOLICY },
    { L"System Log",              AREA_SECURITYPOLICY },
    { L"Security Log",            AREA_SECURITYPOLICY },
    { L"Application Log",         AREA_SECURITYPOLICY },
    { L"Kerberos Policy",         AREA_SECURITYPOLICY },
    { L"Privilege Rights",        AREA_USER_RIGHTS },
    { L"Group Membership",        AREA_GROUP_MGMT },
    { L"Registry Keys",           AREA_REGKEYS },
    { L"File Security",           AREA_FILESTORE },
    { L"Service General Setting", AREA_SERVICES },
};

static ULONG
AreaOfSection(_In_ PCWSTR Section)
{
    SIZE_T i;

    for (i = 0; i < ARRAYSIZE(SectionAreas); i++)
    {
        if (!_wcsicmp(SectionAreas[i].Section, Section))
            return SectionAreas[i].Area;
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Log                                                                       */

static FILE *LogFile = NULL;
static WCHAR LogPath[MAX_PATH];
static BOOL LogPathGiven = FALSE;
static ULONG Warnings = 0;
static ULONG Errors = 0;

static VOID
OpenLog(_In_opt_ PCWSTR Path, _In_ PCWSTR Operation)
{
    WCHAR Directory[MAX_PATH];
    SYSTEMTIME Now;

    if (Path)
    {
        GetFullPathNameW(Path, ARRAYSIZE(LogPath), LogPath, NULL);
        LogPathGiven = TRUE;
    }
    else
    {
        GetWindowsDirectoryW(Directory, ARRAYSIZE(Directory));
        StringCchCatW(Directory, ARRAYSIZE(Directory), L"\\security");
        CreateDirectoryW(Directory, NULL);
        StringCchCatW(Directory, ARRAYSIZE(Directory), L"\\logs");
        CreateDirectoryW(Directory, NULL);
        StringCchPrintfW(LogPath, ARRAYSIZE(LogPath), L"%s\\scesrv.log", Directory);
    }

    LogFile = _wfopen(LogPath, L"a");
    if (LogFile == NULL)
        return;

    GetLocalTime(&Now);
    fwprintf(LogFile, L"----------------------------------------------------------------------\n");
    fwprintf(LogFile, L"%04u-%02u-%02u %02u:%02u:%02u  secedit %s\n",
             Now.wYear, Now.wMonth, Now.wDay, Now.wHour, Now.wMinute, Now.wSecond, Operation);
}

static VOID
LogLine(_In_ PCWSTR Format, ...)
{
    va_list Args;

    if (LogFile == NULL)
        return;

    va_start(Args, Format);
    vfwprintf(LogFile, Format, Args);
    va_end(Args);
    fputwc(L'\n', LogFile);
}

#define LogWarning(...) do { Warnings++; LogLine(L"Warning: " __VA_ARGS__); } while (0)
#define LogError(...)   do { Errors++;   LogLine(L"Error: " __VA_ARGS__); } while (0)

static VOID
CloseLog(VOID)
{
    if (LogFile == NULL)
        return;

    LogLine(L"Result: %lu error(s), %lu warning(s).", Errors, Warnings);
    fclose(LogFile);
    LogFile = NULL;
}

/* ------------------------------------------------------------------------- */
/* The account domain                                                        */

static PSID AccountDomainSid = NULL;

static BOOL
GetAccountDomainSid(VOID)
{
    LSA_OBJECT_ATTRIBUTES ObjectAttributes;
    LSA_HANDLE PolicyHandle;
    PPOLICY_ACCOUNT_DOMAIN_INFO Info = NULL;
    NTSTATUS Status;
    DWORD Length;

    if (AccountDomainSid)
        return TRUE;

    ZeroMemory(&ObjectAttributes, sizeof(ObjectAttributes));
    Status = LsaOpenPolicy(NULL, &ObjectAttributes, POLICY_VIEW_LOCAL_INFORMATION, &PolicyHandle);
    if (!NT_SUCCESS(Status))
    {
        LogError(L"LsaOpenPolicy failed: %lu.", LsaNtStatusToWinError(Status));
        return FALSE;
    }

    Status = LsaQueryInformationPolicy(PolicyHandle, PolicyAccountDomainInformation, (PVOID *)&Info);
    LsaClose(PolicyHandle);
    if (!NT_SUCCESS(Status))
    {
        LogError(L"Reading the account domain failed: %lu.", LsaNtStatusToWinError(Status));
        return FALSE;
    }

    Length = GetLengthSid(Info->DomainSid);
    AccountDomainSid = malloc(Length);
    if (AccountDomainSid)
        CopySid(Length, AccountDomainSid, Info->DomainSid);
    LsaFreeMemory(Info);

    return AccountDomainSid != NULL;
}

static NTSTATUS
OpenAccountDomain(
    _In_ ACCESS_MASK DesiredAccess,
    _Out_ PSAM_HANDLE ServerHandle,
    _Out_ PSAM_HANDLE DomainHandle)
{
    NTSTATUS Status;

    *ServerHandle = NULL;
    *DomainHandle = NULL;

    if (!GetAccountDomainSid())
        return STATUS_UNSUCCESSFUL;

    Status = SamConnect(NULL, ServerHandle, SAM_SERVER_CONNECT | SAM_SERVER_LOOKUP_DOMAIN, NULL);
    if (!NT_SUCCESS(Status))
        return Status;

    Status = SamOpenDomain(*ServerHandle, DesiredAccess, AccountDomainSid, DomainHandle);
    if (!NT_SUCCESS(Status))
    {
        SamCloseHandle(*ServerHandle);
        *ServerHandle = NULL;
    }
    return Status;
}

/* The domain SID plus one RID */
static PSID
MakeAccountSid(_In_ ULONG Rid)
{
    UCHAR Count;
    PSID Sid;
    DWORD Length;

    if (!GetAccountDomainSid())
        return NULL;

    Count = *GetSidSubAuthorityCount(AccountDomainSid);
    Length = GetSidLengthRequired(Count + 1);
    Sid = malloc(Length);
    if (Sid == NULL)
        return NULL;

    InitializeSid(Sid, GetSidIdentifierAuthority(AccountDomainSid), Count + 1);
    for (UCHAR i = 0; i < Count; i++)
        *GetSidSubAuthority(Sid, i) = *GetSidSubAuthority(AccountDomainSid, i);
    *GetSidSubAuthority(Sid, Count) = Rid;
    return Sid;
}

static BOOL
GetAccountNameByRid(_In_ ULONG Rid, _Out_writes_(cchName) PWSTR Name, _In_ DWORD cchName)
{
    WCHAR Domain[DNLEN + 1];
    DWORD cchDomain = ARRAYSIZE(Domain);
    SID_NAME_USE Use;
    PSID Sid = MakeAccountSid(Rid);
    BOOL Result;

    if (Sid == NULL)
        return FALSE;
    Result = LookupAccountSidW(NULL, Sid, Name, &cchName, Domain, &cchDomain, &Use);
    free(Sid);
    return Result;
}

/* ------------------------------------------------------------------------- */
/* Time conversions of SAM policy values                                     */

#define TICKS_PER_DAY    (864000000000LL)
#define TICKS_PER_MINUTE (600000000LL)
#define SAM_NEVER        ((LONGLONG)0x8000000000000000ULL)

/* SAM stores intervals as negative 100ns counts; "never" is the minimum value */
static LONG
IntervalToUnits(_In_ LONGLONG Interval, _In_ LONGLONG TicksPerUnit)
{
    if (Interval == SAM_NEVER)
        return -1;
    if (Interval < 0)
        Interval = -Interval;
    return (LONG)(Interval / TicksPerUnit);
}

static LONGLONG
UnitsToInterval(_In_ LONG Units, _In_ LONGLONG TicksPerUnit)
{
    if (Units < 0)
        return SAM_NEVER;
    return -(LONGLONG)Units * TicksPerUnit;
}

/* ------------------------------------------------------------------------- */
/* [System Access]                                                           */

static const PCWSTR SystemAccessKeys[] =
{
    L"MinimumPasswordAge",
    L"MaximumPasswordAge",
    L"MinimumPasswordLength",
    L"PasswordComplexity",
    L"PasswordHistorySize",
    L"LockoutBadCount",
    L"ResetLockoutCount",
    L"LockoutDuration",
    L"RequireLogonToChangePassword",
    L"ForceLogoffWhenHourExpire",
    L"NewAdministratorName",
    L"NewGuestName",
    L"ClearTextPassword",
    L"EnableAdminAccount",
    L"EnableGuestAccount",
};

static BOOL
ReadSystemAccess(_Inout_ PINF_FILE Inf)
{
    SAM_HANDLE ServerHandle, DomainHandle;
    PDOMAIN_PASSWORD_INFORMATION Password = NULL;
    PDOMAIN_LOGOFF_INFORMATION Logoff = NULL;
    PDOMAIN_LOCKOUT_INFORMATION Lockout = NULL;
    PUSER_INFO_1 UserInfo;
    WCHAR Value[UNLEN + 3], Name[UNLEN + 1];
    PINF_SECTION Section;
    NTSTATUS Status;
    ULONG Rid;

    Status = OpenAccountDomain(DOMAIN_READ_PASSWORD_PARAMETERS | DOMAIN_READ_OTHER_PARAMETERS,
                               &ServerHandle, &DomainHandle);
    if (!NT_SUCCESS(Status))
    {
        LogError(L"Opening the SAM account domain failed: %lu.", RtlNtStatusToDosError(Status));
        return FALSE;
    }

    Section = InfAddSection(Inf, L"System Access");

    Status = SamQueryInformationDomain(DomainHandle, DomainPasswordInformation, (PVOID *)&Password);
    if (NT_SUCCESS(Status))
    {
        InfSetNumber(Section, L"MinimumPasswordAge",
                     IntervalToUnits(Password->MinPasswordAge.QuadPart, TICKS_PER_DAY));
        InfSetNumber(Section, L"MaximumPasswordAge",
                     IntervalToUnits(Password->MaxPasswordAge.QuadPart, TICKS_PER_DAY));
        InfSetNumber(Section, L"MinimumPasswordLength", Password->MinPasswordLength);
        InfSetNumber(Section, L"PasswordComplexity",
                     (Password->PasswordProperties & DOMAIN_PASSWORD_COMPLEX) ? 1 : 0);
        InfSetNumber(Section, L"PasswordHistorySize", Password->PasswordHistoryLength);
    }
    else
    {
        LogError(L"Reading the password policy failed: %lu.", RtlNtStatusToDosError(Status));
    }

    Status = SamQueryInformationDomain(DomainHandle, DomainLockoutInformation, (PVOID *)&Lockout);
    if (NT_SUCCESS(Status))
    {
        InfSetNumber(Section, L"LockoutBadCount", Lockout->LockoutThreshold);
        InfSetNumber(Section, L"ResetLockoutCount",
                     IntervalToUnits(Lockout->LockoutObservationWindow.QuadPart, TICKS_PER_MINUTE));
        InfSetNumber(Section, L"LockoutDuration",
                     IntervalToUnits(Lockout->LockoutDuration.QuadPart, TICKS_PER_MINUTE));
    }
    else
    {
        LogError(L"Reading the lockout policy failed: %lu.", RtlNtStatusToDosError(Status));
    }

    if (Password)
    {
        InfSetNumber(Section, L"RequireLogonToChangePassword",
                     (Password->PasswordProperties & DOMAIN_PASSWORD_NO_ANON_CHANGE) ? 1 : 0);
    }

    Status = SamQueryInformationDomain(DomainHandle, DomainLogoffInformation, (PVOID *)&Logoff);
    if (NT_SUCCESS(Status))
    {
        InfSetNumber(Section, L"ForceLogoffWhenHourExpire",
                     (Logoff->ForceLogoff.QuadPart == SAM_NEVER) ? 0 : 1);
    }
    else
    {
        LogError(L"Reading the logoff policy failed: %lu.", RtlNtStatusToDosError(Status));
    }

    /* The built-in accounts by RID, whatever they are called now */
    for (Rid = DOMAIN_USER_RID_ADMIN; Rid <= DOMAIN_USER_RID_GUEST; Rid++)
    {
        if (!GetAccountNameByRid(Rid, Name, ARRAYSIZE(Name)))
            continue;
        StringCchPrintfW(Value, ARRAYSIZE(Value), L"\"%s\"", Name);
        InfSetValue(Section, (Rid == DOMAIN_USER_RID_ADMIN) ? L"NewAdministratorName" : L"NewGuestName", Value);
    }

    if (Password)
    {
        InfSetNumber(Section, L"ClearTextPassword",
                     (Password->PasswordProperties & DOMAIN_PASSWORD_STORE_CLEARTEXT) ? 1 : 0);
    }

    for (Rid = DOMAIN_USER_RID_ADMIN; Rid <= DOMAIN_USER_RID_GUEST; Rid++)
    {
        if (!GetAccountNameByRid(Rid, Name, ARRAYSIZE(Name)))
            continue;
        if (NetUserGetInfo(NULL, Name, 1, (LPBYTE *)&UserInfo) != NERR_Success)
            continue;
        InfSetNumber(Section, (Rid == DOMAIN_USER_RID_ADMIN) ? L"EnableAdminAccount" : L"EnableGuestAccount",
                     (UserInfo->usri1_flags & UF_ACCOUNTDISABLE) ? 0 : 1);
        NetApiBufferFree(UserInfo);
    }

    if (Password)
        SamFreeMemory(Password);
    if (Lockout)
        SamFreeMemory(Lockout);
    if (Logoff)
        SamFreeMemory(Logoff);
    SamCloseHandle(DomainHandle);
    SamCloseHandle(ServerHandle);
    return TRUE;
}

static BOOL
GetTemplateNumber(_In_ PINF_SECTION Section, _In_ PCWSTR Key, _Out_ LONG *Number, _Inout_ PBOOL Any)
{
    PCWSTR Value = InfGetValue(Section, Key);
    PWSTR End;

    if (Value == NULL)
        return FALSE;

    *Number = wcstol(Value, &End, 10);
    while (*End == L' ' || *End == L'\t')
        End++;
    if (End == Value || *End != UNICODE_NULL)
    {
        LogError(L"[System Access] %s = %s is not a number.", Key, Value);
        return FALSE;
    }

    *Any = TRUE;
    return TRUE;
}

static VOID
ApplyBuiltinAccount(_In_ PINF_SECTION Section, _In_ ULONG Rid)
{
    WCHAR Name[UNLEN + 1], NewName[UNLEN + 1];
    PCWSTR Value, Key;
    USER_INFO_0 Info0;
    USER_INFO_1008 Info1008;
    PUSER_INFO_1 UserInfo;
    NET_API_STATUS ApiStatus;
    LONG Enable;
    BOOL Any = FALSE;
    SIZE_T Length;

    if (!GetAccountNameByRid(Rid, Name, ARRAYSIZE(Name)))
        return;

    /* Rename */
    Key = (Rid == DOMAIN_USER_RID_ADMIN) ? L"NewAdministratorName" : L"NewGuestName";
    Value = InfGetValue(Section, Key);
    if (Value)
    {
        StringCchCopyW(NewName, ARRAYSIZE(NewName), (*Value == L'"') ? Value + 1 : Value);
        Length = wcslen(NewName);
        if (Length && NewName[Length - 1] == L'"')
            NewName[Length - 1] = UNICODE_NULL;

        if (NewName[0] && _wcsicmp(NewName, Name) != 0)
        {
            Info0.usri0_name = NewName;
            ApiStatus = NetUserSetInfo(NULL, Name, 0, (LPBYTE)&Info0, NULL);
            if (ApiStatus == NERR_Success)
            {
                LogLine(L"Renamed account %s to %s.", Name, NewName);
                StringCchCopyW(Name, ARRAYSIZE(Name), NewName);
            }
            else
            {
                LogError(L"Renaming account %s to %s failed: %lu.", Name, NewName, ApiStatus);
            }
        }
    }

    /* Enable or disable */
    Key = (Rid == DOMAIN_USER_RID_ADMIN) ? L"EnableAdminAccount" : L"EnableGuestAccount";
    if (!GetTemplateNumber(Section, Key, &Enable, &Any))
        return;

    if (NetUserGetInfo(NULL, Name, 1, (LPBYTE *)&UserInfo) != NERR_Success)
    {
        LogError(L"Reading account %s failed.", Name);
        return;
    }

    Info1008.usri1008_flags = UserInfo->usri1_flags;
    if (Enable)
        Info1008.usri1008_flags &= ~UF_ACCOUNTDISABLE;
    else
        Info1008.usri1008_flags |= UF_ACCOUNTDISABLE;

    if (Info1008.usri1008_flags != UserInfo->usri1_flags)
    {
        ApiStatus = NetUserSetInfo(NULL, Name, 1008, (LPBYTE)&Info1008, NULL);
        if (ApiStatus == NERR_Success)
            LogLine(L"Account %s %s.", Name, Enable ? L"enabled" : L"disabled");
        else
            LogError(L"Changing account %s failed: %lu.", Name, ApiStatus);
    }

    NetApiBufferFree(UserInfo);
}

static VOID
ApplySystemAccess(_In_ PINF_SECTION Section)
{
    SAM_HANDLE ServerHandle, DomainHandle;
    PDOMAIN_PASSWORD_INFORMATION Password = NULL;
    PDOMAIN_LOGOFF_INFORMATION Logoff = NULL;
    PDOMAIN_LOCKOUT_INFORMATION Lockout = NULL;
    DOMAIN_PASSWORD_INFORMATION NewPassword;
    DOMAIN_LOGOFF_INFORMATION NewLogoff;
    DOMAIN_LOCKOUT_INFORMATION NewLockout;
    BOOL AnyPassword = FALSE, AnyLockout = FALSE, AnyLogoff = FALSE;
    LONG Number;
    NTSTATUS Status;
    SIZE_T i, k;

    /* Settings this tool does not know are reported, not silently dropped */
    for (i = 0; i < Section->Count; i++)
    {
        for (k = 0; k < ARRAYSIZE(SystemAccessKeys); k++)
        {
            if (!_wcsicmp(Section->Entries[i].Key, SystemAccessKeys[k]))
                break;
        }
        if (k == ARRAYSIZE(SystemAccessKeys))
            LogWarning(L"[System Access] %s is not supported on this system; not applied.", Section->Entries[i].Key);
    }

    Status = OpenAccountDomain(DOMAIN_READ_PASSWORD_PARAMETERS | DOMAIN_READ_OTHER_PARAMETERS |
                               DOMAIN_WRITE_PASSWORD_PARAMS | DOMAIN_WRITE_OTHER_PARAMETERS,
                               &ServerHandle, &DomainHandle);
    if (!NT_SUCCESS(Status))
    {
        LogError(L"Opening the SAM account domain for writing failed: %lu.", RtlNtStatusToDosError(Status));
        return;
    }

    /* Password policy */
    Status = SamQueryInformationDomain(DomainHandle, DomainPasswordInformation, (PVOID *)&Password);
    if (NT_SUCCESS(Status))
    {
        NewPassword = *Password;

        if (GetTemplateNumber(Section, L"MinimumPasswordAge", &Number, &AnyPassword))
            NewPassword.MinPasswordAge.QuadPart = (Number <= 0) ? 0 : UnitsToInterval(Number, TICKS_PER_DAY);
        if (GetTemplateNumber(Section, L"MaximumPasswordAge", &Number, &AnyPassword))
            NewPassword.MaxPasswordAge.QuadPart = (Number <= 0) ? SAM_NEVER : UnitsToInterval(Number, TICKS_PER_DAY);
        if (GetTemplateNumber(Section, L"MinimumPasswordLength", &Number, &AnyPassword))
            NewPassword.MinPasswordLength = (USHORT)max(0, min(Number, 255));
        if (GetTemplateNumber(Section, L"PasswordHistorySize", &Number, &AnyPassword))
            NewPassword.PasswordHistoryLength = (USHORT)max(0, min(Number, 1024));
        if (GetTemplateNumber(Section, L"PasswordComplexity", &Number, &AnyPassword))
        {
            if (Number)
                NewPassword.PasswordProperties |= DOMAIN_PASSWORD_COMPLEX;
            else
                NewPassword.PasswordProperties &= ~DOMAIN_PASSWORD_COMPLEX;
        }
        if (GetTemplateNumber(Section, L"ClearTextPassword", &Number, &AnyPassword))
        {
            if (Number)
                NewPassword.PasswordProperties |= DOMAIN_PASSWORD_STORE_CLEARTEXT;
            else
                NewPassword.PasswordProperties &= ~DOMAIN_PASSWORD_STORE_CLEARTEXT;
        }
        if (GetTemplateNumber(Section, L"RequireLogonToChangePassword", &Number, &AnyPassword))
        {
            if (Number)
                NewPassword.PasswordProperties |= DOMAIN_PASSWORD_NO_ANON_CHANGE;
            else
                NewPassword.PasswordProperties &= ~DOMAIN_PASSWORD_NO_ANON_CHANGE;
        }

        if (AnyPassword)
        {
            Status = SamSetInformationDomain(DomainHandle, DomainPasswordInformation, &NewPassword);
            if (NT_SUCCESS(Status))
            {
                LogLine(L"Password policy set: MinimumPasswordLength=%u PasswordComplexity=%u "
                        L"PasswordHistorySize=%u MinimumPasswordAge=%ld MaximumPasswordAge=%ld.",
                        NewPassword.MinPasswordLength,
                        (NewPassword.PasswordProperties & DOMAIN_PASSWORD_COMPLEX) ? 1 : 0,
                        NewPassword.PasswordHistoryLength,
                        IntervalToUnits(NewPassword.MinPasswordAge.QuadPart, TICKS_PER_DAY),
                        IntervalToUnits(NewPassword.MaxPasswordAge.QuadPart, TICKS_PER_DAY));
            }
            else
            {
                LogError(L"Setting the password policy failed: %lu.", RtlNtStatusToDosError(Status));
            }
        }
        SamFreeMemory(Password);
    }
    else
    {
        LogError(L"Reading the password policy failed: %lu.", RtlNtStatusToDosError(Status));
    }

    /* Account lockout policy */
    Status = SamQueryInformationDomain(DomainHandle, DomainLockoutInformation, (PVOID *)&Lockout);
    if (NT_SUCCESS(Status))
    {
        NewLockout = *Lockout;

        if (GetTemplateNumber(Section, L"LockoutBadCount", &Number, &AnyLockout))
            NewLockout.LockoutThreshold = (USHORT)max(0, min(Number, 999));
        if (GetTemplateNumber(Section, L"ResetLockoutCount", &Number, &AnyLockout))
            NewLockout.LockoutObservationWindow.QuadPart = UnitsToInterval(Number, TICKS_PER_MINUTE);
        if (GetTemplateNumber(Section, L"LockoutDuration", &Number, &AnyLockout))
            NewLockout.LockoutDuration.QuadPart = UnitsToInterval(Number, TICKS_PER_MINUTE);

        if (AnyLockout)
        {
            Status = SamSetInformationDomain(DomainHandle, DomainLockoutInformation, &NewLockout);
            if (NT_SUCCESS(Status))
            {
                LogLine(L"Lockout policy set: LockoutBadCount=%u ResetLockoutCount=%ld LockoutDuration=%ld.",
                        NewLockout.LockoutThreshold,
                        IntervalToUnits(NewLockout.LockoutObservationWindow.QuadPart, TICKS_PER_MINUTE),
                        IntervalToUnits(NewLockout.LockoutDuration.QuadPart, TICKS_PER_MINUTE));
            }
            else
            {
                LogError(L"Setting the lockout policy failed: %lu.", RtlNtStatusToDosError(Status));
            }
        }
        SamFreeMemory(Lockout);
    }
    else
    {
        LogError(L"Reading the lockout policy failed: %lu.", RtlNtStatusToDosError(Status));
    }

    /* Forced logoff */
    Status = SamQueryInformationDomain(DomainHandle, DomainLogoffInformation, (PVOID *)&Logoff);
    if (NT_SUCCESS(Status))
    {
        NewLogoff = *Logoff;
        if (GetTemplateNumber(Section, L"ForceLogoffWhenHourExpire", &Number, &AnyLogoff))
            NewLogoff.ForceLogoff.QuadPart = Number ? 0 : SAM_NEVER;

        if (AnyLogoff)
        {
            Status = SamSetInformationDomain(DomainHandle, DomainLogoffInformation, &NewLogoff);
            if (NT_SUCCESS(Status))
                LogLine(L"Logoff policy set: ForceLogoffWhenHourExpire=%ld.", Number ? 1L : 0L);
            else
                LogError(L"Setting the logoff policy failed: %lu.", RtlNtStatusToDosError(Status));
        }
        SamFreeMemory(Logoff);
    }
    else
    {
        LogError(L"Reading the logoff policy failed: %lu.", RtlNtStatusToDosError(Status));
    }

    SamCloseHandle(DomainHandle);
    SamCloseHandle(ServerHandle);

    ApplyBuiltinAccount(Section, DOMAIN_USER_RID_ADMIN);
    ApplyBuiltinAccount(Section, DOMAIN_USER_RID_GUEST);
}

/* ------------------------------------------------------------------------- */
/* [Event Audit]                                                             */

static const struct
{
    PCWSTR Key;
    POLICY_AUDIT_EVENT_TYPE Category;
} AuditKeys[] =
{
    { L"AuditSystemEvents",    AuditCategorySystem },
    { L"AuditLogonEvents",     AuditCategoryLogon },
    { L"AuditObjectAccess",    AuditCategoryObjectAccess },
    { L"AuditPrivilegeUse",    AuditCategoryPrivilegeUse },
    { L"AuditPolicyChange",    AuditCategoryPolicyChange },
    { L"AuditAccountManage",   AuditCategoryAccountManagement },
    { L"AuditProcessTracking", AuditCategoryDetailedTracking },
    { L"AuditDSAccess",        AuditCategoryDirectoryServiceAccess },
    { L"AuditAccountLogon",    AuditCategoryAccountLogon },
};

static NTSTATUS
OpenLsaPolicy(_In_ ACCESS_MASK DesiredAccess, _Out_ PLSA_HANDLE PolicyHandle)
{
    LSA_OBJECT_ATTRIBUTES ObjectAttributes;

    ZeroMemory(&ObjectAttributes, sizeof(ObjectAttributes));
    return LsaOpenPolicy(NULL, &ObjectAttributes, DesiredAccess, PolicyHandle);
}

static VOID
ReadEventAudit(_Inout_ PINF_FILE Inf)
{
    LSA_HANDLE PolicyHandle;
    PPOLICY_AUDIT_EVENTS_INFO Info = NULL;
    PINF_SECTION Section;
    NTSTATUS Status;
    SIZE_T i;
    ULONG Value;

    Status = OpenLsaPolicy(POLICY_VIEW_AUDIT_INFORMATION, &PolicyHandle);
    if (NT_SUCCESS(Status))
    {
        Status = LsaQueryInformationPolicy(PolicyHandle, PolicyAuditEventsInformation, (PVOID *)&Info);
        LsaClose(PolicyHandle);
    }
    if (!NT_SUCCESS(Status))
    {
        LogError(L"Reading the audit policy failed: %lu.", LsaNtStatusToWinError(Status));
        return;
    }

    Section = InfAddSection(Inf, L"Event Audit");
    for (i = 0; i < ARRAYSIZE(AuditKeys); i++)
    {
        Value = 0;
        if (Info->AuditingMode && (ULONG)AuditKeys[i].Category < Info->MaximumAuditEventCount)
            Value = Info->EventAuditingOptions[AuditKeys[i].Category] & (POLICY_AUDIT_EVENT_SUCCESS | POLICY_AUDIT_EVENT_FAILURE);
        InfSetNumber(Section, AuditKeys[i].Key, Value);
    }

    LsaFreeMemory(Info);
}

static VOID
ApplyEventAudit(_In_ PINF_SECTION Section)
{
    LSA_HANDLE PolicyHandle;
    PPOLICY_AUDIT_EVENTS_INFO Info = NULL;
    POLICY_AUDIT_EVENTS_INFO NewInfo;
    POLICY_AUDIT_EVENT_OPTIONS Options[AuditCategoryAccountLogon + 1];
    NTSTATUS Status;
    SIZE_T i;
    ULONG Count;
    LONG Number;
    BOOL Any = FALSE, AnyOn = FALSE;
    PCWSTR Value;

    Status = OpenLsaPolicy(POLICY_VIEW_AUDIT_INFORMATION | POLICY_SET_AUDIT_REQUIREMENTS |
                           POLICY_AUDIT_LOG_ADMIN, &PolicyHandle);
    if (!NT_SUCCESS(Status))
    {
        LogError(L"Opening the LSA policy failed: %lu.", LsaNtStatusToWinError(Status));
        return;
    }

    Status = LsaQueryInformationPolicy(PolicyHandle, PolicyAuditEventsInformation, (PVOID *)&Info);
    if (!NT_SUCCESS(Status))
    {
        LogError(L"Reading the audit policy failed: %lu.", LsaNtStatusToWinError(Status));
        LsaClose(PolicyHandle);
        return;
    }

    Count = min(Info->MaximumAuditEventCount, (ULONG)ARRAYSIZE(Options));
    ZeroMemory(Options, sizeof(Options));
    for (i = 0; i < Count; i++)
        Options[i] = Info->AuditingMode ? (Info->EventAuditingOptions[i] & 3) : 0;

    for (i = 0; i < ARRAYSIZE(AuditKeys); i++)
    {
        Value = InfGetValue(Section, AuditKeys[i].Key);
        if (Value == NULL)
            continue;
        Number = wcstol(Value, NULL, 10);
        if (Number < 0 || Number > 3)
        {
            LogError(L"[Event Audit] %s = %s is not 0..3.", AuditKeys[i].Key, Value);
            continue;
        }
        if ((ULONG)AuditKeys[i].Category < Count)
        {
            Options[AuditKeys[i].Category] = Number;
            Any = TRUE;
        }
    }

    if (Any)
    {
        /* NONE first clears the category, then the success and failure bits apply */
        for (i = 0; i < Count; i++)
        {
            if (Options[i])
                AnyOn = TRUE;
            Options[i] |= POLICY_AUDIT_EVENT_NONE;
        }

        NewInfo.AuditingMode = AnyOn;
        NewInfo.EventAuditingOptions = Options;
        NewInfo.MaximumAuditEventCount = Count;
        Status = LsaSetInformationPolicy(PolicyHandle, PolicyAuditEventsInformation, &NewInfo);
        if (NT_SUCCESS(Status))
            LogLine(L"Audit policy set.");
        else
            LogError(L"Setting the audit policy failed: %lu.", LsaNtStatusToWinError(Status));
    }

    LsaFreeMemory(Info);
    LsaClose(PolicyHandle);
}

/* ------------------------------------------------------------------------- */
/* [Privilege Rights]                                                        */

static const PCWSTR UserRights[] =
{
    L"SeNetworkLogonRight",
    L"SeBackupPrivilege",
    L"SeChangeNotifyPrivilege",
    L"SeSystemtimePrivilege",
    L"SeCreatePagefilePrivilege",
    L"SeDebugPrivilege",
    L"SeRemoteShutdownPrivilege",
    L"SeAuditPrivilege",
    L"SeIncreaseQuotaPrivilege",
    L"SeIncreaseBasePriorityPrivilege",
    L"SeLoadDriverPrivilege",
    L"SeBatchLogonRight",
    L"SeServiceLogonRight",
    L"SeInteractiveLogonRight",
    L"SeSecurityPrivilege",
    L"SeSystemEnvironmentPrivilege",
    L"SeProfileSingleProcessPrivilege",
    L"SeSystemProfilePrivilege",
    L"SeAssignPrimaryTokenPrivilege",
    L"SeRestorePrivilege",
    L"SeShutdownPrivilege",
    L"SeTakeOwnershipPrivilege",
    L"SeDenyNetworkLogonRight",
    L"SeDenyInteractiveLogonRight",
    L"SeDenyBatchLogonRight",
    L"SeDenyServiceLogonRight",
    L"SeDenyRemoteInteractiveLogonRight",
    L"SeUndockPrivilege",
    L"SeManageVolumePrivilege",
    L"SeRemoteInteractiveLogonRight",
    L"SeImpersonatePrivilege",
    L"SeCreateGlobalPrivilege",
    L"SeIncreaseWorkingSetPrivilege",
    L"SeTimeZonePrivilege",
    L"SeCreateSymbolicLinkPrivilege",
    L"SeDelegateSessionUserImpersonatePrivilege",
    L"SeCreateTokenPrivilege",
    L"SeCreatePermanentPrivilege",
    L"SeLockMemoryPrivilege",
    L"SeTcbPrivilege",
    L"SeMachineAccountPrivilege",
    L"SeEnableDelegationPrivilege",
    L"SeSyncAgentPrivilege",
    L"SeTrustedCredManAccessPrivilege",
    L"SeRelabelPrivilege",
};

static VOID
InitLsaString(_Out_ PLSA_UNICODE_STRING String, _In_ PCWSTR Text)
{
    SIZE_T Length = wcslen(Text);

    String->Buffer = (PWSTR)Text;
    String->Length = (USHORT)(Length * sizeof(WCHAR));
    String->MaximumLength = String->Length + sizeof(WCHAR);
}

/* Local accounts by name, everything else as *SID, as Windows exports them */
static VOID
FormatAccount(_In_ PSID Sid, _Out_writes_(cchBuffer) PWSTR Buffer, _In_ DWORD cchBuffer)
{
    WCHAR Name[UNLEN + 1], Domain[DNLEN + 1];
    DWORD cchName = ARRAYSIZE(Name), cchDomain = ARRAYSIZE(Domain);
    SID_NAME_USE Use;
    PWSTR SidString;

    if (GetAccountDomainSid() &&
        *GetSidSubAuthorityCount(Sid) == *GetSidSubAuthorityCount(AccountDomainSid) + 1 &&
        EqualPrefixSid(Sid, AccountDomainSid) &&
        LookupAccountSidW(NULL, Sid, Name, &cchName, Domain, &cchDomain, &Use))
    {
        StringCchCopyW(Buffer, cchBuffer, Name);
        return;
    }

    if (ConvertSidToStringSidW(Sid, &SidString))
    {
        StringCchPrintfW(Buffer, cchBuffer, L"*%s", SidString);
        LocalFree(SidString);
        return;
    }

    StringCchCopyW(Buffer, cchBuffer, L"*S-?");
}

static VOID
ReadPrivilegeRights(_Inout_ PINF_FILE Inf)
{
    LSA_HANDLE PolicyHandle;
    LSA_UNICODE_STRING Right;
    PLSA_ENUMERATION_INFORMATION Accounts;
    ULONG Count, j;
    SIZE_T i;
    NTSTATUS Status;
    PINF_SECTION Section;
    WCHAR Value[4096], Account[256];

    Status = OpenLsaPolicy(POLICY_VIEW_LOCAL_INFORMATION | POLICY_LOOKUP_NAMES, &PolicyHandle);
    if (!NT_SUCCESS(Status))
    {
        LogError(L"Opening the LSA policy failed: %lu.", LsaNtStatusToWinError(Status));
        return;
    }

    Section = InfAddSection(Inf, L"Privilege Rights");
    for (i = 0; i < ARRAYSIZE(UserRights); i++)
    {
        InitLsaString(&Right, UserRights[i]);
        Accounts = NULL;
        Count = 0;
        Status = LsaEnumerateAccountsWithUserRight(PolicyHandle, &Right, (PVOID *)&Accounts, &Count);
        if (Status == STATUS_NO_MORE_ENTRIES || Count == 0)
        {
            if (Accounts)
                LsaFreeMemory(Accounts);
            continue;
        }
        if (!NT_SUCCESS(Status))
        {
            LogWarning(L"Reading the accounts with %s failed: %lu.", UserRights[i], LsaNtStatusToWinError(Status));
            continue;
        }

        Value[0] = UNICODE_NULL;
        for (j = 0; j < Count; j++)
        {
            FormatAccount(Accounts[j].Sid, Account, ARRAYSIZE(Account));
            if (j)
                StringCchCatW(Value, ARRAYSIZE(Value), L",");
            StringCchCatW(Value, ARRAYSIZE(Value), Account);
        }
        InfSetValue(Section, UserRights[i], Value);
        LsaFreeMemory(Accounts);
    }

    LsaClose(PolicyHandle);
}

/* "*S-1-5-32-544" or an account name */
static PSID
ResolveAccount(_In_ PCWSTR Text)
{
    PSID Sid = NULL, Copy;
    BYTE Buffer[SECURITY_MAX_SID_SIZE];
    WCHAR Domain[256];
    DWORD cbSid = sizeof(Buffer), cchDomain = ARRAYSIZE(Domain), Length;
    SID_NAME_USE Use;

    if (Text[0] == L'*')
    {
        if (!ConvertStringSidToSidW(Text + 1, &Sid))
            return NULL;
        Length = GetLengthSid(Sid);
        Copy = malloc(Length);
        if (Copy)
            CopySid(Length, Copy, Sid);
        LocalFree(Sid);
        return Copy;
    }

    if (!LookupAccountNameW(NULL, Text, (PSID)Buffer, &cbSid, Domain, &cchDomain, &Use))
        return NULL;

    Length = GetLengthSid((PSID)Buffer);
    Copy = malloc(Length);
    if (Copy)
        CopySid(Length, Copy, (PSID)Buffer);
    return Copy;
}

static VOID
ApplyPrivilegeRight(_In_ LSA_HANDLE PolicyHandle, _In_ PCWSTR RightName, _In_ PCWSTR List)
{
    LSA_UNICODE_STRING Right;
    PLSA_ENUMERATION_INFORMATION Current = NULL;
    ULONG CurrentCount = 0, WantedCount = 0, j, k;
    PSID Wanted[256];
    WCHAR Item[256];
    PCWSTR p = List, End;
    SIZE_T Length;
    NTSTATUS Status;
    BOOL Found;

    /* The accounts the template wants */
    while (*p && WantedCount < ARRAYSIZE(Wanted))
    {
        while (*p == L' ' || *p == L',')
            p++;
        if (!*p)
            break;
        End = wcschr(p, L',');
        Length = End ? (SIZE_T)(End - p) : wcslen(p);
        while (Length && p[Length - 1] == L' ')
            Length--;
        StringCchCopyNW(Item, ARRAYSIZE(Item), p, Length);
        p += Length;

        Wanted[WantedCount] = ResolveAccount(Item);
        if (Wanted[WantedCount] == NULL)
            LogError(L"[Privilege Rights] %s: account %s not found.", RightName, Item);
        else
            WantedCount++;
    }

    InitLsaString(&Right, RightName);
    Status = LsaEnumerateAccountsWithUserRight(PolicyHandle, &Right, (PVOID *)&Current, &CurrentCount);
    if (!NT_SUCCESS(Status) && Status != STATUS_NO_MORE_ENTRIES)
    {
        LogError(L"Reading the accounts with %s failed: %lu.", RightName, LsaNtStatusToWinError(Status));
        goto done;
    }
    if (!NT_SUCCESS(Status))
        CurrentCount = 0;

    /* Take the right from the accounts the template does not list */
    for (j = 0; j < CurrentCount; j++)
    {
        Found = FALSE;
        for (k = 0; k < WantedCount && !Found; k++)
            Found = EqualSid(Current[j].Sid, Wanted[k]);
        if (!Found)
        {
            Status = LsaRemoveAccountRights(PolicyHandle, Current[j].Sid, FALSE, &Right, 1);
            if (!NT_SUCCESS(Status))
                LogError(L"Removing %s from an account failed: %lu.", RightName, LsaNtStatusToWinError(Status));
        }
    }

    /* And give it to those it lists */
    for (k = 0; k < WantedCount; k++)
    {
        Found = FALSE;
        for (j = 0; j < CurrentCount && !Found; j++)
            Found = EqualSid(Current[j].Sid, Wanted[k]);
        if (!Found)
        {
            Status = LsaAddAccountRights(PolicyHandle, Wanted[k], &Right, 1);
            if (!NT_SUCCESS(Status))
                LogError(L"Granting %s failed: %lu.", RightName, LsaNtStatusToWinError(Status));
        }
    }
    LogLine(L"%s set to %s.", RightName, List);

done:
    if (Current)
        LsaFreeMemory(Current);
    for (k = 0; k < WantedCount; k++)
        free(Wanted[k]);
}

static VOID
ApplyPrivilegeRights(_In_ PINF_SECTION Section)
{
    LSA_HANDLE PolicyHandle;
    NTSTATUS Status;
    SIZE_T i, k;

    Status = OpenLsaPolicy(POLICY_VIEW_LOCAL_INFORMATION | POLICY_LOOKUP_NAMES | POLICY_CREATE_ACCOUNT,
                           &PolicyHandle);
    if (!NT_SUCCESS(Status))
    {
        LogError(L"Opening the LSA policy failed: %lu.", LsaNtStatusToWinError(Status));
        return;
    }

    for (i = 0; i < Section->Count; i++)
    {
        for (k = 0; k < ARRAYSIZE(UserRights); k++)
        {
            if (!_wcsicmp(Section->Entries[i].Key, UserRights[k]))
                break;
        }
        if (k == ARRAYSIZE(UserRights))
        {
            LogError(L"[Privilege Rights] %s is not a known right.", Section->Entries[i].Key);
            continue;
        }
        ApplyPrivilegeRight(PolicyHandle, UserRights[k], Section->Entries[i].Value);
    }

    LsaClose(PolicyHandle);
}

/* ------------------------------------------------------------------------- */
/* [Registry Values]: MACHINE\path\value=type,data                           */

static VOID
ApplyRegistryValue(_In_ PCWSTR Path, _In_ PCWSTR Data)
{
    WCHAR KeyPath[1024], Text[2048];
    PWSTR ValueName, Multi;
    PCWSTR Value;
    HKEY Root, hKey;
    DWORD Type, Dword;
    LONG Error;
    SIZE_T Length, i;

    if (!_wcsnicmp(Path, L"MACHINE\\", 8))
    {
        Root = HKEY_LOCAL_MACHINE;
        Path += 8;
    }
    else if (!_wcsnicmp(Path, L"USERS\\", 6))
    {
        Root = HKEY_USERS;
        Path += 6;
    }
    else
    {
        LogError(L"[Registry Values] %s: unknown root key.", Path);
        return;
    }

    StringCchCopyW(KeyPath, ARRAYSIZE(KeyPath), Path);
    ValueName = wcsrchr(KeyPath, L'\\');
    if (ValueName == NULL)
    {
        LogError(L"[Registry Values] %s: no value name.", Path);
        return;
    }
    *ValueName++ = UNICODE_NULL;

    Type = wcstoul(Data, (PWSTR *)&Value, 10);
    if (*Value != L',')
    {
        LogError(L"[Registry Values] %s: \"%s\" is not type,data.", Path, Data);
        return;
    }
    Value++;

    Error = RegCreateKeyExW(Root, KeyPath, 0, NULL, 0, KEY_SET_VALUE, NULL, &hKey, NULL);
    if (Error != ERROR_SUCCESS)
    {
        LogError(L"[Registry Values] opening %s failed: %ld.", KeyPath, Error);
        return;
    }

    switch (Type)
    {
        case REG_DWORD:
            Dword = wcstoul(Value, NULL, 0);
            Error = RegSetValueExW(hKey, ValueName, 0, REG_DWORD, (LPBYTE)&Dword, sizeof(Dword));
            break;

        case REG_SZ:
        case REG_EXPAND_SZ:
            StringCchCopyW(Text, ARRAYSIZE(Text), (*Value == L'"') ? Value + 1 : Value);
            Length = wcslen(Text);
            if (Length && Text[Length - 1] == L'"')
                Text[--Length] = UNICODE_NULL;
            Error = RegSetValueExW(hKey, ValueName, 0, Type, (LPBYTE)Text, (DWORD)((Length + 1) * sizeof(WCHAR)));
            break;

        case REG_MULTI_SZ:
            /* Items separated by commas */
            StringCchCopyW(Text, ARRAYSIZE(Text) - 1, Value);
            Length = wcslen(Text);
            Multi = Text;
            for (i = 0; i < Length; i++)
            {
                if (Multi[i] == L',')
                    Multi[i] = UNICODE_NULL;
            }
            Text[Length + 1] = UNICODE_NULL;
            Error = RegSetValueExW(hKey, ValueName, 0, REG_MULTI_SZ, (LPBYTE)Text,
                                   (DWORD)((Length ? Length + 2 : 1) * sizeof(WCHAR)));
            break;

        default:
            Error = ERROR_NOT_SUPPORTED;
            break;
    }

    RegCloseKey(hKey);

    if (Error == ERROR_SUCCESS)
        LogLine(L"Registry value %s\\%s set.", KeyPath, ValueName);
    else
        LogError(L"[Registry Values] setting %s\\%s failed: %ld.", KeyPath, ValueName, Error);
}

/* ------------------------------------------------------------------------- */
/* Export and apply                                                          */

static VOID
AddTemplateHeader(_Inout_ PINF_FILE Inf)
{
    PINF_SECTION Section = InfAddSection(Inf, L"Unicode");
    InfSetValueRaw(Section, L"Unicode", L"yes", FALSE);
}

static VOID
AddTemplateFooter(_Inout_ PINF_FILE Inf)
{
    PINF_SECTION Section = InfAddSection(Inf, L"Version");
    InfSetValueRaw(Section, L"signature", L"\"$CHICAGO$\"", FALSE);
    InfSetValueRaw(Section, L"Revision", L"1", FALSE);
}

static VOID
ReadSystemPolicy(_Inout_ PINF_FILE Inf, _In_ ULONG Areas)
{
    AddTemplateHeader(Inf);

    if (Areas & AREA_SECURITYPOLICY)
    {
        ReadSystemAccess(Inf);
        ReadEventAudit(Inf);
    }
    if (Areas & AREA_USER_RIGHTS)
        ReadPrivilegeRights(Inf);
    if (Areas & ~(AREA_SECURITYPOLICY | AREA_USER_RIGHTS))
        LogWarning(L"Only the SECURITYPOLICY and USER_RIGHTS areas can be exported on this system.");

    AddTemplateFooter(Inf);
}

static VOID
ApplyTemplate(_In_ PINF_FILE Inf, _In_ ULONG Areas)
{
    SIZE_T i, j;
    ULONG Area;
    PINF_SECTION Section;

    for (i = 0; i < Inf->Count; i++)
    {
        Section = &Inf->Sections[i];

        if (!_wcsicmp(Section->Name, L"Unicode") || !_wcsicmp(Section->Name, L"Version") ||
            !_wcsicmp(Section->Name, L"Profile Description"))
            continue;

        Area = AreaOfSection(Section->Name);
        if (Area == 0)
        {
            LogWarning(L"[%s] is not a known template section; skipped.", Section->Name);
            continue;
        }
        if (!(Area & Areas))
            continue;

        LogLine(L"Configuring [%s].", Section->Name);

        if (!_wcsicmp(Section->Name, L"System Access"))
            ApplySystemAccess(Section);
        else if (!_wcsicmp(Section->Name, L"Event Audit"))
            ApplyEventAudit(Section);
        else if (!_wcsicmp(Section->Name, L"Privilege Rights"))
            ApplyPrivilegeRights(Section);
        else if (!_wcsicmp(Section->Name, L"Registry Values"))
        {
            for (j = 0; j < Section->Count; j++)
                ApplyRegistryValue(Section->Entries[j].Key, Section->Entries[j].Value);
        }
        else
            LogWarning(L"[%s] cannot be configured on this system; skipped.", Section->Name);
    }
}

/* Only the sections of the given areas, plus the header sections */
static VOID
FilterTemplate(_In_ const INF_FILE *Source, _In_ ULONG Areas, _Inout_ PINF_FILE Target)
{
    SIZE_T i;
    PINF_SECTION Section;

    AddTemplateHeader(Target);
    for (i = 0; i < Source->Count; i++)
    {
        Section = &Source->Sections[i];
        if (!_wcsicmp(Section->Name, L"Unicode") || !_wcsicmp(Section->Name, L"Version"))
            continue;
        if (AreaOfSection(Section->Name) & Areas)
            InfMergeSection(Target, Section);
    }
    AddTemplateFooter(Target);
}

/* ------------------------------------------------------------------------- */
/* Command line                                                              */

typedef struct _OPTIONS
{
    PCWSTR Db;
    PCWSTR Cfg;
    PCWSTR Log;
    ULONG Areas;
    BOOL Overwrite;
    BOOL Quiet;
    BOOL MergedPolicy;
} OPTIONS, *POPTIONS;

static int
ReportResult(_In_ const OPTIONS *Options)
{
    int ExitCode = (Errors != 0) ? 1 : (Warnings != 0) ? 3 : 0;

    CloseLog();

    if (Options->Quiet)
        return ExitCode;

    if (Errors != 0)
        ConResPuts(StdOut, IDS_TASK_ERRORS);
    else if (Warnings != 0)
        ConResPuts(StdOut, IDS_TASK_WARNINGS);
    else
        ConResPuts(StdOut, IDS_TASK_SUCCESS);

    if (LogPathGiven)
        ConResPrintf(StdOut, IDS_SEE_LOG, LogPath);
    else
        ConResPrintf(StdOut, IDS_SEE_LOG, L"%windir%\\security\\logs\\scesrv.log");

    return ExitCode;
}

static int
FailNoLog(_In_ UINT MessageId, _In_opt_ PCWSTR Argument)
{
    if (Argument)
        ConResPrintf(StdErr, MessageId, Argument);
    else
        ConResPuts(StdErr, MessageId);
    return 1;
}

static BOOL
ParseOptions(int argc, wchar_t *argv[], int First, _Out_ POPTIONS Options, _Out_ int *ExitCode)
{
    int i;
    SIZE_T k;

    ZeroMemory(Options, sizeof(*Options));
    *ExitCode = 0;

    for (i = First; i < argc; i++)
    {
        PCWSTR Arg = argv[i];

        if (Arg[0] != L'/' && Arg[0] != L'-')
        {
            *ExitCode = FailNoLog(IDS_ERROR_INVALID_ARGUMENT, Arg);
            return FALSE;
        }
        Arg++;

        if (!_wcsicmp(Arg, L"db") || !_wcsicmp(Arg, L"cfg") || !_wcsicmp(Arg, L"log"))
        {
            if (i + 1 >= argc || argv[i + 1][0] == L'/')
            {
                *ExitCode = FailNoLog(IDS_ERROR_MISSING_VALUE, argv[i]);
                return FALSE;
            }
            if (!_wcsicmp(Arg, L"db"))
                Options->Db = argv[++i];
            else if (!_wcsicmp(Arg, L"cfg"))
                Options->Cfg = argv[++i];
            else
                Options->Log = argv[++i];
        }
        else if (!_wcsicmp(Arg, L"areas"))
        {
            while (i + 1 < argc && argv[i + 1][0] != L'/')
            {
                i++;
                for (k = 0; k < ARRAYSIZE(AreaNames); k++)
                {
                    if (!_wcsicmp(argv[i], AreaNames[k].Name))
                        break;
                }
                if (k == ARRAYSIZE(AreaNames))
                {
                    *ExitCode = FailNoLog(IDS_ERROR_INVALID_AREA, argv[i]);
                    return FALSE;
                }
                Options->Areas |= AreaNames[k].Area;
            }
            if (Options->Areas == 0)
            {
                *ExitCode = FailNoLog(IDS_ERROR_MISSING_VALUE, argv[i]);
                return FALSE;
            }
        }
        else if (!_wcsicmp(Arg, L"overwrite"))
            Options->Overwrite = TRUE;
        else if (!_wcsicmp(Arg, L"quiet"))
            Options->Quiet = TRUE;
        else if (!_wcsicmp(Arg, L"mergedpolicy"))
            Options->MergedPolicy = TRUE;
        else
        {
            *ExitCode = FailNoLog(IDS_ERROR_INVALID_ARGUMENT, argv[i]);
            return FALSE;
        }
    }

    if (Options->Areas == 0)
        Options->Areas = AREA_ALL;
    return TRUE;
}

/* Merge a template into a database file (created when missing or /overwrite) */
static BOOL
ImportIntoDatabase(_In_ const OPTIONS *Options, _In_ PINF_FILE Template, _Inout_ PINF_FILE Database)
{
    DWORD Error;
    SIZE_T i;

    if (!Options->Overwrite && GetFileAttributesW(Options->Db) != INVALID_FILE_ATTRIBUTES)
    {
        Error = InfReadFile(Options->Db, Database);
        if (Error != ERROR_SUCCESS)
        {
            LogError(L"Reading the database %s failed: %lu.", Options->Db, Error);
            return FALSE;
        }
    }

    if (Database->Count == 0)
        AddTemplateHeader(Database);

    for (i = 0; i < Template->Count; i++)
    {
        PINF_SECTION Section = &Template->Sections[i];

        if (!_wcsicmp(Section->Name, L"Unicode") || !_wcsicmp(Section->Name, L"Version"))
            continue;
        if (AreaOfSection(Section->Name) & Options->Areas)
            InfMergeSection(Database, Section);
    }

    if (InfFindSection(Database, L"Version") == NULL)
        AddTemplateFooter(Database);

    Error = InfWriteFile(Options->Db, Database);
    if (Error != ERROR_SUCCESS)
    {
        LogError(L"Writing the database %s failed: %lu.", Options->Db, Error);
        return FALSE;
    }

    LogLine(L"Template %s imported into database %s.", Options->Cfg, Options->Db);
    return TRUE;
}

static BOOL
ReadTemplate(_In_ PCWSTR Path, _Out_ PINF_FILE Template)
{
    DWORD Error = InfReadFile(Path, Template);

    if (Error != ERROR_SUCCESS)
    {
        LogError(L"Reading the template %s failed: %lu.", Path, Error);
        return FALSE;
    }

    if (InfFindSection(Template, L"Version") == NULL)
        LogWarning(L"The template %s has no [Version] section.", Path);

    return TRUE;
}

static int
DoConfigure(int argc, wchar_t *argv[])
{
    OPTIONS Options;
    INF_FILE Template, Database;
    int ExitCode;

    if (!ParseOptions(argc, argv, 2, &Options, &ExitCode))
        return ExitCode;
    if (Options.Db == NULL)
    {
        ConResPuts(StdOut, IDS_USAGE_CONFIGURE);
        return 1;
    }

    InfInit(&Template);
    InfInit(&Database);
    OpenLog(Options.Log, L"/configure");
    LogLine(L"Database: %s", Options.Db);

    if (Options.Cfg)
    {
        LogLine(L"Template: %s", Options.Cfg);
        if (ReadTemplate(Options.Cfg, &Template))
        {
            if (ImportIntoDatabase(&Options, &Template, &Database))
                ApplyTemplate(&Database, Options.Areas);
        }
    }
    else
    {
        DWORD Error = InfReadFile(Options.Db, &Database);
        if (Error == ERROR_SUCCESS)
            ApplyTemplate(&Database, Options.Areas);
        else
            LogError(L"Reading the database %s failed: %lu.", Options.Db, Error);
    }

    InfFree(&Template);
    InfFree(&Database);
    return ReportResult(&Options);
}

static int
DoExport(int argc, wchar_t *argv[])
{
    OPTIONS Options;
    INF_FILE Export, Database;
    DWORD Error;
    int ExitCode;

    if (!ParseOptions(argc, argv, 2, &Options, &ExitCode))
        return ExitCode;
    if (Options.Cfg == NULL)
    {
        ConResPuts(StdOut, IDS_USAGE_EXPORT);
        return 1;
    }

    InfInit(&Export);
    InfInit(&Database);
    OpenLog(Options.Log, L"/export");

    if (Options.Db)
    {
        /* The contents of a database */
        Error = InfReadFile(Options.Db, &Database);
        if (Error == ERROR_SUCCESS)
            FilterTemplate(&Database, Options.Areas, &Export);
        else
            LogError(L"Reading the database %s failed: %lu.", Options.Db, Error);
    }
    else
    {
        /* The policy in effect on this system */
        if (Options.Areas == AREA_ALL)
            Options.Areas = AREA_SECURITYPOLICY | AREA_USER_RIGHTS;
        ReadSystemPolicy(&Export, Options.Areas);
    }

    if (Export.Count != 0)
    {
        Error = InfWriteFile(Options.Cfg, &Export);
        if (Error == ERROR_SUCCESS)
            LogLine(L"Exported to %s.", Options.Cfg);
        else
            LogError(L"Writing %s failed: %lu.", Options.Cfg, Error);
    }

    InfFree(&Export);
    InfFree(&Database);
    return ReportResult(&Options);
}

static int
DoImport(int argc, wchar_t *argv[])
{
    OPTIONS Options;
    INF_FILE Template, Database;
    int ExitCode;

    if (!ParseOptions(argc, argv, 2, &Options, &ExitCode))
        return ExitCode;
    if (Options.Db == NULL || Options.Cfg == NULL)
    {
        ConResPuts(StdOut, IDS_USAGE_IMPORT);
        return 1;
    }

    InfInit(&Template);
    InfInit(&Database);
    OpenLog(Options.Log, L"/import");

    if (ReadTemplate(Options.Cfg, &Template))
        ImportIntoDatabase(&Options, &Template, &Database);

    InfFree(&Template);
    InfFree(&Database);
    return ReportResult(&Options);
}

static int
DoValidate(int argc, wchar_t *argv[])
{
    INF_FILE Template;
    PINF_SECTION Version;
    PCWSTR Signature;
    DWORD Error;
    SIZE_T i;

    if (argc != 3)
    {
        ConResPuts(StdOut, IDS_USAGE_VALIDATE);
        return 1;
    }

    InfInit(&Template);
    Error = InfReadFile(argv[2], &Template);
    if (Error != ERROR_SUCCESS)
    {
        ConResPrintf(StdErr, IDS_VALIDATE_FAILED, argv[2]);
        return 1;
    }

    Version = InfFindSection(&Template, L"Version");
    Signature = Version ? InfGetValue(Version, L"signature") : NULL;
    if (Signature == NULL ||
        (_wcsicmp(Signature, L"\"$CHICAGO$\"") && _wcsicmp(Signature, L"\"$WINDOWS NT$\"")))
    {
        InfFree(&Template);
        ConResPrintf(StdErr, IDS_VALIDATE_FAILED, argv[2]);
        return 1;
    }

    for (i = 0; i < Template.Count; i++)
    {
        PCWSTR Name = Template.Sections[i].Name;
        if (_wcsicmp(Name, L"Unicode") && _wcsicmp(Name, L"Version") &&
            _wcsicmp(Name, L"Profile Description") && AreaOfSection(Name) == 0)
        {
            InfFree(&Template);
            ConResPrintf(StdErr, IDS_VALIDATE_FAILED, argv[2]);
            return 1;
        }
    }

    InfFree(&Template);
    ConResPuts(StdOut, IDS_VALIDATE_OK);
    return 0;
}

int wmain(int argc, wchar_t *argv[])
{
    PCWSTR Command;

    ConInitStdStreams();

    if (argc < 2)
    {
        ConResPuts(StdOut, IDS_USAGE);
        return 1;
    }

    Command = argv[1];
    if (Command[0] == L'/' || Command[0] == L'-')
        Command++;

    if (!_wcsicmp(Command, L"?"))
    {
        ConResPuts(StdOut, IDS_USAGE);
        return 0;
    }
    if (argc == 3 && (!wcscmp(argv[2], L"/?") || !wcscmp(argv[2], L"-?")))
        argc = 2; /* show the usage of the command */

    if (!_wcsicmp(Command, L"configure"))
    {
        if (argc == 2)
        {
            ConResPuts(StdOut, IDS_USAGE_CONFIGURE);
            return 1;
        }
        return DoConfigure(argc, argv);
    }
    if (!_wcsicmp(Command, L"export"))
    {
        if (argc == 2)
        {
            ConResPuts(StdOut, IDS_USAGE_EXPORT);
            return 1;
        }
        return DoExport(argc, argv);
    }
    if (!_wcsicmp(Command, L"import"))
    {
        if (argc == 2)
        {
            ConResPuts(StdOut, IDS_USAGE_IMPORT);
            return 1;
        }
        return DoImport(argc, argv);
    }
    if (!_wcsicmp(Command, L"validate"))
        return DoValidate(argc, argv);

    if (!_wcsicmp(Command, L"analyze") || !_wcsicmp(Command, L"generaterollback"))
    {
        ConResPrintf(StdErr, IDS_ERROR_NOT_SUPPORTED, argv[1]);
        return 1;
    }

    ConResPuts(StdOut, IDS_USAGE);
    return 1;
}

/* EOF */
