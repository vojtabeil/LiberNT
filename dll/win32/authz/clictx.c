/*
 * PROJECT:     LiberNT Authorization Framework
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     Client contexts and access checks
 * COPYRIGHT:   Copyright 2005-2006 Thomas Weidenmueller <w3seek@reactos.com>
 *              Copyright 2026 LiberNT contributors
 */

#include "precomp.h"

#include <lm.h>

#define NDEBUG
#include <debug.h>

typedef struct _AUTHZ_CHECK_RESULTS
{
    AUTHZ_CLIENT_CONTEXT_HANDLE ClientContext;
    DWORD SdCount;
    PSECURITY_DESCRIPTOR Sd[ANYSIZE_ARRAY];
} AUTHZ_CHECK_RESULTS, *PAUTHZ_CHECK_RESULTS;


/* the context's groups live in one block: the SID_AND_ATTRIBUTES array, then the SIDs */
static BOOL
AuthzpSetGroups(PAUTHZ_CLIENT_CONTEXT Ctx, const SID_AND_ATTRIBUTES *Groups, DWORD Count)
{
    DWORD i, Size = Count * sizeof(SID_AND_ATTRIBUTES);
    PSID_AND_ATTRIBUTES Block;
    PBYTE p;

    for (i = 0; i < Count; i++)
        Size += GetLengthSid(Groups[i].Sid);

    Block = (PSID_AND_ATTRIBUTES)LocalAlloc(LMEM_FIXED, Size ? Size : 1);
    if (Block == NULL)
    {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }

    p = (PBYTE)(Block + Count);
    for (i = 0; i < Count; i++)
    {
        DWORD SidLen = GetLengthSid(Groups[i].Sid);
        CopySid(SidLen, (PSID)p, Groups[i].Sid);
        Block[i].Sid = (PSID)p;
        Block[i].Attributes = Groups[i].Attributes;
        p += SidLen;
    }

    if (Ctx->Groups != NULL)
        LocalFree((HLOCAL)Ctx->Groups);
    Ctx->Groups = Block;
    Ctx->GroupCount = Count;
    return TRUE;
}

static PAUTHZ_CLIENT_CONTEXT
AuthzpNewContext(PSID UserSid, AUTHZ_RESOURCE_MANAGER_HANDLE ResMan, PLARGE_INTEGER ExpirationTime,
                 LUID Identifier, PVOID DynamicGroupArgs)
{
    PAUTHZ_CLIENT_CONTEXT Ctx;
    DWORD SidLen = GetLengthSid(UserSid);

    Ctx = (PAUTHZ_CLIENT_CONTEXT)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(AUTHZ_CLIENT_CONTEXT));
    if (Ctx == NULL)
        goto NoMemory;

#if DBG
    Ctx->Tag = CLIENTCTX_TAG;
#endif
    Ctx->UserSid = (PSID)LocalAlloc(LMEM_FIXED, SidLen);
    if (Ctx->UserSid == NULL)
    {
        LocalFree((HLOCAL)Ctx);
        goto NoMemory;
    }
    CopySid(SidLen, Ctx->UserSid, UserSid);

    Ctx->AuthzResourceManager = ResMan;
    Ctx->Luid = Identifier;
    Ctx->ExpirationTime.QuadPart = (ExpirationTime != NULL ? ExpirationTime->QuadPart : 0);
    Ctx->ServerContext = NULL;
    Ctx->DynamicGroupArgs = DynamicGroupArgs;
    return Ctx;

NoMemory:
    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return NULL;
}

static VOID
AuthzpFreeContext(PAUTHZ_CLIENT_CONTEXT Ctx)
{
    if (Ctx->UserSid != NULL)
        LocalFree((HLOCAL)Ctx->UserSid);
    if (Ctx->Groups != NULL)
        LocalFree((HLOCAL)Ctx->Groups);
    LocalFree((HLOCAL)Ctx);
}

/* the local groups a user is in (directly or through another group), as Windows puts them into a
 * network or S4U logon's token, together with Everyone and Authenticated Users */
static BOOL
AuthzpGroupsForSid(PAUTHZ_CLIENT_CONTEXT Ctx, PSID UserSid, BOOL SkipGroups)
{
    BYTE Everyone[SECURITY_MAX_SID_SIZE], AuthUsers[SECURITY_MAX_SID_SIZE], Admins[SECURITY_MAX_SID_SIZE];
    SID_AND_ATTRIBUTES Groups[64];
    BYTE SidBuf[64][SECURITY_MAX_SID_SIZE];
    DWORD Count = 0, Size;
    const DWORD Attr = SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED;

    Size = sizeof(Everyone);
    CreateWellKnownSid(WinWorldSid, NULL, (PSID)Everyone, &Size);
    Groups[Count].Sid = (PSID)Everyone;
    Groups[Count++].Attributes = Attr;

    if (!SkipGroups)
    {
        WCHAR Name[UNLEN + 1], Domain[DNLEN + 1], Account[DNLEN + UNLEN + 2];
        DWORD NameLen = ARRAYSIZE(Name), DomainLen = ARRAYSIZE(Domain);
        SID_NAME_USE Use;

        Size = sizeof(AuthUsers);
        CreateWellKnownSid(WinAuthenticatedUserSid, NULL, (PSID)AuthUsers, &Size);
        Groups[Count].Sid = (PSID)AuthUsers;
        Groups[Count++].Attributes = Attr;

        if (IsWellKnownSid(UserSid, WinLocalSystemSid))
        {
            /* the system account is a member of Administrators */
            Size = sizeof(Admins);
            CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, (PSID)Admins, &Size);
            Groups[Count].Sid = (PSID)Admins;
            Groups[Count++].Attributes = Attr | SE_GROUP_OWNER;
        }
        else if (LookupAccountSidW(NULL, UserSid, Name, &NameLen, Domain, &DomainLen, &Use) &&
                 (Use == SidTypeUser || Use == SidTypeComputer))
        {
            PLOCALGROUP_USERS_INFO_0 Info = NULL;
            DWORD Read = 0, Total = 0, i;

            lstrcpyW(Account, Domain);
            lstrcatW(Account, L"\\");
            lstrcatW(Account, Name);
            if (NetUserGetLocalGroups(NULL, Account, 0, LG_INCLUDE_INDIRECT, (LPBYTE *)&Info,
                                      MAX_PREFERRED_LENGTH, &Read, &Total) == NERR_Success && Info != NULL)
            {
                for (i = 0; i < Read && Count < ARRAYSIZE(Groups); i++)
                {
                    WCHAR GroupDomain[DNLEN + 1];
                    DWORD SidLen = SECURITY_MAX_SID_SIZE, GroupDomainLen = ARRAYSIZE(GroupDomain);
                    SID_NAME_USE GroupUse;

                    if (LookupAccountNameW(NULL, Info[i].lgrui0_name, (PSID)SidBuf[Count], &SidLen,
                                           GroupDomain, &GroupDomainLen, &GroupUse))
                    {
                        Groups[Count].Sid = (PSID)SidBuf[Count];
                        Groups[Count++].Attributes = Attr;
                    }
                }
                NetApiBufferFree(Info);
            }
        }
    }

    return AuthzpSetGroups(Ctx, Groups, Count);
}


/*
 * @implemented
 */
AUTHZAPI
BOOL
WINAPI
AuthzInitializeContextFromSid(IN DWORD Flags,
                              IN PSID UserSid,
                              IN AUTHZ_RESOURCE_MANAGER_HANDLE AuthzResourceManager,
                              IN PLARGE_INTEGER pExpirationTime,
                              IN LUID Identifier,
                              IN PVOID DynamicGroupArgs,
                              OUT PAUTHZ_CLIENT_CONTEXT_HANDLE pAuthzClientContext)
{
    PAUTHZ_CLIENT_CONTEXT ClientCtx;

    if (AuthzResourceManager == NULL || pAuthzClientContext == NULL || UserSid == NULL ||
        !IsValidSid(UserSid) || (Flags & AUTHZ_REQUIRE_S4U_LOGON))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    VALIDATE_RESMAN_HANDLE(AuthzResourceManager);

    ClientCtx = AuthzpNewContext(UserSid, AuthzResourceManager, pExpirationTime, Identifier, DynamicGroupArgs);
    if (ClientCtx == NULL)
        return FALSE;

    if (!AuthzpGroupsForSid(ClientCtx, UserSid, (Flags & AUTHZ_SKIP_TOKEN_GROUPS) != 0))
    {
        AuthzpFreeContext(ClientCtx);
        return FALSE;
    }

    *pAuthzClientContext = (AUTHZ_CLIENT_CONTEXT_HANDLE)ClientCtx;
    return TRUE;
}


/*
 * @implemented
 */
AUTHZAPI
BOOL
WINAPI
AuthzInitializeContextFromToken(IN DWORD Flags,
                                IN HANDLE TokenHandle,
                                IN AUTHZ_RESOURCE_MANAGER_HANDLE AuthzResourceManager,
                                IN PLARGE_INTEGER pExpirationTime,
                                IN LUID Identifier,
                                IN PVOID DynamicGroupArgs,
                                OUT PAUTHZ_CLIENT_CONTEXT_HANDLE pAuthzClientContext)
{
    PTOKEN_USER User = NULL;
    PTOKEN_GROUPS Groups = NULL;
    PAUTHZ_CLIENT_CONTEXT ClientCtx = NULL;
    DWORD Size = 0;
    BOOL Ret = FALSE;

    if (TokenHandle == NULL || AuthzResourceManager == NULL || pAuthzClientContext == NULL)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    VALIDATE_RESMAN_HANDLE(AuthzResourceManager);

    GetTokenInformation(TokenHandle, TokenUser, NULL, 0, &Size);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        return FALSE;
    User = (PTOKEN_USER)LocalAlloc(LMEM_FIXED, Size);
    if (User == NULL || !GetTokenInformation(TokenHandle, TokenUser, User, Size, &Size))
        goto Done;

    Size = 0;
    GetTokenInformation(TokenHandle, TokenGroups, NULL, 0, &Size);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        goto Done;
    Groups = (PTOKEN_GROUPS)LocalAlloc(LMEM_FIXED, Size);
    if (Groups == NULL || !GetTokenInformation(TokenHandle, TokenGroups, Groups, Size, &Size))
        goto Done;

    ClientCtx = AuthzpNewContext(User->User.Sid, AuthzResourceManager, pExpirationTime, Identifier, DynamicGroupArgs);
    if (ClientCtx == NULL)
        goto Done;

    if (!AuthzpSetGroups(ClientCtx, Groups->Groups, (Flags & AUTHZ_SKIP_TOKEN_GROUPS) ? 0 : Groups->GroupCount))
    {
        AuthzpFreeContext(ClientCtx);
        goto Done;
    }

    *pAuthzClientContext = (AUTHZ_CLIENT_CONTEXT_HANDLE)ClientCtx;
    Ret = TRUE;

Done:
    if (User != NULL)
        LocalFree((HLOCAL)User);
    if (Groups != NULL)
        LocalFree((HLOCAL)Groups);
    return Ret;
}


/*
 * @implemented
 */
AUTHZAPI
BOOL
WINAPI
AuthzInitializeContextFromAuthzContext(IN DWORD flags,
                                       IN AUTHZ_CLIENT_CONTEXT_HANDLE AuthzHandle,
                                       IN PLARGE_INTEGER ExpirationTime,
                                       IN LUID Identifier,
                                       IN PVOID DynamicGroupArgs,
                                       OUT PAUTHZ_CLIENT_CONTEXT_HANDLE phNewAuthzHandle)
{
    PAUTHZ_CLIENT_CONTEXT Src = (PAUTHZ_CLIENT_CONTEXT)AuthzHandle, Ctx;

    if (Src == NULL || phNewAuthzHandle == NULL)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    VALIDATE_CLIENTCTX_HANDLE(AuthzHandle);

    Ctx = AuthzpNewContext(Src->UserSid, Src->AuthzResourceManager, ExpirationTime, Identifier, DynamicGroupArgs);
    if (Ctx == NULL)
        return FALSE;
    if (!AuthzpSetGroups(Ctx, Src->Groups, Src->GroupCount))
    {
        AuthzpFreeContext(Ctx);
        return FALSE;
    }

    *phNewAuthzHandle = (AUTHZ_CLIENT_CONTEXT_HANDLE)Ctx;
    return TRUE;
}


/*
 * @implemented (restricted SIDs are not evaluated)
 */
AUTHZAPI
BOOL
WINAPI
AuthzAddSidsToContext(IN AUTHZ_CLIENT_CONTEXT_HANDLE OrigClientContext,
                      IN PSID_AND_ATTRIBUTES Sids,
                      IN DWORD SidCount,
                      IN PSID_AND_ATTRIBUTES RestrictedSids,
                      IN DWORD RestrictedSidCount,
                      OUT PAUTHZ_CLIENT_CONTEXT_HANDLE pNewClientContext)
{
    PAUTHZ_CLIENT_CONTEXT Src = (PAUTHZ_CLIENT_CONTEXT)OrigClientContext, Ctx;
    PSID_AND_ATTRIBUTES All;
    DWORD i;

    if (Src == NULL || pNewClientContext == NULL || (SidCount && Sids == NULL))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    VALIDATE_CLIENTCTX_HANDLE(OrigClientContext);

    All = (PSID_AND_ATTRIBUTES)LocalAlloc(LMEM_FIXED, (Src->GroupCount + SidCount + 1) * sizeof(SID_AND_ATTRIBUTES));
    if (All == NULL)
    {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    for (i = 0; i < Src->GroupCount; i++)
        All[i] = Src->Groups[i];
    for (i = 0; i < SidCount; i++)
        All[Src->GroupCount + i] = Sids[i];

    Ctx = AuthzpNewContext(Src->UserSid, Src->AuthzResourceManager, &Src->ExpirationTime, Src->Luid, Src->DynamicGroupArgs);
    if (Ctx == NULL || !AuthzpSetGroups(Ctx, All, Src->GroupCount + SidCount))
    {
        if (Ctx != NULL)
            AuthzpFreeContext(Ctx);
        LocalFree((HLOCAL)All);
        return FALSE;
    }
    LocalFree((HLOCAL)All);

    *pNewClientContext = (AUTHZ_CLIENT_CONTEXT_HANDLE)Ctx;
    return TRUE;
}


/*
 * @implemented
 */
AUTHZAPI
BOOL
WINAPI
AuthzGetInformationFromContext(IN AUTHZ_CLIENT_CONTEXT_HANDLE hAuthzClientContext,
                               IN AUTHZ_CONTEXT_INFORMATION_CLASS InfoClass,
                               IN DWORD BufferSize,
                               OUT PDWORD pSizeRequired,
                               OUT PVOID Buffer)
{
    BOOL Ret = FALSE;

    if (hAuthzClientContext != NULL && pSizeRequired != NULL)
    {
        PAUTHZ_CLIENT_CONTEXT ClientCtx = (PAUTHZ_CLIENT_CONTEXT)hAuthzClientContext;

        VALIDATE_CLIENTCTX_HANDLE(hAuthzClientContext);

        switch (InfoClass)
        {
            case AuthzContextInfoUserSid:
            {
                /* a TOKEN_USER, as GetTokenInformation(TokenUser) returns it */
                DWORD SidLen = GetLengthSid(ClientCtx->UserSid);
                *pSizeRequired = sizeof(TOKEN_USER) + SidLen;
                if (BufferSize < *pSizeRequired || Buffer == NULL)
                {
                    SetLastError(ERROR_INSUFFICIENT_BUFFER);
                }
                else
                {
                    PTOKEN_USER User = (PTOKEN_USER)Buffer;
                    User->User.Sid = (PSID)(User + 1);
                    User->User.Attributes = 0;
                    Ret = CopySid(SidLen, User->User.Sid, ClientCtx->UserSid);
                }
                break;
            }

            case AuthzContextInfoGroupsSids:
            {
                /* a TOKEN_GROUPS, as GetTokenInformation(TokenGroups) returns it */
                DWORD i, Size = FIELD_OFFSET(TOKEN_GROUPS, Groups[ClientCtx->GroupCount]);
                for (i = 0; i < ClientCtx->GroupCount; i++)
                    Size += GetLengthSid(ClientCtx->Groups[i].Sid);
                *pSizeRequired = Size;
                if (BufferSize < Size || Buffer == NULL)
                {
                    SetLastError(ERROR_INSUFFICIENT_BUFFER);
                }
                else
                {
                    PTOKEN_GROUPS Groups = (PTOKEN_GROUPS)Buffer;
                    PBYTE p = (PBYTE)&Groups->Groups[ClientCtx->GroupCount];
                    Groups->GroupCount = ClientCtx->GroupCount;
                    for (i = 0; i < ClientCtx->GroupCount; i++)
                    {
                        DWORD SidLen = GetLengthSid(ClientCtx->Groups[i].Sid);
                        CopySid(SidLen, (PSID)p, ClientCtx->Groups[i].Sid);
                        Groups->Groups[i].Sid = (PSID)p;
                        Groups->Groups[i].Attributes = ClientCtx->Groups[i].Attributes;
                        p += SidLen;
                    }
                    Ret = TRUE;
                }
                break;
            }

            case AuthzContextInfoRestrictedSids:
                SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
                break;

            case AuthzContextInfoPrivileges:
                SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
                break;

            case AuthzContextInfoExpirationTime:
                *pSizeRequired = sizeof(LARGE_INTEGER);
                if (BufferSize < sizeof(LARGE_INTEGER) || Buffer == NULL)
                {
                    SetLastError(ERROR_INSUFFICIENT_BUFFER);
                }
                else
                {
                    *((PLARGE_INTEGER)Buffer) = ClientCtx->ExpirationTime;
                    Ret = TRUE;
                }
                break;

            case AuthzContextInfoServerContext:
                *pSizeRequired = sizeof(AUTHZ_CLIENT_CONTEXT_HANDLE);
                if (BufferSize < sizeof(AUTHZ_CLIENT_CONTEXT_HANDLE) || Buffer == NULL)
                {
                    SetLastError(ERROR_INSUFFICIENT_BUFFER);
                }
                else
                {
                    *((PAUTHZ_CLIENT_CONTEXT_HANDLE)Buffer) = ClientCtx->ServerContext;
                    Ret = TRUE;
                }
                break;

            case AuthzContextInfoIdentifier:
                *pSizeRequired = sizeof(LUID);
                if (BufferSize < sizeof(LUID) || Buffer == NULL)
                {
                    SetLastError(ERROR_INSUFFICIENT_BUFFER);
                }
                else
                {
                    *((PLUID)Buffer) = ClientCtx->Luid;
                    Ret = TRUE;
                }
                break;

            default:
                SetLastError(ERROR_INVALID_PARAMETER);
                break;
        }
    }
    else
        SetLastError(ERROR_INVALID_PARAMETER);

    return Ret;
}


/*
 * @implemented
 */
AUTHZAPI
BOOL
WINAPI
AuthzFreeContext(IN AUTHZ_CLIENT_CONTEXT_HANDLE AuthzClientContext)
{
    if (AuthzClientContext == NULL)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    VALIDATE_CLIENTCTX_HANDLE(AuthzClientContext);

    AuthzpFreeContext((PAUTHZ_CLIENT_CONTEXT)AuthzClientContext);
    return TRUE;
}


/* does an ACE's SID apply to the client? Deny ACEs also match deny-only groups */
static BOOL
AuthzpSidMatches(PAUTHZ_CLIENT_CONTEXT Ctx, PSID AceSid, PSID PrincipalSelf, PSID Owner, BOOL ForDeny)
{
    DWORD i;
    BYTE Special[SECURITY_MAX_SID_SIZE];
    DWORD Size = sizeof(Special);

    /* PRINCIPAL_SELF stands for the object's own principal; OWNER RIGHTS for the owner */
    if (CreateWellKnownSid(WinSelfSid, NULL, (PSID)Special, &Size) && EqualSid(AceSid, (PSID)Special))
    {
        if (PrincipalSelf == NULL)
            return FALSE;
        AceSid = PrincipalSelf;
    }
    Size = sizeof(Special);
    if (CreateWellKnownSid(WinCreatorOwnerRightsSid, NULL, (PSID)Special, &Size) && EqualSid(AceSid, (PSID)Special))
    {
        if (Owner == NULL)
            return FALSE;
        AceSid = Owner;
    }

    if (EqualSid(AceSid, Ctx->UserSid))
        return TRUE;

    for (i = 0; i < Ctx->GroupCount; i++)
    {
        if (!EqualSid(AceSid, Ctx->Groups[i].Sid))
            continue;
        if (Ctx->Groups[i].Attributes & SE_GROUP_ENABLED)
            return TRUE;
        if (ForDeny && (Ctx->Groups[i].Attributes & SE_GROUP_USE_FOR_DENY_ONLY))
            return TRUE;
    }
    return FALSE;
}

/* the SID of an ACE of the allowed/denied kinds this check evaluates, or NULL to skip the ACE */
static PSID
AuthzpAceSid(PACE_HEADER Header, BOOL *Allow, ACCESS_MASK *Mask)
{
    switch (Header->AceType)
    {
        case ACCESS_ALLOWED_ACE_TYPE:
        case ACCESS_DENIED_ACE_TYPE:
        {
            PACCESS_ALLOWED_ACE Ace = (PACCESS_ALLOWED_ACE)Header;
            *Allow = (Header->AceType == ACCESS_ALLOWED_ACE_TYPE);
            *Mask = Ace->Mask;
            return (PSID)&Ace->SidStart;
        }

        case ACCESS_ALLOWED_OBJECT_ACE_TYPE:
        case ACCESS_DENIED_OBJECT_ACE_TYPE:
        {
            /* object-specific ACEs apply to the whole object only when they name no object type */
            PACCESS_ALLOWED_OBJECT_ACE Ace = (PACCESS_ALLOWED_OBJECT_ACE)Header;
            PBYTE Sid = (PBYTE)&Ace->ObjectType;
            if (Ace->Flags & ACE_OBJECT_TYPE_PRESENT)
                return NULL;
            if (Ace->Flags & ACE_INHERITED_OBJECT_TYPE_PRESENT)
                Sid += sizeof(GUID);
            *Allow = (Header->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE);
            *Mask = Ace->Mask;
            return (PSID)Sid;
        }

        default:
            return NULL;
    }
}

/* evaluate the DACLs of the security descriptors in order, as AccessCheck does */
static DWORD
AuthzpCheck(PAUTHZ_CLIENT_CONTEXT Ctx, PAUTHZ_ACCESS_REQUEST Request,
            PSECURITY_DESCRIPTOR *Sds, DWORD SdCount, ACCESS_MASK *GrantedOut)
{
    ACCESS_MASK Desired = Request->DesiredAccess & ~MAXIMUM_ALLOWED;
    BOOL Maximum = (Request->DesiredAccess & MAXIMUM_ALLOWED) != 0;
    ACCESS_MASK Granted = 0, Denied = 0;
    const ACCESS_MASK All = STANDARD_RIGHTS_ALL | SPECIFIC_RIGHTS_ALL;
    PSID Owner = NULL;
    BOOL Defaulted, Present, OwnerRightsAce = FALSE;
    PACL Dacl;
    DWORD s, i;

    GetSecurityDescriptorOwner(Sds[0], &Owner, &Defaulted);

    /* no DACL on the object: everything is allowed */
    if (!GetSecurityDescriptorDacl(Sds[0], &Present, &Dacl, &Defaulted) || !Present || Dacl == NULL)
    {
        *GrantedOut = Maximum ? (All | Desired) : Desired;
        return ERROR_SUCCESS;
    }

    /* the owner may read and change the DACL unless an OWNER RIGHTS ACE says otherwise */
    for (s = 0; s < SdCount; s++)
    {
        if (!GetSecurityDescriptorDacl(Sds[s], &Present, &Dacl, &Defaulted) || !Present || Dacl == NULL)
            continue;
        for (i = 0; i < Dacl->AceCount; i++)
        {
            PACE_HEADER Header;
            BOOL Allow;
            ACCESS_MASK Mask;
            PSID Sid;
            BYTE OwnerRights[SECURITY_MAX_SID_SIZE];
            DWORD Size = sizeof(OwnerRights);

            if (!GetAce(Dacl, i, (LPVOID *)&Header) || (Header->AceFlags & INHERIT_ONLY_ACE))
                continue;
            Sid = AuthzpAceSid(Header, &Allow, &Mask);
            if (Sid != NULL && CreateWellKnownSid(WinCreatorOwnerRightsSid, NULL, (PSID)OwnerRights, &Size) &&
                EqualSid(Sid, (PSID)OwnerRights))
                OwnerRightsAce = TRUE;
        }
    }
    if (!OwnerRightsAce && Owner != NULL && AuthzpSidMatches(Ctx, Owner, NULL, NULL, FALSE))
        Granted |= READ_CONTROL | WRITE_DAC;

    for (s = 0; s < SdCount; s++)
    {
        if (!GetSecurityDescriptorDacl(Sds[s], &Present, &Dacl, &Defaulted) || !Present || Dacl == NULL)
            continue;
        for (i = 0; i < Dacl->AceCount; i++)
        {
            PACE_HEADER Header;
            BOOL Allow;
            ACCESS_MASK Mask;
            PSID Sid;

            if (!GetAce(Dacl, i, (LPVOID *)&Header) || (Header->AceFlags & INHERIT_ONLY_ACE))
                continue;
            Sid = AuthzpAceSid(Header, &Allow, &Mask);
            if (Sid == NULL || !AuthzpSidMatches(Ctx, Sid, Request->PrincipalSelfSid, Owner, !Allow))
                continue;
            if (Allow)
                Granted |= Mask & ~Denied;
            else
                Denied |= Mask & ~Granted;
        }
    }

    if (Maximum)
    {
        if ((Desired & ~Granted) || (Granted | Desired) == 0)
        {
            *GrantedOut = 0;
            return ERROR_ACCESS_DENIED;
        }
        *GrantedOut = Granted | Desired;
        return ERROR_SUCCESS;
    }

    if (Desired & ~Granted)
    {
        *GrantedOut = 0;
        return ERROR_ACCESS_DENIED;
    }
    *GrantedOut = Desired;
    return ERROR_SUCCESS;
}

static VOID
AuthzpFillReply(PAUTHZ_ACCESS_REPLY Reply, ACCESS_MASK Granted, DWORD Error)
{
    DWORD i;

    for (i = 0; i < Reply->ResultListLength; i++)
    {
        if (Reply->GrantedAccessMask != NULL)
            Reply->GrantedAccessMask[i] = Granted;
        if (Reply->Error != NULL)
            Reply->Error[i] = Error;
        if (Reply->SaclEvaluationResults != NULL)
            Reply->SaclEvaluationResults[i] = 0;
    }
}

static PSECURITY_DESCRIPTOR
AuthzpCopySd(PSECURITY_DESCRIPTOR Sd)
{
    SECURITY_DESCRIPTOR_CONTROL Control;
    DWORD Revision, Size = 0;
    PSECURITY_DESCRIPTOR Copy;

    if (!GetSecurityDescriptorControl(Sd, &Control, &Revision))
        return NULL;

    if (Control & SE_SELF_RELATIVE)
    {
        Size = GetSecurityDescriptorLength(Sd);
        Copy = (PSECURITY_DESCRIPTOR)LocalAlloc(LMEM_FIXED, Size);
        if (Copy != NULL)
            CopyMemory(Copy, Sd, Size);
        return Copy;
    }

    MakeSelfRelativeSD(Sd, NULL, &Size);
    Copy = (PSECURITY_DESCRIPTOR)LocalAlloc(LMEM_FIXED, Size);
    if (Copy != NULL && !MakeSelfRelativeSD(Sd, Copy, &Size))
    {
        LocalFree((HLOCAL)Copy);
        Copy = NULL;
    }
    return Copy;
}


/*
 * @implemented (no auditing; callback ACEs and object type lists are not evaluated)
 */
AUTHZAPI
BOOL
WINAPI
AuthzAccessCheck(IN DWORD flags,
                 IN AUTHZ_CLIENT_CONTEXT_HANDLE AuthzClientContext,
                 IN PAUTHZ_ACCESS_REQUEST pRequest,
                 IN AUTHZ_AUDIT_INFO_HANDLE AuditInfo,
                 IN PSECURITY_DESCRIPTOR pSecurityDescriptor,
                 IN PSECURITY_DESCRIPTOR* OptionalSecurityDescriptorArray,
                 IN DWORD OptionalSecurityDescriptorCount  OPTIONAL,
                 IN OUT PAUTHZ_ACCESS_REPLY pReply,
                 OUT PAUTHZ_ACCESS_CHECK_RESULTS_HANDLE pAuthzHandle)
{
    PAUTHZ_CLIENT_CONTEXT Ctx = (PAUTHZ_CLIENT_CONTEXT)AuthzClientContext;
    PSECURITY_DESCRIPTOR *Sds;
    DWORD SdCount, i, Error;
    ACCESS_MASK Granted;

    if (Ctx == NULL || pRequest == NULL || pSecurityDescriptor == NULL || pReply == NULL ||
        (OptionalSecurityDescriptorCount && OptionalSecurityDescriptorArray == NULL))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    VALIDATE_CLIENTCTX_HANDLE(AuthzClientContext);

    SdCount = 1 + OptionalSecurityDescriptorCount;
    Sds = (PSECURITY_DESCRIPTOR *)LocalAlloc(LMEM_FIXED, SdCount * sizeof(PSECURITY_DESCRIPTOR));
    if (Sds == NULL)
    {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    Sds[0] = pSecurityDescriptor;
    for (i = 0; i < OptionalSecurityDescriptorCount; i++)
        Sds[1 + i] = OptionalSecurityDescriptorArray[i];

    Error = AuthzpCheck(Ctx, pRequest, Sds, SdCount, &Granted);
    AuthzpFillReply(pReply, Granted, Error);

    if (pAuthzHandle != NULL)
    {
        PAUTHZ_CHECK_RESULTS Results;

        *pAuthzHandle = NULL;
        Results = (PAUTHZ_CHECK_RESULTS)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT,
                                                   FIELD_OFFSET(AUTHZ_CHECK_RESULTS, Sd[SdCount]));
        if (Results != NULL)
        {
            Results->ClientContext = AuthzClientContext;
            for (i = 0; i < SdCount; i++)
            {
                Results->Sd[i] = AuthzpCopySd(Sds[i]);
                if (Results->Sd[i] == NULL)
                    break;
            }
            Results->SdCount = i;
            if (i == SdCount)
                *pAuthzHandle = (AUTHZ_ACCESS_CHECK_RESULTS_HANDLE)Results;
            else
            {
                AuthzFreeHandle((AUTHZ_ACCESS_CHECK_RESULTS_HANDLE)Results);
                Results = NULL;
            }
        }
        if (Results == NULL)
        {
            LocalFree((HLOCAL)Sds);
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }

    LocalFree((HLOCAL)Sds);
    return TRUE;
}


/*
 * @implemented
 */
AUTHZAPI
BOOL
WINAPI
AuthzCachedAccessCheck(IN DWORD Flags,
                       IN AUTHZ_ACCESS_CHECK_RESULTS_HANDLE AuthzHandle,
                       IN PAUTHZ_ACCESS_REQUEST pRequest,
                       IN AUTHZ_AUDIT_EVENT_HANDLE AuditInfo,
                       OUT PAUTHZ_ACCESS_REPLY pReply)
{
    PAUTHZ_CHECK_RESULTS Results = (PAUTHZ_CHECK_RESULTS)AuthzHandle;
    ACCESS_MASK Granted;
    DWORD Error;

    if (Results == NULL || pRequest == NULL || pReply == NULL || Results->SdCount == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    Error = AuthzpCheck((PAUTHZ_CLIENT_CONTEXT)Results->ClientContext, pRequest, Results->Sd, Results->SdCount, &Granted);
    AuthzpFillReply(pReply, Granted, Error);
    return TRUE;
}


/*
 * @implemented
 */
AUTHZAPI
BOOL
WINAPI
AuthzFreeHandle(IN AUTHZ_ACCESS_CHECK_RESULTS_HANDLE AuthzHandle)
{
    PAUTHZ_CHECK_RESULTS Results = (PAUTHZ_CHECK_RESULTS)AuthzHandle;
    DWORD i;

    if (Results == NULL)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    for (i = 0; i < Results->SdCount; i++)
    {
        if (Results->Sd[i] != NULL)
            LocalFree((HLOCAL)Results->Sd[i]);
    }
    LocalFree((HLOCAL)Results);
    return TRUE;
}

/* EOF */
