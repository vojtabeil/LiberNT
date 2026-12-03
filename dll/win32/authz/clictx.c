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

/* the results of a check keep their own copy of the client context: the caller may free its own first */
typedef struct _AUTHZ_CHECK_RESULTS
{
    PAUTHZ_CLIENT_CONTEXT ClientContext;
    DWORD SdCount;
    PSECURITY_DESCRIPTOR Sd[ANYSIZE_ARRAY];
} AUTHZ_CHECK_RESULTS, *PAUTHZ_CHECK_RESULTS;

/* which of the context's SID lists an access check pass matches ACEs against */
#define AUTHZ_SID_SET_GROUPS        0
#define AUTHZ_SID_SET_RESTRICTED    1


/* a SID list lives in one block: the SID_AND_ATTRIBUTES array, then the SIDs */
static BOOL
AuthzpCopySids(const SID_AND_ATTRIBUTES *Sids, DWORD Count, PSID_AND_ATTRIBUTES *Out)
{
    DWORD i, Size = Count * sizeof(SID_AND_ATTRIBUTES);
    PSID_AND_ATTRIBUTES Block;
    PBYTE p;

    for (i = 0; i < Count; i++)
        Size += GetLengthSid(Sids[i].Sid);

    Block = (PSID_AND_ATTRIBUTES)LocalAlloc(LMEM_FIXED, Size ? Size : 1);
    if (Block == NULL)
    {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }

    p = (PBYTE)(Block + Count);
    for (i = 0; i < Count; i++)
    {
        DWORD SidLen = GetLengthSid(Sids[i].Sid);
        CopySid(SidLen, (PSID)p, Sids[i].Sid);
        Block[i].Sid = (PSID)p;
        Block[i].Attributes = Sids[i].Attributes;
        p += SidLen;
    }

    *Out = Block;
    return TRUE;
}

static BOOL
AuthzpSetGroups(PAUTHZ_CLIENT_CONTEXT Ctx, const SID_AND_ATTRIBUTES *Groups, DWORD Count)
{
    PSID_AND_ATTRIBUTES Block;

    if (!AuthzpCopySids(Groups, Count, &Block))
        return FALSE;
    if (Ctx->Groups != NULL)
        LocalFree((HLOCAL)Ctx->Groups);
    Ctx->Groups = Block;
    Ctx->GroupCount = Count;
    return TRUE;
}

static BOOL
AuthzpSetRestrictedSids(PAUTHZ_CLIENT_CONTEXT Ctx, const SID_AND_ATTRIBUTES *Sids, DWORD Count)
{
    PSID_AND_ATTRIBUTES Block = NULL;

    if (Count != 0 && !AuthzpCopySids(Sids, Count, &Block))
        return FALSE;
    if (Ctx->RestrictedSids != NULL)
        LocalFree((HLOCAL)Ctx->RestrictedSids);
    Ctx->RestrictedSids = Block;
    Ctx->RestrictedSidCount = Count;
    return TRUE;
}

/*
 * The mandatory label a context built from a SID gets, as lsasrv gives one to a logon token: the
 * service accounts are System, members of Administrators High, everyone else Medium.
 */
static VOID
AuthzpDefaultIntegrity(PAUTHZ_CLIENT_CONTEXT Ctx)
{
    BYTE Admins[SECURITY_MAX_SID_SIZE];
    DWORD Size = sizeof(Admins), i;

    Ctx->IntegrityRid = SECURITY_MANDATORY_MEDIUM_RID;
    if (IsWellKnownSid(Ctx->UserSid, WinLocalSystemSid) || IsWellKnownSid(Ctx->UserSid, WinLocalServiceSid) ||
        IsWellKnownSid(Ctx->UserSid, WinNetworkServiceSid))
    {
        Ctx->IntegrityRid = SECURITY_MANDATORY_SYSTEM_RID;
        return;
    }
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, (PSID)Admins, &Size))
        return;
    for (i = 0; i < Ctx->GroupCount; i++)
    {
        if ((Ctx->Groups[i].Attributes & SE_GROUP_ENABLED) && EqualSid(Ctx->Groups[i].Sid, (PSID)Admins))
            Ctx->IntegrityRid = SECURITY_MANDATORY_HIGH_RID;
    }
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
    /* unlabeled clients are Medium, as the kernel takes an unlabeled token to be */
    Ctx->IntegrityRid = SECURITY_MANDATORY_MEDIUM_RID;
    Ctx->MandatoryPolicy = TOKEN_MANDATORY_POLICY_NO_WRITE_UP;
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
    if (Ctx->RestrictedSids != NULL)
        LocalFree((HLOCAL)Ctx->RestrictedSids);
    LocalFree((HLOCAL)Ctx);
}

/* a context of its own with everything the access check reads from Src */
static PAUTHZ_CLIENT_CONTEXT
AuthzpDuplicateContext(PAUTHZ_CLIENT_CONTEXT Src, PLARGE_INTEGER ExpirationTime, LUID Identifier,
                       PVOID DynamicGroupArgs)
{
    PAUTHZ_CLIENT_CONTEXT Ctx;

    Ctx = AuthzpNewContext(Src->UserSid, Src->AuthzResourceManager, ExpirationTime, Identifier, DynamicGroupArgs);
    if (Ctx == NULL)
        return NULL;
    Ctx->UserAttributes = Src->UserAttributes;
    Ctx->IntegrityRid = Src->IntegrityRid;
    Ctx->MandatoryPolicy = Src->MandatoryPolicy;
    if (!AuthzpSetGroups(Ctx, Src->Groups, Src->GroupCount) ||
        !AuthzpSetRestrictedSids(Ctx, Src->RestrictedSids, Src->RestrictedSidCount))
    {
        AuthzpFreeContext(Ctx);
        return NULL;
    }
    return Ctx;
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

/* a token information class in a LocalAlloc'd buffer, or NULL with the last error set */
static PVOID
AuthzpQueryToken(HANDLE Token, TOKEN_INFORMATION_CLASS Class)
{
    DWORD Size = 0;
    PVOID Buffer;

    if (GetTokenInformation(Token, Class, NULL, 0, &Size) || GetLastError() != ERROR_INSUFFICIENT_BUFFER)
    {
        if (GetLastError() == ERROR_SUCCESS)
            SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    Buffer = LocalAlloc(LMEM_FIXED, Size);
    if (Buffer == NULL)
    {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    if (!GetTokenInformation(Token, Class, Buffer, Size, &Size))
    {
        LocalFree((HLOCAL)Buffer);
        return NULL;
    }
    return Buffer;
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
    AuthzpDefaultIntegrity(ClientCtx);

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
    PTOKEN_GROUPS Groups = NULL, Restricted = NULL;
    PTOKEN_MANDATORY_LABEL Label = NULL;
    TOKEN_MANDATORY_POLICY Policy;
    PAUTHZ_CLIENT_CONTEXT ClientCtx = NULL;
    DWORD Size = 0;
    BOOL Ret = FALSE;

    if (TokenHandle == NULL || AuthzResourceManager == NULL || pAuthzClientContext == NULL)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    VALIDATE_RESMAN_HANDLE(AuthzResourceManager);

    User = (PTOKEN_USER)AuthzpQueryToken(TokenHandle, TokenUser);
    if (User == NULL)
        goto Done;
    Groups = (PTOKEN_GROUPS)AuthzpQueryToken(TokenHandle, TokenGroups);
    if (Groups == NULL)
        goto Done;
    /* a restricted token may only do what its restricting SIDs are allowed as well */
    Restricted = (PTOKEN_GROUPS)AuthzpQueryToken(TokenHandle, TokenRestrictedSids);
    if (Restricted == NULL)
        goto Done;

    ClientCtx = AuthzpNewContext(User->User.Sid, AuthzResourceManager, pExpirationTime, Identifier, DynamicGroupArgs);
    if (ClientCtx == NULL)
        goto Done;

    /* the user may be deny-only, as in a filtered administrator token */
    ClientCtx->UserAttributes = User->User.Attributes;

    /* the token's mandatory label; a token without one is Medium, as the kernel takes it to be */
    Label = (PTOKEN_MANDATORY_LABEL)AuthzpQueryToken(TokenHandle, TokenIntegrityLevel);
    if (Label == NULL)
    {
        AuthzpFreeContext(ClientCtx);
        goto Done;
    }
    if (Label->Label.Sid != NULL && *GetSidSubAuthorityCount(Label->Label.Sid) != 0)
        ClientCtx->IntegrityRid = *GetSidSubAuthority(Label->Label.Sid, *GetSidSubAuthorityCount(Label->Label.Sid) - 1);
    if (GetTokenInformation(TokenHandle, TokenMandatoryPolicy, &Policy, sizeof(Policy), &Size))
        ClientCtx->MandatoryPolicy = Policy.Policy;

    if (!AuthzpSetGroups(ClientCtx, Groups->Groups, (Flags & AUTHZ_SKIP_TOKEN_GROUPS) ? 0 : Groups->GroupCount) ||
        !AuthzpSetRestrictedSids(ClientCtx, Restricted->Groups, Restricted->GroupCount))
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
    if (Restricted != NULL)
        LocalFree((HLOCAL)Restricted);
    if (Label != NULL)
        LocalFree((HLOCAL)Label);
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

    Ctx = AuthzpDuplicateContext(Src, ExpirationTime, Identifier, DynamicGroupArgs);
    if (Ctx == NULL)
        return FALSE;

    *phNewAuthzHandle = (AUTHZ_CLIENT_CONTEXT_HANDLE)Ctx;
    return TRUE;
}


/*
 * @implemented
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

    if (Src == NULL || pNewClientContext == NULL || (SidCount && Sids == NULL) ||
        (RestrictedSidCount && RestrictedSids == NULL))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    VALIDATE_CLIENTCTX_HANDLE(OrigClientContext);

    All = (PSID_AND_ATTRIBUTES)LocalAlloc(LMEM_FIXED, (Src->GroupCount + SidCount + Src->RestrictedSidCount +
                                                       RestrictedSidCount + 1) * sizeof(SID_AND_ATTRIBUTES));
    if (All == NULL)
    {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    for (i = 0; i < Src->GroupCount; i++)
        All[i] = Src->Groups[i];
    for (i = 0; i < SidCount; i++)
        All[Src->GroupCount + i] = Sids[i];

    Ctx = AuthzpDuplicateContext(Src, &Src->ExpirationTime, Src->Luid, Src->DynamicGroupArgs);
    if (Ctx == NULL || !AuthzpSetGroups(Ctx, All, Src->GroupCount + SidCount))
    {
        if (Ctx != NULL)
            AuthzpFreeContext(Ctx);
        LocalFree((HLOCAL)All);
        return FALSE;
    }

    /* the restricting SIDs given are added to those the context already has */
    for (i = 0; i < Src->RestrictedSidCount; i++)
        All[i] = Src->RestrictedSids[i];
    for (i = 0; i < RestrictedSidCount; i++)
        All[Src->RestrictedSidCount + i] = RestrictedSids[i];
    if (!AuthzpSetRestrictedSids(Ctx, All, Src->RestrictedSidCount + RestrictedSidCount))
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


/* does an ACE's SID apply to the client, in the SID list this pass uses? Deny ACEs also match deny-only SIDs */
static BOOL
AuthzpSidMatches(PAUTHZ_CLIENT_CONTEXT Ctx, DWORD SidSet, PSID AceSid, PSID PrincipalSelf, PSID Owner, BOOL ForDeny)
{
    PSID_AND_ATTRIBUTES Sids;
    DWORD i, Count;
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

    if (SidSet == AUTHZ_SID_SET_RESTRICTED)
    {
        Sids = Ctx->RestrictedSids;
        Count = Ctx->RestrictedSidCount;
    }
    else
    {
        /* the client's user always counts, but a deny-only user only for deny ACEs */
        if (EqualSid(AceSid, Ctx->UserSid))
            return ForDeny || !(Ctx->UserAttributes & SE_GROUP_USE_FOR_DENY_ONLY);
        Sids = Ctx->Groups;
        Count = Ctx->GroupCount;
    }

    for (i = 0; i < Count; i++)
    {
        if (!EqualSid(AceSid, Sids[i].Sid))
            continue;
        if (Sids[i].Attributes & SE_GROUP_ENABLED)
            return TRUE;
        if (ForDeny && (Sids[i].Attributes & SE_GROUP_USE_FOR_DENY_ONLY))
            return TRUE;
        return FALSE;
    }
    return FALSE;
}

/* does a SID start at Sid and end within the ACE that ends at End? */
static BOOL
AuthzpSidFits(PBYTE Sid, PBYTE End)
{
    if (Sid > End || (DWORD)(End - Sid) < GetSidLengthRequired(0))
        return FALSE;
    return (DWORD)(End - Sid) >= GetSidLengthRequired(((SID *)Sid)->SubAuthorityCount);
}

/*
 * The SID of an ACE of the allowed/denied kinds this check evaluates, or NULL to skip the ACE.
 * *Malformed is set for an ACE whose SID does not fit in it, *Callback for a callback ACE.
 */
static PSID
AuthzpAceSid(PACE_HEADER Header, BOOL HasObjectTypes, BOOL *Allow, BOOL *Callback, ACCESS_MASK *Mask,
             BOOL *Malformed)
{
    PBYTE End = (PBYTE)Header + Header->AceSize;
    PBYTE Sid;

    *Callback = FALSE;
    *Malformed = FALSE;
    switch (Header->AceType)
    {
        case ACCESS_ALLOWED_CALLBACK_ACE_TYPE:
        case ACCESS_DENIED_CALLBACK_ACE_TYPE:
            *Callback = TRUE;
            /* fall through */
        case ACCESS_ALLOWED_ACE_TYPE:
        case ACCESS_DENIED_ACE_TYPE:
        {
            PACCESS_ALLOWED_ACE Ace = (PACCESS_ALLOWED_ACE)Header;

            if (Header->AceSize < FIELD_OFFSET(ACCESS_ALLOWED_ACE, SidStart))
                goto Bad;
            *Allow = (Header->AceType == ACCESS_ALLOWED_ACE_TYPE ||
                      Header->AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE);
            *Mask = Ace->Mask;
            Sid = (PBYTE)&Ace->SidStart;
            break;
        }

        case ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE:
        case ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE:
            *Callback = TRUE;
            /* fall through */
        case ACCESS_ALLOWED_OBJECT_ACE_TYPE:
        case ACCESS_DENIED_OBJECT_ACE_TYPE:
        {
            PACCESS_ALLOWED_OBJECT_ACE Ace = (PACCESS_ALLOWED_OBJECT_ACE)Header;

            if (Header->AceSize < FIELD_OFFSET(ACCESS_ALLOWED_OBJECT_ACE, ObjectType))
                goto Bad;
            *Allow = (Header->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
                      Header->AceType == ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE);
            *Mask = Ace->Mask;
            Sid = (PBYTE)&Ace->ObjectType;
            if (Ace->Flags & ACE_OBJECT_TYPE_PRESENT)
                Sid += sizeof(GUID);
            if (Ace->Flags & ACE_INHERITED_OBJECT_TYPE_PRESENT)
                Sid += sizeof(GUID);
            /*
             * An object-specific ACE applies to the whole object only when it names no object type.
             * Object type lists are not evaluated, so when the caller asks about some, an ACE that
             * denies on one of them is taken to deny on the object.
             */
            if ((Ace->Flags & ACE_OBJECT_TYPE_PRESENT) && (*Allow || !HasObjectTypes))
                return NULL;
            break;
        }

        default:
            return NULL;
    }

    if (!AuthzpSidFits(Sid, End))
        goto Bad;
    return (PSID)Sid;

Bad:
    *Malformed = TRUE;
    return NULL;
}

/*
 * Does a callback ACE apply? The resource manager's callback decides. With no callback, or when it
 * fails, the condition cannot be settled: a deny ACE applies, an allow ACE does not.
 */
static BOOL
AuthzpCallbackApplies(PAUTHZ_CLIENT_CONTEXT Ctx, PACE_HEADER Header, PAUTHZ_ACCESS_REQUEST Request, BOOL Allow)
{
    PAUTHZ_RESMAN ResMan = (PAUTHZ_RESMAN)Ctx->AuthzResourceManager;
    BOOL Applicable = FALSE;

    if (ResMan == NULL || ResMan->pfnAccessCheck == NULL ||
        !ResMan->pfnAccessCheck((AUTHZ_CLIENT_CONTEXT_HANDLE)Ctx, Header, Request->OptionalArguments, &Applicable))
    {
        return !Allow;
    }
    return Applicable;
}

/*
 * The rights the client's mandatory label takes away, as the kernel's check does: an unlabeled
 * object is Medium with no-write-up, and READ_CONTROL and SYNCHRONIZE are never taken. An authz
 * request carries no generic mapping, so which specific rights read, write or execute is not known:
 * a policy that applies takes all of them.
 */
static ACCESS_MASK
AuthzpMandatoryDenied(PAUTHZ_CLIENT_CONTEXT Ctx, PSECURITY_DESCRIPTOR Sd)
{
    DWORD ObjectRid = SECURITY_MANDATORY_MEDIUM_RID, Policy = SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, i;
    ACCESS_MASK Denied = 0;
    BOOL Present = FALSE, Defaulted;
    PACL Sacl = NULL;

    if (!(Ctx->MandatoryPolicy & TOKEN_MANDATORY_POLICY_NO_WRITE_UP))
        return 0;

    if (GetSecurityDescriptorSacl(Sd, &Present, &Sacl, &Defaulted) && Present && Sacl != NULL)
    {
        for (i = 0; i < Sacl->AceCount; i++)
        {
            PSYSTEM_MANDATORY_LABEL_ACE Ace;
            PBYTE Sid;

            if (!GetAce(Sacl, i, (LPVOID *)&Ace))
                break;
            if (Ace->Header.AceType != SYSTEM_MANDATORY_LABEL_ACE_TYPE || (Ace->Header.AceFlags & INHERIT_ONLY_ACE))
                continue;
            Sid = (PBYTE)&Ace->SidStart;
            if (Ace->Header.AceSize < FIELD_OFFSET(SYSTEM_MANDATORY_LABEL_ACE, SidStart) ||
                !AuthzpSidFits(Sid, (PBYTE)Ace + Ace->Header.AceSize) ||
                *GetSidSubAuthorityCount((PSID)Sid) == 0)
            {
                /* a label that cannot be read is taken to be the highest */
                ObjectRid = MAXDWORD;
                Policy = SYSTEM_MANDATORY_LABEL_VALID_MASK;
                break;
            }
            ObjectRid = *GetSidSubAuthority((PSID)Sid, *GetSidSubAuthorityCount((PSID)Sid) - 1);
            Policy = Ace->Mask & SYSTEM_MANDATORY_LABEL_VALID_MASK;
            break;
        }
    }

    if (Ctx->IntegrityRid >= ObjectRid)
        return 0;

    if (Policy & SYSTEM_MANDATORY_LABEL_NO_WRITE_UP)
        Denied |= GENERIC_WRITE | GENERIC_ALL | DELETE | WRITE_DAC | WRITE_OWNER | SPECIFIC_RIGHTS_ALL;
    if (Policy & SYSTEM_MANDATORY_LABEL_NO_READ_UP)
        Denied |= GENERIC_READ | GENERIC_ALL | SPECIFIC_RIGHTS_ALL;
    if (Policy & SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP)
        Denied |= GENERIC_EXECUTE | GENERIC_ALL | SPECIFIC_RIGHTS_ALL;
    return Denied & ~(READ_CONTROL | SYNCHRONIZE);
}

/* evaluate the DACLs of the security descriptors in order for one SID list, as AccessCheck does */
static DWORD
AuthzpCheckPass(PAUTHZ_CLIENT_CONTEXT Ctx, DWORD SidSet, PAUTHZ_ACCESS_REQUEST Request,
                PSECURITY_DESCRIPTOR *Sds, DWORD SdCount, ACCESS_MASK *GrantedOut)
{
    ACCESS_MASK Desired = Request->DesiredAccess & ~MAXIMUM_ALLOWED;
    BOOL Maximum = (Request->DesiredAccess & MAXIMUM_ALLOWED) != 0;
    BOOL HasObjectTypes = (Request->ObjectTypeList != NULL && Request->ObjectTypeListLength != 0);
    ACCESS_MASK Granted = 0, Denied = 0;
    const ACCESS_MASK All = STANDARD_RIGHTS_ALL | SPECIFIC_RIGHTS_ALL;
    PSID Owner = NULL;
    BOOL Defaulted, Present, OwnerRightsAce = FALSE;
    PACL Dacl;
    DWORD s, i;

    *GrantedOut = 0;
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
            BOOL Allow, Callback, Malformed;
            ACCESS_MASK Mask;
            PSID Sid;
            BYTE OwnerRights[SECURITY_MAX_SID_SIZE];
            DWORD Size = sizeof(OwnerRights);

            if (!GetAce(Dacl, i, (LPVOID *)&Header) || (Header->AceFlags & INHERIT_ONLY_ACE))
                continue;
            Sid = AuthzpAceSid(Header, HasObjectTypes, &Allow, &Callback, &Mask, &Malformed);
            if (Malformed)
                return ERROR_INVALID_SECURITY_DESCR;
            if (Sid != NULL && CreateWellKnownSid(WinCreatorOwnerRightsSid, NULL, (PSID)OwnerRights, &Size) &&
                EqualSid(Sid, (PSID)OwnerRights))
                OwnerRightsAce = TRUE;
        }
    }
    if (!OwnerRightsAce && Owner != NULL && AuthzpSidMatches(Ctx, SidSet, Owner, NULL, NULL, FALSE))
        Granted |= READ_CONTROL | WRITE_DAC;

    for (s = 0; s < SdCount; s++)
    {
        if (!GetSecurityDescriptorDacl(Sds[s], &Present, &Dacl, &Defaulted) || !Present || Dacl == NULL)
            continue;
        for (i = 0; i < Dacl->AceCount; i++)
        {
            PACE_HEADER Header;
            BOOL Allow, Callback, Malformed;
            ACCESS_MASK Mask;
            PSID Sid;

            if (!GetAce(Dacl, i, (LPVOID *)&Header) || (Header->AceFlags & INHERIT_ONLY_ACE))
                continue;
            Sid = AuthzpAceSid(Header, HasObjectTypes, &Allow, &Callback, &Mask, &Malformed);
            if (Malformed)
                return ERROR_INVALID_SECURITY_DESCR;
            if (Sid == NULL || !AuthzpSidMatches(Ctx, SidSet, Sid, Request->PrincipalSelfSid, Owner, !Allow))
                continue;
            if (Callback && !AuthzpCallbackApplies(Ctx, Header, Request, Allow))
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
            return ERROR_ACCESS_DENIED;
        *GrantedOut = Granted | Desired;
        return ERROR_SUCCESS;
    }

    if (Desired & ~Granted)
        return ERROR_ACCESS_DENIED;
    *GrantedOut = Desired;
    return ERROR_SUCCESS;
}

/*
 * The client's groups decide first; a restricted client must also be allowed for its restricting
 * SIDs and gets only what both passes allow. The mandatory label then takes away what it denies.
 */
static DWORD
AuthzpCheck(PAUTHZ_CLIENT_CONTEXT Ctx, PAUTHZ_ACCESS_REQUEST Request,
            PSECURITY_DESCRIPTOR *Sds, DWORD SdCount, ACCESS_MASK *GrantedOut)
{
    ACCESS_MASK Desired = Request->DesiredAccess & ~MAXIMUM_ALLOWED;
    ACCESS_MASK MandatoryDenied = AuthzpMandatoryDenied(Ctx, Sds[0]);
    ACCESS_MASK Granted = 0, Second = 0;
    DWORD Error;

    *GrantedOut = 0;
    if (Desired & MandatoryDenied)
        return ERROR_ACCESS_DENIED;

    Error = AuthzpCheckPass(Ctx, AUTHZ_SID_SET_GROUPS, Request, Sds, SdCount, &Granted);
    if (Error == ERROR_SUCCESS && Ctx->RestrictedSidCount != 0)
    {
        Error = AuthzpCheckPass(Ctx, AUTHZ_SID_SET_RESTRICTED, Request, Sds, SdCount, &Second);
        Granted &= Second;
    }
    if (Error != ERROR_SUCCESS)
        return Error;

    Granted &= ~MandatoryDenied;
    if (Granted == 0 && (Request->DesiredAccess & MAXIMUM_ALLOWED))
        return ERROR_ACCESS_DENIED;
    *GrantedOut = Granted;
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
 * @implemented (no auditing; object type lists are not evaluated)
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
            /* a copy of the context: the caller may free its own before the results */
            Results->ClientContext = AuthzpDuplicateContext(Ctx, &Ctx->ExpirationTime, Ctx->Luid,
                                                            Ctx->DynamicGroupArgs);
            for (i = 0; Results->ClientContext != NULL && i < SdCount; i++)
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

    if (Results == NULL || pRequest == NULL || pReply == NULL || Results->SdCount == 0 ||
        Results->ClientContext == NULL)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    Error = AuthzpCheck(Results->ClientContext, pRequest, Results->Sd, Results->SdCount, &Granted);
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
    if (Results->ClientContext != NULL)
        AuthzpFreeContext(Results->ClientContext);
    LocalFree((HLOCAL)Results);
    return TRUE;
}

/* EOF */
