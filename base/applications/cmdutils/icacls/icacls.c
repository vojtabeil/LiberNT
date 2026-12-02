/*
 * PROJECT:     LiberNT ICACLS Command
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Displays and changes the access control lists of files and directories
 * COPYRIGHT:   Copyright 2026 LiberNT Project
 *
 * The DACL is changed through SetNamedSecurityInfo with only the explicit
 * ACEs; the MARTA provider (ntmarta) adds the inherited ACEs from the parent
 * and propagates inheritable ACEs to the children, as on Windows.
 */

#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#include <windef.h>
#include <winbase.h>
#include <winnls.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlwapi.h>
#include <strsafe.h>

#include <conutils.h>

#include "resource.h"

/* ------------------------------------------------------------------------- */
/* Rights                                                                    */

typedef struct _RIGHT_NAME
{
    PCWSTR Name;
    ACCESS_MASK Mask;
} RIGHT_NAME;

/* The simple rights, in the order they are shown */
static const RIGHT_NAME SimpleRights[] =
{
    { L"F",  FILE_ALL_ACCESS },                    /* 0x1F01FF */
    { L"M",  0x001301BF },
    { L"RX", FILE_GENERIC_READ | FILE_GENERIC_EXECUTE }, /* 0x1200A9 */
    { L"R",  FILE_GENERIC_READ },                  /* 0x120089 */
    { L"W",  0x00100116 },
    { L"D",  DELETE | SYNCHRONIZE },
};

/* The specific rights, in the order they are shown */
static const RIGHT_NAME SpecificRights[] =
{
    { L"DE",   DELETE },
    { L"Rc",   READ_CONTROL },
    { L"WDAC", WRITE_DAC },
    { L"WO",   WRITE_OWNER },
    { L"S",    SYNCHRONIZE },
    { L"AS",   ACCESS_SYSTEM_SECURITY },
    { L"MA",   MAXIMUM_ALLOWED },
    { L"GR",   GENERIC_READ },
    { L"GW",   GENERIC_WRITE },
    { L"GE",   GENERIC_EXECUTE },
    { L"GA",   GENERIC_ALL },
    { L"RD",   FILE_READ_DATA },
    { L"WD",   FILE_WRITE_DATA },
    { L"AD",   FILE_APPEND_DATA },
    { L"REA",  FILE_READ_EA },
    { L"WEA",  FILE_WRITE_EA },
    { L"X",    FILE_EXECUTE },
    { L"DC",   FILE_DELETE_CHILD },
    { L"RA",   FILE_READ_ATTRIBUTES },
    { L"WA",   FILE_WRITE_ATTRIBUTES },
};

static GENERIC_MAPPING FileMapping =
{
    FILE_GENERIC_READ,
    FILE_GENERIC_WRITE,
    FILE_GENERIC_EXECUTE,
    FILE_ALL_ACCESS
};

/* ------------------------------------------------------------------------- */
/* Operations                                                                */

typedef enum _OP_KIND
{
    OpGrant,
    OpGrantReplace,
    OpDeny,
    OpRemove,
    OpRemoveGrants,
    OpRemoveDenies,
    OpInheritanceEnable,
    OpInheritanceDisable,
    OpInheritanceRemove,
    OpSetOwner,
    OpReset
} OP_KIND;

typedef struct _OPERATION
{
    OP_KIND Kind;
    PSID Sid;
    ACCESS_MASK Mask;
    BYTE Flags;         /* ACE inheritance flags */
    PCWSTR Text;        /* the argument, for messages */
} OPERATION, *POPERATION;

static OPERATION Operations[256];
static ULONG OperationCount = 0;

static BOOL Recurse = FALSE;           /* /T */
static BOOL ContinueOnError = FALSE;   /* /C */
static BOOL LinkItself = FALSE;        /* /L */
static BOOL Quiet = FALSE;             /* /Q */

static ULONG Succeeded = 0;
static ULONG Failed = 0;
static DWORD LastError = ERROR_SUCCESS;
static BOOL Stop = FALSE;

/* ------------------------------------------------------------------------- */
/* Output                                                                    */

static VOID
PrintSystemError(_In_ PCWSTR Prefix, _In_ DWORD Error)
{
    PWSTR Message = NULL;
    SIZE_T Length;

    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS,
                   NULL, Error, 0, (PWSTR)&Message, 0, NULL);
    if (Message)
    {
        Length = wcslen(Message);
        while (Length && (Message[Length - 1] == L'\n' || Message[Length - 1] == L'\r'))
            Message[--Length] = UNICODE_NULL;
        ConPrintf(StdErr, L"%s: %s\n", Prefix, Message);
        LocalFree(Message);
    }
    else
    {
        ConPrintf(StdErr, L"%s: Error %lu\n", Prefix, Error);
    }
}

static VOID
FormatSid(_In_ PSID Sid, _Out_writes_(cchBuffer) PWSTR Buffer, _In_ DWORD cchBuffer)
{
    WCHAR Name[256], Domain[256];
    DWORD cchName = ARRAYSIZE(Name), cchDomain = ARRAYSIZE(Domain);
    SID_NAME_USE Use;
    PWSTR SidString;

    if (LookupAccountSidW(NULL, Sid, Name, &cchName, Domain, &cchDomain, &Use))
    {
        if (Domain[0])
            StringCchPrintfW(Buffer, cchBuffer, L"%s\\%s", Domain, Name);
        else
            StringCchCopyW(Buffer, cchBuffer, Name);
        return;
    }

    if (ConvertSidToStringSidW(Sid, &SidString))
    {
        StringCchCopyW(Buffer, cchBuffer, SidString);
        LocalFree(SidString);
        return;
    }

    StringCchCopyW(Buffer, cchBuffer, L"?");
}

static VOID
FormatMask(_In_ ACCESS_MASK Mask, _Out_writes_(cchBuffer) PWSTR Buffer, _In_ DWORD cchBuffer)
{
    ACCESS_MASK Remaining = Mask;
    SIZE_T i;
    BOOL First = TRUE;

    Buffer[0] = UNICODE_NULL;

    /* The largest simple rights the mask contains, each adding something new */
    for (i = 0; i < ARRAYSIZE(SimpleRights); i++)
    {
        if ((Mask & SimpleRights[i].Mask) != SimpleRights[i].Mask)
            continue;
        if (!(Remaining & SimpleRights[i].Mask & ~SYNCHRONIZE))
            continue;
        if (!First)
            StringCchCatW(Buffer, cchBuffer, L",");
        StringCchCatW(Buffer, cchBuffer, SimpleRights[i].Name);
        Remaining &= ~SimpleRights[i].Mask;
        First = FALSE;
    }

    /* SYNCHRONIZE belongs to every simple right; do not list it next to one */
    if (!First)
        Remaining &= ~SYNCHRONIZE;

    for (i = 0; i < ARRAYSIZE(SpecificRights); i++)
    {
        if (!(Remaining & SpecificRights[i].Mask))
            continue;
        if (!First)
            StringCchCatW(Buffer, cchBuffer, L",");
        StringCchCatW(Buffer, cchBuffer, SpecificRights[i].Name);
        Remaining &= ~SpecificRights[i].Mask;
        First = FALSE;
    }
}

/* "BUILTIN\Users:(OI)(CI)(RX)" */
static BOOL
FormatAce(_In_ PACE_HEADER Header, _Out_writes_(cchBuffer) PWSTR Buffer, _In_ DWORD cchBuffer)
{
    WCHAR Name[512], Rights[128];
    PSID Sid;
    ACCESS_MASK Mask;
    BOOL Deny = FALSE, Label = FALSE;

    switch (Header->AceType)
    {
        case ACCESS_ALLOWED_ACE_TYPE:
            Sid = &((PACCESS_ALLOWED_ACE)Header)->SidStart;
            Mask = ((PACCESS_ALLOWED_ACE)Header)->Mask;
            break;
        case ACCESS_DENIED_ACE_TYPE:
            Sid = &((PACCESS_DENIED_ACE)Header)->SidStart;
            Mask = ((PACCESS_DENIED_ACE)Header)->Mask;
            Deny = TRUE;
            break;
        case SYSTEM_MANDATORY_LABEL_ACE_TYPE:
            Sid = &((PSYSTEM_MANDATORY_LABEL_ACE)Header)->SidStart;
            Mask = ((PSYSTEM_MANDATORY_LABEL_ACE)Header)->Mask;
            Label = TRUE;
            break;
        default:
            return FALSE;
    }

    FormatSid(Sid, Name, ARRAYSIZE(Name));
    StringCchPrintfW(Buffer, cchBuffer, L"%s:", Name);

    if (Header->AceFlags & INHERITED_ACE)
        StringCchCatW(Buffer, cchBuffer, L"(I)");
    if (Header->AceFlags & OBJECT_INHERIT_ACE)
        StringCchCatW(Buffer, cchBuffer, L"(OI)");
    if (Header->AceFlags & CONTAINER_INHERIT_ACE)
        StringCchCatW(Buffer, cchBuffer, L"(CI)");
    if (Header->AceFlags & INHERIT_ONLY_ACE)
        StringCchCatW(Buffer, cchBuffer, L"(IO)");
    if (Header->AceFlags & NO_PROPAGATE_INHERIT_ACE)
        StringCchCatW(Buffer, cchBuffer, L"(NP)");

    if (Label)
    {
        Rights[0] = UNICODE_NULL;
        if (Mask & SYSTEM_MANDATORY_LABEL_NO_WRITE_UP)
            StringCchCatW(Rights, ARRAYSIZE(Rights), L"NW");
        if (Mask & SYSTEM_MANDATORY_LABEL_NO_READ_UP)
            StringCchCatW(Rights, ARRAYSIZE(Rights), Rights[0] ? L",NR" : L"NR");
        if (Mask & SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP)
            StringCchCatW(Rights, ARRAYSIZE(Rights), Rights[0] ? L",NX" : L"NX");
        StringCchCatW(Buffer, cchBuffer, L"(");
        StringCchCatW(Buffer, cchBuffer, Rights);
        StringCchCatW(Buffer, cchBuffer, L")");
        return TRUE;
    }

    /* Denying everything is shown as "no access" */
    if (Deny && (Mask & FILE_ALL_ACCESS) == FILE_ALL_ACCESS)
    {
        StringCchCatW(Buffer, cchBuffer, L"(N)");
        return TRUE;
    }

    if (Deny)
        StringCchCatW(Buffer, cchBuffer, L"(DENY)");

    FormatMask(Mask, Rights, ARRAYSIZE(Rights));
    StringCchCatW(Buffer, cchBuffer, L"(");
    StringCchCatW(Buffer, cchBuffer, Rights);
    StringCchCatW(Buffer, cchBuffer, L")");
    return TRUE;
}

static VOID
DisplayAcl(_In_ PCWSTR Path, _In_opt_ PACL Dacl, _In_opt_ PACL Sacl)
{
    WCHAR Line[1024];
    PACE_HEADER Header;
    SIZE_T Indent = wcslen(Path) + 1;
    BOOL First = TRUE;
    DWORD i;
    PACL Lists[2];
    int List;

    Lists[0] = Dacl;
    Lists[1] = Sacl;

    for (List = 0; List < 2; List++)
    {
        if (Lists[List] == NULL)
            continue;

        for (i = 0; i < Lists[List]->AceCount; i++)
        {
            if (!GetAce(Lists[List], i, (PVOID *)&Header))
                continue;
            if (List == 1 && Header->AceType != SYSTEM_MANDATORY_LABEL_ACE_TYPE)
                continue;
            if (!FormatAce(Header, Line, ARRAYSIZE(Line)))
                continue;

            if (First)
                ConPrintf(StdOut, L"%s %s\n", Path, Line);
            else
                ConPrintf(StdOut, L"%*s%s\n", (int)Indent, L"", Line);
            First = FALSE;
        }
    }

    if (First)
        ConPrintf(StdOut, L"%s \n", Path);
    else
        ConPuts(StdOut, L"\n");
}

/* ------------------------------------------------------------------------- */
/* ACL building                                                              */

typedef struct _ACE_LIST
{
    ULONG Count;
    PACE_HEADER Aces[1024];
} ACE_LIST, *PACE_LIST;

static PSID
AceSid(_In_ PACE_HEADER Header)
{
    switch (Header->AceType)
    {
        case ACCESS_ALLOWED_ACE_TYPE:
            return &((PACCESS_ALLOWED_ACE)Header)->SidStart;
        case ACCESS_DENIED_ACE_TYPE:
            return &((PACCESS_DENIED_ACE)Header)->SidStart;
        default:
            return NULL;
    }
}

static PACE_HEADER
NewAce(_In_ BYTE Type, _In_ BYTE Flags, _In_ ACCESS_MASK Mask, _In_ PSID Sid)
{
    DWORD SidLength = GetLengthSid(Sid);
    DWORD Size = FIELD_OFFSET(ACCESS_ALLOWED_ACE, SidStart) + SidLength;
    PACCESS_ALLOWED_ACE Ace = malloc(Size);

    if (Ace == NULL)
        return NULL;

    Ace->Header.AceType = Type;
    Ace->Header.AceFlags = Flags;
    Ace->Header.AceSize = (WORD)Size;
    Ace->Mask = Mask;
    CopySid(SidLength, &Ace->SidStart, Sid);
    return &Ace->Header;
}

static PACE_HEADER
CopyAce(_In_ PACE_HEADER Header)
{
    PACE_HEADER Copy = malloc(Header->AceSize);

    if (Copy)
        CopyMemory(Copy, Header, Header->AceSize);
    return Copy;
}

static VOID
RemoveAt(_Inout_ PACE_LIST List, _In_ ULONG Index)
{
    free(List->Aces[Index]);
    MoveMemory(&List->Aces[Index], &List->Aces[Index + 1], (List->Count - Index - 1) * sizeof(PACE_HEADER));
    List->Count--;
}

static BOOL
InsertAt(_Inout_ PACE_LIST List, _In_ ULONG Index, _In_ PACE_HEADER Ace)
{
    if (Ace == NULL || List->Count == ARRAYSIZE(List->Aces))
    {
        free(Ace);
        return FALSE;
    }
    MoveMemory(&List->Aces[Index + 1], &List->Aces[Index], (List->Count - Index) * sizeof(PACE_HEADER));
    List->Aces[Index] = Ace;
    List->Count++;
    return TRUE;
}

static VOID
FreeList(_Inout_ PACE_LIST List)
{
    ULONG i;

    for (i = 0; i < List->Count; i++)
        free(List->Aces[i]);
    List->Count = 0;
}

/* Generic rights apply to the object itself only through the file mapping;
   an inherit-only ACE keeps them for the objects that inherit it */
static ACCESS_MASK
MapMask(_In_ ACCESS_MASK Mask, _In_ BYTE Flags)
{
    if (!(Flags & INHERIT_ONLY_ACE))
        MapGenericMask(&Mask, &FileMapping);
    return Mask;
}

/* Grant or deny: merge into an explicit ACE of the same kind, SID and
   inheritance, or add a new one at the start of its block */
static BOOL
AddAccess(_Inout_ PACE_LIST List, _In_ BYTE Type, _In_ PSID Sid, _In_ ACCESS_MASK Mask, _In_ BYTE Flags,
          _Inout_ PULONG InsertPosition)
{
    ULONG i;
    PACCESS_ALLOWED_ACE Ace;

    Mask = MapMask(Mask, Flags);

    for (i = 0; i < List->Count; i++)
    {
        Ace = (PACCESS_ALLOWED_ACE)List->Aces[i];
        if (Ace->Header.AceType == Type &&
            !(Ace->Header.AceFlags & INHERITED_ACE) &&
            (Ace->Header.AceFlags & VALID_INHERIT_FLAGS) == Flags &&
            EqualSid(&Ace->SidStart, Sid))
        {
            Ace->Mask |= Mask;
            return TRUE;
        }
    }

    return InsertAt(List, (*InsertPosition)++, NewAce(Type, Flags, Mask, Sid));
}

static VOID
RemoveSid(_Inout_ PACE_LIST List, _In_ PSID Sid, _In_ BOOL Allowed, _In_ BOOL Denied)
{
    ULONG i = 0;
    PACE_HEADER Header;
    PSID AceSidPtr;

    while (i < List->Count)
    {
        Header = List->Aces[i];
        AceSidPtr = AceSid(Header);
        if (AceSidPtr && !(Header->AceFlags & INHERITED_ACE) && EqualSid(AceSidPtr, Sid) &&
            ((Allowed && Header->AceType == ACCESS_ALLOWED_ACE_TYPE) ||
             (Denied && Header->AceType == ACCESS_DENIED_ACE_TYPE)))
        {
            RemoveAt(List, i);
            continue;
        }
        i++;
    }
}

/* Where new ACEs of a kind go: denies at the start, allows after the explicit denies */
static ULONG
FirstPositionFor(_In_ const ACE_LIST *List, _In_ BYTE Type)
{
    ULONG i;

    if (Type == ACCESS_DENIED_ACE_TYPE)
        return 0;

    for (i = 0; i < List->Count; i++)
    {
        if (List->Aces[i]->AceFlags & INHERITED_ACE)
            break;
        if (List->Aces[i]->AceType != ACCESS_DENIED_ACE_TYPE)
            break;
    }
    return i;
}

static PACL
BuildAcl(_In_ const ACE_LIST *List, _In_ BOOL ExplicitOnly)
{
    DWORD Size = sizeof(ACL);
    PACL Acl;
    ULONG i;

    for (i = 0; i < List->Count; i++)
        Size += List->Aces[i]->AceSize;

    Acl = malloc(Size);
    if (Acl == NULL || !InitializeAcl(Acl, Size, ACL_REVISION))
    {
        free(Acl);
        return NULL;
    }

    for (i = 0; i < List->Count; i++)
    {
        if (ExplicitOnly && (List->Aces[i]->AceFlags & INHERITED_ACE))
            continue;
        if (!AddAce(Acl, ACL_REVISION, MAXDWORD, List->Aces[i], List->Aces[i]->AceSize))
        {
            free(Acl);
            return NULL;
        }
    }
    return Acl;
}

/* ------------------------------------------------------------------------- */
/* Processing one object                                                     */

static BOOL
NeedsDaclChange(VOID)
{
    ULONG i;

    for (i = 0; i < OperationCount; i++)
    {
        if (Operations[i].Kind != OpSetOwner)
            return TRUE;
    }
    return FALSE;
}

static BOOL
IsDisplayOnly(VOID)
{
    return OperationCount == 0;
}

static DWORD
ModifyObject(_In_ PCWSTR Path, _In_ BOOL IsDirectory)
{
    PSECURITY_DESCRIPTOR Descriptor = NULL;
    SECURITY_DESCRIPTOR_CONTROL Control = 0;
    DWORD Revision, Error;
    PACL Dacl = NULL, NewDacl;
    ACE_LIST *List;
    BOOL Protected;
    ULONG i, j, AllowPosition = 0, DenyPosition = 0;
    PACE_HEADER Header;
    POPERATION Op;
    SECURITY_INFORMATION Information;
    BOOL DaclChanged = FALSE;

    /* The owner first: it may be what gives the right to change the DACL */
    for (i = 0; i < OperationCount; i++)
    {
        if (Operations[i].Kind != OpSetOwner)
            continue;
        Error = SetNamedSecurityInfoW((PWSTR)Path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                                      Operations[i].Sid, NULL, NULL, NULL);
        if (Error != ERROR_SUCCESS)
            return Error;
    }

    if (!NeedsDaclChange())
        return ERROR_SUCCESS;

    Error = GetNamedSecurityInfoW((PWSTR)Path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                  NULL, NULL, &Dacl, NULL, &Descriptor);
    if (Error != ERROR_SUCCESS)
        return Error;

    GetSecurityDescriptorControl(Descriptor, &Control, &Revision);
    Protected = !!(Control & SE_DACL_PROTECTED);

    List = calloc(1, sizeof(ACE_LIST));
    if (List == NULL)
    {
        LocalFree(Descriptor);
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    for (i = 0; Dacl && i < Dacl->AceCount; i++)
    {
        if (GetAce(Dacl, i, (PVOID *)&Header))
            InsertAt(List, List->Count, CopyAce(Header));
    }
    LocalFree(Descriptor);

    for (i = 0; i < OperationCount; i++)
    {
        Op = &Operations[i];

        /* Each entry goes to the front of its block, as on Windows: the last one named comes first */
        {
            AllowPosition = FirstPositionFor(List, ACCESS_ALLOWED_ACE_TYPE);
            DenyPosition = FirstPositionFor(List, ACCESS_DENIED_ACE_TYPE);
        }

        /* A file has nothing to pass an inheritable entry on to: Windows drops it */
        if (!IsDirectory && (Op->Flags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)) &&
            (Op->Kind == OpGrant || Op->Kind == OpDeny))
            continue;

        switch (Op->Kind)
        {
            case OpGrantReplace:
                RemoveSid(List, Op->Sid, TRUE, FALSE);
                AllowPosition = min(AllowPosition, FirstPositionFor(List, ACCESS_ALLOWED_ACE_TYPE));
                /* fall through */
            case OpGrant:
                if (!AddAccess(List, ACCESS_ALLOWED_ACE_TYPE, Op->Sid, Op->Mask, Op->Flags, &AllowPosition))
                {
                    FreeList(List);
                    free(List);
                    return ERROR_NOT_ENOUGH_MEMORY;
                }
                break;

            case OpDeny:
                if (!AddAccess(List, ACCESS_DENIED_ACE_TYPE, Op->Sid, Op->Mask, Op->Flags, &DenyPosition))
                {
                    FreeList(List);
                    free(List);
                    return ERROR_NOT_ENOUGH_MEMORY;
                }
                break;

            case OpRemove:
                RemoveSid(List, Op->Sid, TRUE, TRUE);
                break;
            case OpRemoveGrants:
                RemoveSid(List, Op->Sid, TRUE, FALSE);
                break;
            case OpRemoveDenies:
                RemoveSid(List, Op->Sid, FALSE, TRUE);
                break;

            case OpInheritanceEnable:
                Protected = FALSE;
                break;

            case OpInheritanceDisable:
                /* Keep what is inherited now, as explicit ACEs */
                if (!Protected)
                {
                    for (j = 0; j < List->Count; j++)
                        List->Aces[j]->AceFlags &= ~INHERITED_ACE;
                }
                Protected = TRUE;
                break;

            case OpInheritanceRemove:
                j = 0;
                while (j < List->Count)
                {
                    if (List->Aces[j]->AceFlags & INHERITED_ACE)
                        RemoveAt(List, j);
                    else
                        j++;
                }
                Protected = TRUE;
                break;

            case OpReset:
                /* Only what the parent passes on */
                j = 0;
                while (j < List->Count)
                {
                    if (!(List->Aces[j]->AceFlags & INHERITED_ACE))
                        RemoveAt(List, j);
                    else
                        j++;
                }
                Protected = FALSE;
                break;

            case OpSetOwner:
                break;
        }
        DaclChanged = TRUE;
    }

    Error = ERROR_SUCCESS;
    if (DaclChanged)
    {
        /* Inherited ACEs are recomputed from the parent unless the DACL is protected */
        NewDacl = BuildAcl(List, !Protected);
        if (NewDacl == NULL)
        {
            Error = ERROR_NOT_ENOUGH_MEMORY;
        }
        else
        {
            Information = DACL_SECURITY_INFORMATION |
                          (Protected ? PROTECTED_DACL_SECURITY_INFORMATION
                                     : UNPROTECTED_DACL_SECURITY_INFORMATION);
            Error = SetNamedSecurityInfoW((PWSTR)Path, SE_FILE_OBJECT, Information,
                                          NULL, NULL, NewDacl, NULL);
            free(NewDacl);
        }
    }

    FreeList(List);
    free(List);
    return Error;
}

static DWORD
DisplayObject(_In_ PCWSTR Path)
{
    PSECURITY_DESCRIPTOR Descriptor = NULL, LabelDescriptor = NULL;
    PACL Dacl = NULL, Sacl = NULL;
    DWORD Error;

    Error = GetNamedSecurityInfoW((PWSTR)Path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                  NULL, NULL, &Dacl, NULL, &Descriptor);
    if (Error != ERROR_SUCCESS)
        return Error;

    /* The integrity label, when the object has one */
    if (GetNamedSecurityInfoW((PWSTR)Path, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
                              NULL, NULL, NULL, &Sacl, &LabelDescriptor) != ERROR_SUCCESS)
    {
        Sacl = NULL;
    }

    DisplayAcl(Path, Dacl, Sacl);

    LocalFree(Descriptor);
    if (LabelDescriptor)
        LocalFree(LabelDescriptor);
    return ERROR_SUCCESS;
}

static VOID
ProcessObject(_In_ PCWSTR Path)
{
    DWORD Error, Attributes;

    if (Stop)
        return;

    Attributes = GetFileAttributesW(Path);
    if (Attributes == INVALID_FILE_ATTRIBUTES)
        Error = GetLastError();
    else if (IsDisplayOnly())
        Error = DisplayObject(Path);
    else
        Error = ModifyObject(Path, !!(Attributes & FILE_ATTRIBUTE_DIRECTORY));

    if (Error == ERROR_SUCCESS)
    {
        Succeeded++;
        if (!IsDisplayOnly() && !Quiet)
            ConResPrintf(StdOut, IDS_PROCESSED, Path);
        return;
    }

    Failed++;
    LastError = Error;
    PrintSystemError(Path, Error);
    if (!ContinueOnError)
        Stop = TRUE;
}

/* ------------------------------------------------------------------------- */
/* Walking                                                                   */

static BOOL
IsDirectoryToEnter(_In_ const WIN32_FIND_DATAW *Data)
{
    if (!(Data->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
        return FALSE;
    /* Junctions and directory links are not followed */
    if (Data->dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
        return FALSE;
    return TRUE;
}

static VOID
WalkDirectory(_In_ PCWSTR Directory, _In_ PCWSTR Pattern)
{
    WCHAR Search[MAX_PATH * 2], Child[MAX_PATH * 2];
    WIN32_FIND_DATAW Data;
    HANDLE Find;

    StringCchPrintfW(Search, ARRAYSIZE(Search), L"%s\\*", Directory);
    Find = FindFirstFileW(Search, &Data);
    if (Find == INVALID_HANDLE_VALUE)
    {
        DWORD Error = GetLastError();

        /* An empty match is no error; a directory that cannot be read is */
        if (Error != ERROR_FILE_NOT_FOUND && Error != ERROR_NO_MORE_FILES)
        {
            Failed++;
            LastError = Error;
            PrintSystemError(Search, Error);
            if (!ContinueOnError)
                Stop = TRUE;
        }
        return;
    }

    do
    {
        if (!wcscmp(Data.cFileName, L".") || !wcscmp(Data.cFileName, L".."))
            continue;

        StringCchPrintfW(Child, ARRAYSIZE(Child), L"%s\\%s", Directory, Data.cFileName);

        if (PathMatchSpecW(Data.cFileName, Pattern))
            ProcessObject(Child);

        if (Recurse && IsDirectoryToEnter(&Data))
            WalkDirectory(Child, Pattern);
    }
    while (!Stop && FindNextFileW(Find, &Data));

    FindClose(Find);
}

static VOID
ProcessName(_In_ PCWSTR Name)
{
    WCHAR Directory[MAX_PATH * 2];
    PCWSTR Pattern;
    PWSTR Slash;
    DWORD Attributes;

    if (wcschr(Name, L'*') || wcschr(Name, L'?'))
    {
        /* A pattern in the last component */
        StringCchCopyW(Directory, ARRAYSIZE(Directory), Name);
        Slash = wcsrchr(Directory, L'\\');
        if (Slash == NULL)
            Slash = wcsrchr(Directory, L'/');
        if (Slash)
        {
            *Slash = UNICODE_NULL;
            Pattern = Name + (Slash - Directory) + 1;
        }
        else
        {
            StringCchCopyW(Directory, ARRAYSIZE(Directory), L".");
            Pattern = Name;
        }
        WalkDirectory(Directory, Pattern);
        return;
    }

    /* With /T the name is looked for as a pattern: no match is no error */
    if (Recurse && GetFileAttributesW(Name) == INVALID_FILE_ATTRIBUTES)
        return;

    ProcessObject(Name);

    if (Recurse && !Stop)
    {
        Attributes = GetFileAttributesW(Name);
        if (Attributes != INVALID_FILE_ATTRIBUTES &&
            (Attributes & FILE_ATTRIBUTE_DIRECTORY) &&
            !(Attributes & FILE_ATTRIBUTE_REPARSE_POINT))
        {
            WalkDirectory(Name, L"*");
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Command line                                                              */

static PSID
ResolveTrustee(_In_ PCWSTR Name)
{
    PSID Sid = NULL, Copy;
    BYTE Buffer[SECURITY_MAX_SID_SIZE];
    WCHAR Domain[256];
    DWORD cbSid = sizeof(Buffer), cchDomain = ARRAYSIZE(Domain), Length;
    SID_NAME_USE Use;

    if (Name[0] == L'*')
    {
        if (!ConvertStringSidToSidW(Name + 1, &Sid))
            return NULL;
        Length = GetLengthSid(Sid);
        Copy = malloc(Length);
        if (Copy)
            CopySid(Length, Copy, Sid);
        LocalFree(Sid);
        return Copy;
    }

    if (!LookupAccountNameW(NULL, Name, (PSID)Buffer, &cbSid, Domain, &cchDomain, &Use))
        return NULL;

    Length = GetLengthSid((PSID)Buffer);
    Copy = malloc(Length);
    if (Copy)
        CopySid(Length, Copy, (PSID)Buffer);
    return Copy;
}

static BOOL
LookupRight(_In_ PCWSTR Name, _In_ SIZE_T Length, _In_ const RIGHT_NAME *Table, _In_ SIZE_T Count,
            _Out_ ACCESS_MASK *Mask)
{
    SIZE_T i;

    for (i = 0; i < Count; i++)
    {
        if (wcslen(Table[i].Name) == Length && !_wcsnicmp(Table[i].Name, Name, Length))
        {
            *Mask = Table[i].Mask;
            return TRUE;
        }
    }
    return FALSE;
}

/* "(OI)(CI)(RX)", "F", "(OI)(CI)F", "(RD,WD,AD)" */
static BOOL
ParsePermission(_In_ PCWSTR Text, _Out_ ACCESS_MASK *Mask, _Out_ BYTE *Flags)
{
    PCWSTR p = Text, End, Item, ItemEnd;
    ACCESS_MASK Right;
    BOOL HaveRights = FALSE;
    SIZE_T Length;

    *Mask = 0;
    *Flags = 0;

    while (*p)
    {
        if (*p == L'(')
        {
            End = wcschr(p, L')');
            if (End == NULL)
                return FALSE;
            Item = p + 1;
            p = End + 1;
        }
        else
        {
            Item = p;
            End = p + wcslen(p);
            p = End;
        }

        Length = End - Item;
        if (Length == 0)
            return FALSE;

        /* Inheritance */
        if (Length == 2 && !_wcsnicmp(Item, L"OI", 2)) { *Flags |= OBJECT_INHERIT_ACE; continue; }
        if (Length == 2 && !_wcsnicmp(Item, L"CI", 2)) { *Flags |= CONTAINER_INHERIT_ACE; continue; }
        if (Length == 2 && !_wcsnicmp(Item, L"IO", 2)) { *Flags |= INHERIT_ONLY_ACE; continue; }
        if (Length == 2 && !_wcsnicmp(Item, L"NP", 2)) { *Flags |= NO_PROPAGATE_INHERIT_ACE; continue; }
        if (Length == 1 && !_wcsnicmp(Item, L"I", 1))  { continue; }

        /* Rights, separated by commas */
        while (Item < End)
        {
            ItemEnd = Item;
            while (ItemEnd < End && *ItemEnd != L',')
                ItemEnd++;
            Length = ItemEnd - Item;

            if (Length == 1 && (*Item == L'N' || *Item == L'n'))
            {
                /* Shown for a deny of everything, but refused as input, as on Windows */
                return FALSE;
            }
            else if (!LookupRight(Item, Length, SimpleRights, ARRAYSIZE(SimpleRights), &Right) &&
                     !LookupRight(Item, Length, SpecificRights, ARRAYSIZE(SpecificRights), &Right))
            {
                /* "RC" is accepted in any case */
                return FALSE;
            }

            *Mask |= Right;
            HaveRights = TRUE;
            Item = (ItemEnd < End) ? ItemEnd + 1 : ItemEnd;
        }
    }

    if (!HaveRights)
        return FALSE;
    /* An inherit-only ACE without inheritance would apply to nothing */
    if ((*Flags & INHERIT_ONLY_ACE) && !(*Flags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)))
        return FALSE;
    return TRUE;
}

static int
InvalidParameter(_In_ PCWSTR Argument)
{
    ConResPrintf(StdErr, IDS_INVALID_PARAMETER, Argument);
    return ERROR_INVALID_PARAMETER;
}

static int
TrusteeNotFound(_In_ PCWSTR Name, _In_ DWORD Error)
{
    PrintSystemError(Name, Error ? Error : ERROR_NONE_MAPPED);
    ConResPrintf(StdOut, IDS_SUMMARY, 0UL, 1UL);
    return Error ? Error : ERROR_NONE_MAPPED;
}

/* "name:perm" for /grant and /deny */
static int
AddAccessOperation(_In_ OP_KIND Kind, _In_ PCWSTR Argument)
{
    WCHAR Name[512];
    PCWSTR Colon = wcsrchr(Argument, L':');
    POPERATION Op;

    if (Colon == NULL || Colon == Argument || OperationCount == ARRAYSIZE(Operations))
        return InvalidParameter(Argument);

    StringCchCopyNW(Name, ARRAYSIZE(Name), Argument, Colon - Argument);

    Op = &Operations[OperationCount];
    Op->Kind = Kind;
    Op->Text = Argument;
    if (!ParsePermission(Colon + 1, &Op->Mask, &Op->Flags))
        return InvalidParameter(Argument);

    Op->Sid = ResolveTrustee(Name);
    if (Op->Sid == NULL)
        return TrusteeNotFound(Name, GetLastError());

    OperationCount++;
    return 0;
}

static int
AddSidOperation(_In_ OP_KIND Kind, _In_ PCWSTR Name)
{
    POPERATION Op;

    if (OperationCount == ARRAYSIZE(Operations))
        return InvalidParameter(Name);

    Op = &Operations[OperationCount];
    Op->Kind = Kind;
    Op->Text = Name;
    Op->Mask = 0;
    Op->Flags = 0;
    Op->Sid = ResolveTrustee(Name);
    if (Op->Sid == NULL)
        return TrusteeNotFound(Name, GetLastError());

    OperationCount++;
    return 0;
}

static int
AddSimpleOperation(_In_ OP_KIND Kind, _In_ PCWSTR Argument)
{
    if (OperationCount == ARRAYSIZE(Operations))
        return InvalidParameter(Argument);

    Operations[OperationCount].Kind = Kind;
    Operations[OperationCount].Sid = NULL;
    Operations[OperationCount].Text = Argument;
    OperationCount++;
    return 0;
}

static VOID
EnablePrivilege(_In_ PCWSTR Name)
{
    HANDLE Token;
    TOKEN_PRIVILEGES Privileges;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &Token))
        return;

    Privileges.PrivilegeCount = 1;
    Privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(NULL, Name, &Privileges.Privileges[0].Luid))
        AdjustTokenPrivileges(Token, FALSE, &Privileges, 0, NULL, NULL);

    CloseHandle(Token);
}

int wmain(int argc, wchar_t *argv[])
{
    PCWSTR Name;
    OP_KIND Kind;
    int i, Result;

    ConInitStdStreams();

    if (argc < 2)
    {
        ConResPuts(StdOut, IDS_USAGE);
        return ERROR_INVALID_PARAMETER;
    }

    if (!wcscmp(argv[1], L"/?") || !wcscmp(argv[1], L"-?"))
    {
        ConResPuts(StdOut, IDS_USAGE);
        return 0;
    }

    Name = argv[1];
    if (Name[0] == L'/')
        return InvalidParameter(Name);

    for (i = 2; i < argc; i++)
    {
        PCWSTR Arg = argv[i];

        if (Arg[0] != L'/')
            return InvalidParameter(Arg);

        if (!_wcsicmp(Arg, L"/T"))
            Recurse = TRUE;
        else if (!_wcsicmp(Arg, L"/C"))
            ContinueOnError = TRUE;
        else if (!_wcsicmp(Arg, L"/L"))
            LinkItself = TRUE;
        else if (!_wcsicmp(Arg, L"/Q"))
            Quiet = TRUE;
        else if (!_wcsicmp(Arg, L"/grant") || !_wcsicmp(Arg, L"/grant:r") || !_wcsicmp(Arg, L"/deny"))
        {
            Kind = !_wcsicmp(Arg, L"/grant") ? OpGrant : !_wcsicmp(Arg, L"/deny") ? OpDeny : OpGrantReplace;
            if (i + 1 >= argc || argv[i + 1][0] == L'/')
                return InvalidParameter(Arg);
            while (i + 1 < argc && argv[i + 1][0] != L'/')
            {
                Result = AddAccessOperation(Kind, argv[++i]);
                if (Result != 0)
                    return Result;
            }
        }
        else if (!_wcsicmp(Arg, L"/remove") || !_wcsicmp(Arg, L"/remove:g") || !_wcsicmp(Arg, L"/remove:d"))
        {
            Kind = !_wcsicmp(Arg, L"/remove") ? OpRemove : !_wcsicmp(Arg, L"/remove:g") ? OpRemoveGrants : OpRemoveDenies;
            if (i + 1 >= argc || argv[i + 1][0] == L'/')
                return InvalidParameter(Arg);
            while (i + 1 < argc && argv[i + 1][0] != L'/')
            {
                Result = AddSidOperation(Kind, argv[++i]);
                if (Result != 0)
                    return Result;
            }
        }
        else if (!_wcsicmp(Arg, L"/inheritance:e"))
            AddSimpleOperation(OpInheritanceEnable, Arg);
        else if (!_wcsicmp(Arg, L"/inheritance:d"))
            AddSimpleOperation(OpInheritanceDisable, Arg);
        else if (!_wcsicmp(Arg, L"/inheritance:r"))
            AddSimpleOperation(OpInheritanceRemove, Arg);
        else if (!_wcsicmp(Arg, L"/reset"))
            AddSimpleOperation(OpReset, Arg);
        else if (!_wcsicmp(Arg, L"/setowner"))
        {
            if (i + 1 >= argc)
                return InvalidParameter(Arg);
            Result = AddSidOperation(OpSetOwner, argv[++i]);
            if (Result != 0)
                return Result;
            EnablePrivilege(SE_TAKE_OWNERSHIP_NAME);
            EnablePrivilege(SE_RESTORE_NAME);
        }
        else if (!_wcsicmp(Arg, L"/save") || !_wcsicmp(Arg, L"/restore") ||
                 !_wcsicmp(Arg, L"/setintegritylevel") || !_wcsicmp(Arg, L"/findsid") ||
                 !_wcsicmp(Arg, L"/verify") || !_wcsicmp(Arg, L"/substitute"))
        {
            ConResPrintf(StdErr, IDS_NOT_SUPPORTED, Arg);
            return ERROR_NOT_SUPPORTED;
        }
        else
        {
            return InvalidParameter(Arg);
        }
    }

    /* /L is accepted; the security of a symbolic link is that of its target here */
    UNREFERENCED_PARAMETER(LinkItself);

    ProcessName(Name);

    ConResPrintf(StdOut, IDS_SUMMARY, Succeeded, Failed);

    if (Failed != 0 && !ContinueOnError)
        return (int)LastError;
    return 0;
}

/* EOF */
