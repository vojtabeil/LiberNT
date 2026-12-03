/*
 * PROJECT:     Local Security Authority Server DLL
 * LICENSE:     GPL - See COPYING in the top level directory
 * FILE:        dll/win32/lsasrv/authport.c
 * PURPOSE:     LsaAuthenticationPort server routines
 * COPYRIGHT:   Copyright 2009 Eric Kohl
 */

#include "lsasrv.h"

#include <ndk/lpcfuncs.h>

static LIST_ENTRY LsapLogonContextList;

static HANDLE AuthPortHandle = NULL;


/* FUNCTIONS ***************************************************************/

/*
 * NTLM local authentication. A client that authenticates to a server on this
 * machine without explicit credentials registers its own token under the
 * server challenge, and the server takes it when it gets the AUTHENTICATE
 * message. Callers run under the logon session lock of the port thread.
 */
#define LSAP_NTLM_LOCAL_SLOTS 32
#define LSAP_NTLM_LOCAL_LIFETIME (60LL * 10000000LL) /* 60 s */

typedef struct _LSAP_NTLM_LOCAL_ENTRY
{
    UCHAR Challenge[LSA_NTLM_LOCAL_CHALLENGE_LENGTH];
    HANDLE TokenHandle;
    LARGE_INTEGER Created;
} LSAP_NTLM_LOCAL_ENTRY;

static LSAP_NTLM_LOCAL_ENTRY LsapNtlmLocalEntries[LSAP_NTLM_LOCAL_SLOTS];

static
VOID
LsapNtlmLocalExpire(PLARGE_INTEGER Now)
{
    ULONG i;

    for (i = 0; i < LSAP_NTLM_LOCAL_SLOTS; i++)
    {
        if (LsapNtlmLocalEntries[i].TokenHandle &&
            Now->QuadPart - LsapNtlmLocalEntries[i].Created.QuadPart > LSAP_NTLM_LOCAL_LIFETIME)
        {
            NtClose(LsapNtlmLocalEntries[i].TokenHandle);
            RtlZeroMemory(&LsapNtlmLocalEntries[i], sizeof(LsapNtlmLocalEntries[i]));
        }
    }
}

static
NTSTATUS
LsapNtlmLocalOpenClient(PLSA_API_MSG RequestMsg,
                        PHANDLE ProcessHandle)
{
    OBJECT_ATTRIBUTES ObjectAttributes;

    /* The SSPI calls come over the untrusted secur32 connection that has no
       logon context, so open the caller by its client ID */
    InitializeObjectAttributes(&ObjectAttributes, NULL, 0, NULL, NULL);
    return NtOpenProcess(ProcessHandle,
                         PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION,
                         &ObjectAttributes,
                         &RequestMsg->h.ClientId);
}

static
NTSTATUS
LsapNtlmLocalRegister(PLSA_API_MSG RequestMsg)
{
    SECURITY_QUALITY_OF_SERVICE Qos;
    OBJECT_ATTRIBUTES ObjectAttributes;
    HANDLE ClientToken = NULL, Token = NULL;
    LARGE_INTEGER Now;
    ULONG i, Slot = 0;
    HANDLE ProcessHandle;
    NTSTATUS Status;

    Status = LsapNtlmLocalOpenClient(RequestMsg, &ProcessHandle);
    if (!NT_SUCCESS(Status))
        return Status;

    /* The client can only hand over a token it holds itself */
    Status = NtDuplicateObject(ProcessHandle,
                               RequestMsg->NtlmLocal.Request.TokenHandle,
                               NtCurrentProcess(),
                               &ClientToken,
                               TOKEN_DUPLICATE | TOKEN_QUERY,
                               0,
                               0);
    NtClose(ProcessHandle);
    if (!NT_SUCCESS(Status))
        return Status;

    Qos.Length = sizeof(Qos);
    Qos.ImpersonationLevel = SecurityImpersonation;
    Qos.ContextTrackingMode = SECURITY_STATIC_TRACKING;
    Qos.EffectiveOnly = FALSE;
    InitializeObjectAttributes(&ObjectAttributes, NULL, 0, NULL, NULL);
    ObjectAttributes.SecurityQualityOfService = &Qos;
    Status = NtDuplicateToken(ClientToken,
                              TOKEN_ALL_ACCESS,
                              &ObjectAttributes,
                              FALSE,
                              TokenImpersonation,
                              &Token);
    NtClose(ClientToken);
    if (!NT_SUCCESS(Status))
        return Status;

    NtQuerySystemTime(&Now);
    LsapNtlmLocalExpire(&Now);
    for (i = 0; i < LSAP_NTLM_LOCAL_SLOTS; i++)
    {
        if (!LsapNtlmLocalEntries[i].TokenHandle)
        {
            Slot = i;
            break;
        }
        if (LsapNtlmLocalEntries[i].Created.QuadPart < LsapNtlmLocalEntries[Slot].Created.QuadPart)
            Slot = i;
    }
    if (LsapNtlmLocalEntries[Slot].TokenHandle)
        NtClose(LsapNtlmLocalEntries[Slot].TokenHandle);

    RtlCopyMemory(LsapNtlmLocalEntries[Slot].Challenge,
                  RequestMsg->NtlmLocal.Request.Challenge,
                  LSA_NTLM_LOCAL_CHALLENGE_LENGTH);
    LsapNtlmLocalEntries[Slot].TokenHandle = Token;
    LsapNtlmLocalEntries[Slot].Created = Now;
    return STATUS_SUCCESS;
}

/*
 * The token the LSA keeps for the server is a copy it made itself, so the
 * object carries the security descriptor of a token of the LSA. Replace it
 * with the one a logon gives its token: the user of the token and the server
 * that takes it can open it, as can the administrators and the system.
 */
static
NTSTATUS
LsapNtlmLocalSetTokenSd(HANDLE TokenHandle,
                        HANDLE ServerProcess)
{
    PTOKEN_USER User = NULL, ServerUser = NULL;
    PSECURITY_DESCRIPTOR TokenSd = NULL;
    ULONG TokenSdSize;
    NTSTATUS Status;

    Status = LsapGetTokenUser(NULL, TokenHandle, &User);
    if (!NT_SUCCESS(Status))
        return Status;

    Status = LsapGetTokenUser(ServerProcess, NULL, &ServerUser);
    if (!NT_SUCCESS(Status))
        goto done;

    Status = LsapCreateTokenSd(User,
                               RtlEqualSid(User->User.Sid, ServerUser->User.Sid) ? NULL : ServerUser->User.Sid,
                               &TokenSd,
                               &TokenSdSize);
    if (!NT_SUCCESS(Status))
        goto done;

    Status = NtSetSecurityObject(TokenHandle,
                                 OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                                 DACL_SECURITY_INFORMATION,
                                 TokenSd);

done:
    if (TokenSd != NULL)
        RtlFreeHeap(RtlGetProcessHeap(), 0, TokenSd);
    if (ServerUser != NULL)
        RtlFreeHeap(RtlGetProcessHeap(), 0, ServerUser);
    RtlFreeHeap(RtlGetProcessHeap(), 0, User);
    return Status;
}

static
NTSTATUS
LsapNtlmLocalClaim(PLSA_API_MSG RequestMsg)
{
    LARGE_INTEGER Now;
    HANDLE ClientHandle = NULL, ProcessHandle;
    NTSTATUS Status;
    ULONG i;

    NtQuerySystemTime(&Now);
    LsapNtlmLocalExpire(&Now);
    for (i = 0; i < LSAP_NTLM_LOCAL_SLOTS; i++)
    {
        if (LsapNtlmLocalEntries[i].TokenHandle &&
            RtlEqualMemory(LsapNtlmLocalEntries[i].Challenge,
                           RequestMsg->NtlmLocal.Request.Challenge,
                           LSA_NTLM_LOCAL_CHALLENGE_LENGTH))
        {
            /* One use only: the entry goes away whether the copy works or not */
            Status = LsapNtlmLocalOpenClient(RequestMsg, &ProcessHandle);
            if (NT_SUCCESS(Status))
            {
                /*
                 * Without its own descriptor the token keeps the LSA's: the server still gets
                 * its handle, only reopening the token is harder. That is no reason to fail
                 * the logon.
                 */
                Status = LsapNtlmLocalSetTokenSd(LsapNtlmLocalEntries[i].TokenHandle,
                                                 ProcessHandle);
                if (!NT_SUCCESS(Status))
                    ERR("LsapNtlmLocalSetTokenSd() failed (Status 0x%08lx)\n", Status);
                Status = NtDuplicateObject(NtCurrentProcess(),
                                           LsapNtlmLocalEntries[i].TokenHandle,
                                           ProcessHandle,
                                           &ClientHandle,
                                           0,
                                           0,
                                           DUPLICATE_SAME_ACCESS);
                NtClose(ProcessHandle);
            }
            NtClose(LsapNtlmLocalEntries[i].TokenHandle);
            RtlZeroMemory(&LsapNtlmLocalEntries[i], sizeof(LsapNtlmLocalEntries[i]));
            if (NT_SUCCESS(Status))
                RequestMsg->NtlmLocal.Reply.TokenHandle = ClientHandle;
            return Status;
        }
    }
    return STATUS_NO_SUCH_LOGON_SESSION;
}

static NTSTATUS
LsapDeregisterLogonProcess(PLSA_API_MSG RequestMsg,
                           PLSAP_LOGON_CONTEXT LogonContext)
{
    TRACE("LsapDeregisterLogonProcess(%p %p)\n", RequestMsg, LogonContext);

    if (LogonContext == NULL)
        return STATUS_SUCCESS;

    RemoveEntryList(&LogonContext->Entry);

    NtClose(LogonContext->ClientProcessHandle);
    NtClose(LogonContext->ConnectionHandle);

    RtlFreeHeap(RtlGetProcessHeap(), 0, LogonContext);

    return STATUS_SUCCESS;
}


BOOL
LsapIsTrustedClient(
    _In_ HANDLE ProcessHandle)
{
    LUID TcbPrivilege = {SE_TCB_PRIVILEGE, 0};
    HANDLE TokenHandle = NULL;
    PTOKEN_PRIVILEGES Privileges = NULL;
    ULONG Size, i;
    BOOL Trusted = FALSE;
    NTSTATUS Status;

    Status = NtOpenProcessToken(ProcessHandle,
                                TOKEN_QUERY,
                                &TokenHandle);
    if (!NT_SUCCESS(Status))
        goto done;

    Status = NtQueryInformationToken(TokenHandle,
                                     TokenPrivileges,
                                     NULL,
                                     0,
                                     &Size);
    if (!NT_SUCCESS(Status) && Status != STATUS_BUFFER_TOO_SMALL)
        goto done;

    Privileges = RtlAllocateHeap(RtlGetProcessHeap(), 0, Size);
    if (Privileges == NULL)
        goto done;

    Status = NtQueryInformationToken(TokenHandle,
                                     TokenPrivileges,
                                     Privileges,
                                     Size,
                                     &Size);
    if (!NT_SUCCESS(Status))
        goto done;

    for (i = 0; i < Privileges->PrivilegeCount; i++)
    {
        if (RtlEqualLuid(&Privileges->Privileges[i].Luid, &TcbPrivilege))
        {
            Trusted = TRUE;
            break;
        }
    }

done:
    if (Privileges != NULL)
        RtlFreeHeap(RtlGetProcessHeap(), 0, Privileges);

    if (TokenHandle != NULL)
        NtClose(TokenHandle);

    return Trusted;
}


static NTSTATUS
LsapCheckLogonProcess(PLSA_API_MSG RequestMsg,
                      PLSAP_LOGON_CONTEXT *LogonContext)
{
    OBJECT_ATTRIBUTES ObjectAttributes;
    HANDLE ProcessHandle = NULL;
    PLSAP_LOGON_CONTEXT Context = NULL;
    NTSTATUS Status;

    TRACE("LsapCheckLogonProcess(%p)\n", RequestMsg);

    TRACE("Client ID: %p %p\n", RequestMsg->h.ClientId.UniqueProcess, RequestMsg->h.ClientId.UniqueThread);

    InitializeObjectAttributes(&ObjectAttributes,
                               NULL,
                               0,
                               NULL,
                               NULL);

    Status = NtOpenProcess(&ProcessHandle,
                           PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION,
                           &ObjectAttributes,
                           &RequestMsg->h.ClientId);
    if (!NT_SUCCESS(Status))
    {
        TRACE("NtOpenProcess() failed (Status %lx)\n", Status);
        return Status;
    }

    /* Allocate the logon context */
    Context = RtlAllocateHeap(RtlGetProcessHeap(),
                              HEAP_ZERO_MEMORY,
                              sizeof(LSAP_LOGON_CONTEXT));
    if (Context == NULL)
    {
        NtClose(ProcessHandle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    TRACE("New LogonContext: %p\n", Context);

    Context->ClientProcessHandle = ProcessHandle;

    switch (RequestMsg->ConnectInfo.TrustedCaller)
    {
        case NO:
            Context->TrustedCaller = FALSE;
            break;

        case YES:
        case CHECK:
        default:
            if (!LsapIsTrustedClient(ProcessHandle))
            {
                RtlFreeHeap(RtlGetProcessHeap(), 0, Context);
                NtClose(ProcessHandle);
                return STATUS_PORT_CONNECTION_REFUSED;
            }
            Context->TrustedCaller = TRUE;
            break;
    }

    TRACE("TrustedCaller: %u\n", Context->TrustedCaller);

    *LogonContext = Context;

    return STATUS_SUCCESS;
}


static NTSTATUS
LsapHandlePortConnection(PLSA_API_MSG RequestMsg)
{
    PLSAP_LOGON_CONTEXT LogonContext = NULL;
    HANDLE ConnectionHandle = NULL;
    BOOLEAN Accept;
    NTSTATUS Status = STATUS_SUCCESS;

    TRACE("LsapHandlePortConnection(%p)\n", RequestMsg);

    TRACE("Logon Process Name: %s\n", RequestMsg->ConnectInfo.LogonProcessNameBuffer);

    if (RequestMsg->ConnectInfo.CreateContext != FALSE)
    {
        Status = LsapCheckLogonProcess(RequestMsg,
                                       &LogonContext);

        RequestMsg->ConnectInfo.OperationalMode = 0x43218765;

        RequestMsg->ConnectInfo.Status = Status;
    }

    if (NT_SUCCESS(Status))
    {
        Accept = TRUE;
    }
    else
    {
        Accept = FALSE;
    }

    Status = NtAlpcAcceptConnectPort(&ConnectionHandle,
                                     AuthPortHandle,
                                     0,
                                     NULL,
                                     NULL,
                                     LogonContext,
                                     &RequestMsg->h,
                                     NULL,
                                     Accept);
    if (!NT_SUCCESS(Status))
    {
        ERR("NtAlpcAcceptConnectPort failed (Status 0x%lx)\n", Status);
        return Status;
    }

    if (Accept != FALSE)
    {
        if (LogonContext != NULL)
        {
            LogonContext->ConnectionHandle = ConnectionHandle;

            InsertHeadList(&LsapLogonContextList,
                           &LogonContext->Entry);
        }
    }

    return Status;
}


NTSTATUS WINAPI
AuthPortThreadRoutine(PVOID Param)
{
    PLSAP_LOGON_CONTEXT LogonContext;
    PLSA_API_MSG ReplyMsg = NULL;
    LSA_API_MSG RequestMsg;
    NTSTATUS Status;
    SIZE_T BufferLength;
    struct
    {
        ALPC_MESSAGE_ATTRIBUTES Header;
        ALPC_CONTEXT_ATTR Context;
    } ReceiveAttributes;

    TRACE("AuthPortThreadRoutine() called\n");

    Status = STATUS_SUCCESS;

    for (;;)
    {
        TRACE("Reply: %p\n", ReplyMsg);
        ReceiveAttributes.Header.AllocatedAttributes = ALPC_MESSAGE_CONTEXT_ATTRIBUTE;
        ReceiveAttributes.Header.ValidAttributes = 0;
        BufferLength = sizeof(RequestMsg);
        Status = NtAlpcSendWaitReceivePort(AuthPortHandle,
                                           ReplyMsg ? ALPC_MSGFLG_REPLY_MESSAGE : 0,
                                           (PPORT_MESSAGE)ReplyMsg,
                                           NULL,
                                           (PPORT_MESSAGE)&RequestMsg,
                                           &BufferLength,
                                           &ReceiveAttributes.Header,
                                           NULL);
        if (!NT_SUCCESS(Status))
        {
            TRACE("NtAlpcSendWaitReceivePort() failed (Status %lx)\n", Status);
            if (ReplyMsg == NULL)
                break;
            ReplyMsg = NULL;
            continue;
        }

        LogonContext = NULL;
        if (ReceiveAttributes.Header.ValidAttributes & ALPC_MESSAGE_CONTEXT_ATTRIBUTE)
            LogonContext = ReceiveAttributes.Context.PortContext;

        TRACE("Received message\n");

        switch (RequestMsg.h.u2.s2.Type & ~(LPC_CONTINUATION_REQUIRED | LPC_NO_IMPERSONATE | LPC_KERNELMODE_MESSAGE))
        {
            case LPC_CONNECTION_REQUEST:
                TRACE("Port connection request\n");
                Status = LsapHandlePortConnection(&RequestMsg);
                ReplyMsg = NULL;
                break;

            case LPC_PORT_CLOSED:
                TRACE("Port closed\n");
                ReplyMsg = NULL;
                break;

            case LPC_CLIENT_DIED:
                TRACE("Client died\n");
                ReplyMsg = NULL;
                break;

            default:
                TRACE("Received request (ApiNumber: %lu)\n", RequestMsg.ApiNumber);

                LsapLockLogonSessions();

                switch (RequestMsg.ApiNumber)
                {
                    case LSASS_REQUEST_CALL_AUTHENTICATION_PACKAGE:
                        RequestMsg.Status = LsapCallAuthenticationPackage(&RequestMsg,
                                                                          LogonContext);
                        ReplyMsg = &RequestMsg;
                        break;

                    case LSASS_REQUEST_DEREGISTER_LOGON_PROCESS:

                        ReplyMsg = &RequestMsg;
                        RequestMsg.Status = STATUS_SUCCESS;
                        NtAlpcSendWaitReceivePort(AuthPortHandle,
                                                  ALPC_MSGFLG_REPLY_MESSAGE,
                                                  &ReplyMsg->h,
                                                  NULL,
                                                  NULL,
                                                  NULL,
                                                  NULL,
                                                  NULL);

                        LsapDeregisterLogonProcess(&RequestMsg,
                                                   LogonContext);

                        ReplyMsg = NULL;
                        break;

                    case LSASS_REQUEST_LOGON_USER:
                        RequestMsg.Status = LsapLogonUser(&RequestMsg,
                                                          LogonContext);
                        ReplyMsg = &RequestMsg;
                        break;

                    case LSASS_REQUEST_SSPI_NETWORK_LOGON:
                        RequestMsg.Status = LsapSspiNetworkLogon(&RequestMsg,
                                                                 LogonContext);
                        ReplyMsg = &RequestMsg;
                        break;

                    case LSASS_REQUEST_NTLM_LOCAL_REGISTER:
                        RequestMsg.Status = LsapNtlmLocalRegister(&RequestMsg);
                        ReplyMsg = &RequestMsg;
                        break;

                    case LSASS_REQUEST_NTLM_LOCAL_CLAIM:
                        RequestMsg.Status = LsapNtlmLocalClaim(&RequestMsg);
                        ReplyMsg = &RequestMsg;
                        break;

                    case LSASS_REQUEST_LOOKUP_AUTHENTICATION_PACKAGE:
                        RequestMsg.Status = LsapLookupAuthenticationPackage(&RequestMsg,
                                                                            LogonContext);
                        ReplyMsg = &RequestMsg;
                        break;

                    case LSASS_REQUEST_ENUM_LOGON_SESSIONS:
                        RequestMsg.Status = LsapEnumLogonSessions(&RequestMsg);
                        ReplyMsg = &RequestMsg;
                        break;

                    case LSASS_REQUEST_GET_LOGON_SESSION_DATA:
                        RequestMsg.Status = LsapGetLogonSessionData(&RequestMsg);
                        ReplyMsg = &RequestMsg;
                        break;

                    case LSASS_REQUEST_POLICY_CHANGE_NOTIFY:
                        RequestMsg.Status = LsapRegisterNotification(&RequestMsg);
                        ReplyMsg = &RequestMsg;
                        break;

                    default:
                        RequestMsg.Status = STATUS_INVALID_SYSTEM_SERVICE;
                        ReplyMsg = &RequestMsg;
                        break;
                }

                LsapUnlockLogonSessions();
                break;
        }
    }

    return STATUS_SUCCESS;
}


NTSTATUS
StartAuthenticationPort(VOID)
{
    static SECURITY_DESCRIPTOR AuthPortSd;
    static PACL AuthPortSacl;
    OBJECT_ATTRIBUTES ObjectAttributes;
    ALPC_PORT_ATTRIBUTES PortAttributes;
    UNICODE_STRING PortName;
    DWORD ThreadId;
    UNICODE_STRING EventName;
    HANDLE EventHandle;
    HANDLE ThreadHandle;
    NTSTATUS Status;

    TRACE("StartAuthenticationPort()\n");

    /* Initialize the logon context list */
    InitializeListHead(&LsapLogonContextList);

    RtlInitUnicodeString(&PortName,
                         L"\\LsaAuthenticationPort");

    {
        SID_IDENTIFIER_AUTHORITY LabelAuthority = {SECURITY_MANDATORY_LABEL_AUTHORITY};
        PSID UntrustedSid = NULL;
        ULONG SaclSize;

        Status = RtlAllocateAndInitializeSid(&LabelAuthority, 1, SECURITY_MANDATORY_UNTRUSTED_RID,
                                             0, 0, 0, 0, 0, 0, 0, &UntrustedSid);
        if (!NT_SUCCESS(Status)) return Status;
        SaclSize = sizeof(ACL) + sizeof(SYSTEM_MANDATORY_LABEL_ACE) + RtlLengthSid(UntrustedSid);
        AuthPortSacl = RtlAllocateHeap(RtlGetProcessHeap(), 0, SaclSize);
        if (!AuthPortSacl) return STATUS_NO_MEMORY;
        RtlCreateAcl(AuthPortSacl, SaclSize, ACL_REVISION);
        RtlAddMandatoryAce(AuthPortSacl, ACL_REVISION, 0, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
                           SYSTEM_MANDATORY_LABEL_ACE_TYPE, UntrustedSid);
        RtlCreateSecurityDescriptor(&AuthPortSd, SECURITY_DESCRIPTOR_REVISION);
        RtlSetDaclSecurityDescriptor(&AuthPortSd, TRUE, NULL, FALSE);
        RtlSetSaclSecurityDescriptor(&AuthPortSd, TRUE, AuthPortSacl, FALSE);
    }

    InitializeObjectAttributes(&ObjectAttributes,
                               &PortName,
                               0,
                               NULL,
                               &AuthPortSd);

    RtlZeroMemory(&PortAttributes, sizeof(PortAttributes));
    PortAttributes.Flags = ALPC_PORFLG_ALLOW_IMPERSONATION;
    PortAttributes.MaxMessageLength = sizeof(LSA_API_MSG);
    PortAttributes.MaxPoolUsage = sizeof(LSA_API_MSG) * 32;
    PortAttributes.SecurityQos.Length = sizeof(PortAttributes.SecurityQos);
    PortAttributes.SecurityQos.ImpersonationLevel = SecurityIdentification;
    PortAttributes.SecurityQos.ContextTrackingMode = SECURITY_DYNAMIC_TRACKING;
    Status = NtAlpcCreatePort(&AuthPortHandle, &ObjectAttributes, &PortAttributes);
    if (!NT_SUCCESS(Status))
    {
        WARN("NtAlpcCreatePort() failed (Status %lx)\n", Status);
        return Status;
    }

    RtlInitUnicodeString(&EventName,
                         L"\\SECURITY\\LSA_AUTHENTICATION_INITIALIZED");
    InitializeObjectAttributes(&ObjectAttributes,
                               &EventName,
                               OBJ_CASE_INSENSITIVE | OBJ_PERMANENT,
                               NULL,
                               NULL);
    Status = NtOpenEvent(&EventHandle,
                         EVENT_MODIFY_STATE,
                         &ObjectAttributes);
    if (!NT_SUCCESS(Status))
    {
        TRACE("NtOpenEvent failed (Status 0x%08lx)\n", Status);

        Status = NtCreateEvent(&EventHandle,
                               EVENT_MODIFY_STATE,
                               &ObjectAttributes,
                               NotificationEvent,
                               FALSE);
        if (!NT_SUCCESS(Status))
        {
            WARN("NtCreateEvent failed (Status 0x%08lx)\n", Status);
            return Status;
        }
    }

    Status = NtSetEvent(EventHandle, NULL);
    NtClose(EventHandle);
    if (!NT_SUCCESS(Status))
    {
        WARN("NtSetEvent failed (Status 0x%08lx)\n", Status);
        return Status;
    }

    ThreadHandle = CreateThread(NULL,
                                0x1000,
                                (LPTHREAD_START_ROUTINE)AuthPortThreadRoutine,
                                NULL,
                                0,
                                &ThreadId);
    if (ThreadHandle != NULL)
        CloseHandle(ThreadHandle);


    return STATUS_SUCCESS;
}

/* EOF */
