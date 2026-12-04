/*
 * PROJECT:     LiberNT Performance Counters
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Process performance object
 * COPYRIGHT:   Copyright 2026 LiberNT Project
 */

#define WIN32_NO_STATUS
#include <windows.h>
#include <winperf.h>
#include <stdio.h>
#define NTOS_MODE_USER
#include <ndk/exfuncs.h>
#include <ndk/kefuncs.h>
#include <ndk/rtlfuncs.h>
#include <ndk/pstypes.h>

#define PERFPROC_PROCESS 230

typedef struct _PERFPROC_COUNTER
{
    DWORD Name;
    LONG Scale;
    DWORD Detail;
    DWORD Type;
    DWORD Size;
    DWORD Offset;
} PERFPROC_COUNTER;

/* Windows counter indices; the help text of a counter is its index plus one */
static const PERFPROC_COUNTER ProcessCounters[] =
{
    { 6, 0, PERF_DETAIL_NOVICE, PERF_100NSEC_TIMER, 8, 8 },                 /* % Processor Time */
    { 142, 0, PERF_DETAIL_ADVANCED, PERF_100NSEC_TIMER, 8, 16 },            /* % User Time */
    { 144, 0, PERF_DETAIL_ADVANCED, PERF_100NSEC_TIMER, 8, 24 },            /* % Privileged Time */
    { 172, -6, PERF_DETAIL_EXPERT, PERF_COUNTER_LARGE_RAWCOUNT, 8, 32 },    /* Virtual Bytes Peak */
    { 174, -6, PERF_DETAIL_EXPERT, PERF_COUNTER_LARGE_RAWCOUNT, 8, 40 },    /* Virtual Bytes */
    { 28, -1, PERF_DETAIL_NOVICE, PERF_COUNTER_COUNTER, 4, 48 },            /* Page Faults/sec */
    { 680, 0, PERF_DETAIL_ADVANCED, PERF_COUNTER_RAWCOUNT, 4, 52 },         /* Thread Count */
    { 178, -5, PERF_DETAIL_EXPERT, PERF_COUNTER_LARGE_RAWCOUNT, 8, 56 },    /* Working Set Peak */
    { 180, -5, PERF_DETAIL_NOVICE, PERF_COUNTER_LARGE_RAWCOUNT, 8, 64 },    /* Working Set */
    { 182, -6, PERF_DETAIL_ADVANCED, PERF_COUNTER_LARGE_RAWCOUNT, 8, 72 },  /* Page File Bytes Peak */
    { 184, -6, PERF_DETAIL_ADVANCED, PERF_COUNTER_LARGE_RAWCOUNT, 8, 80 },  /* Page File Bytes */
    { 186, -5, PERF_DETAIL_ADVANCED, PERF_COUNTER_LARGE_RAWCOUNT, 8, 88 },  /* Private Bytes */
    { 684, -4, PERF_DETAIL_ADVANCED, PERF_ELAPSED_TIME, 8, 96 },            /* Elapsed Time */
    { 682, 0, PERF_DETAIL_ADVANCED, PERF_COUNTER_RAWCOUNT, 4, 104 },        /* Priority Base */
    { 784, -1, PERF_DETAIL_ADVANCED, PERF_COUNTER_RAWCOUNT, 4, 108 },       /* ID Process */
    { 1410, -1, PERF_DETAIL_ADVANCED, PERF_COUNTER_RAWCOUNT, 4, 112 },      /* Creating Process ID */
    { 952, 0, PERF_DETAIL_ADVANCED, PERF_COUNTER_RAWCOUNT, 4, 116 },        /* Handle Count */
    { 56, -5, PERF_DETAIL_ADVANCED, PERF_COUNTER_RAWCOUNT, 4, 120 },        /* Pool Paged Bytes */
    { 58, -5, PERF_DETAIL_ADVANCED, PERF_COUNTER_RAWCOUNT, 4, 124 },        /* Pool Nonpaged Bytes */
    { 1412, 0, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 128 },     /* IO Read Operations/sec */
    { 1414, 0, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 136 },     /* IO Write Operations/sec */
    { 1416, 0, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 144 },     /* IO Data Operations/sec */
    { 1418, 0, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 152 },     /* IO Other Operations/sec */
    { 1420, -4, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 160 },    /* IO Read Bytes/sec */
    { 1422, -4, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 168 },    /* IO Write Bytes/sec */
    { 1424, -4, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 176 },    /* IO Data Bytes/sec */
    { 1426, -4, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 184 },    /* IO Other Bytes/sec */
    { 1478, -5, PERF_DETAIL_ADVANCED, PERF_COUNTER_LARGE_RAWCOUNT, 8, 192 },/* Working Set - Private */
};
#define PROCESS_DATA_SIZE 200


static LONG OpenCount;

static BOOL
PerfProcWanted(const WCHAR *Query, DWORD Index)
{
    const WCHAR *p = Query;

    if (!Query || !*Query || !_wcsicmp(Query, L"Global"))
        return TRUE;
    if (!_wcsicmp(Query, L"Costly") || !_wcsnicmp(Query, L"Foreign", 7))
        return FALSE;
    while (*p)
    {
        WCHAR *End;
        DWORD Value;

        while (*p == ' ')
            p++;
        if (!*p)
            break;
        Value = wcstoul(p, &End, 10);
        if (End == p)
            return FALSE;
        if (Value == Index)
            return TRUE;
        p = End;
    }
    return FALSE;
}

/* The instance name Windows uses: the image name without its extension, "Idle" for process 0 */
static void
PerfProcBaseName(const SYSTEM_PROCESS_INFORMATION *Info, WCHAR *Name, SIZE_T Count)
{
    SIZE_T Length, i;
    const WCHAR *Dot = NULL;

    if (!Info->ImageName.Buffer || !Info->ImageName.Length)
    {
        wcsncpy(Name, Info->UniqueProcessId ? L"System" : L"Idle", Count);
        Name[Count - 1] = 0;
        return;
    }
    Length = Info->ImageName.Length / sizeof(WCHAR);
    for (i = 0; i < Length; i++)
        if (Info->ImageName.Buffer[i] == L'.')
            Dot = &Info->ImageName.Buffer[i];
    if (Dot)
        Length = Dot - Info->ImageName.Buffer;
    if (Length >= Count)
        Length = Count - 1;
    memcpy(Name, Info->ImageName.Buffer, Length * sizeof(WCHAR));
    Name[Length] = 0;
}

static DWORD
PerfProcNameSize(const WCHAR *Name)
{
    return (DWORD)(((wcslen(Name) + 1) * sizeof(WCHAR) + 7) & ~7);
}

#define PUT32(Block, Offset, Value) (*(DWORD *)((BYTE *)(Block) + (Offset)) = (DWORD)(Value))
#define PUT64(Block, Offset, Value) (*(ULONGLONG *)((BYTE *)(Block) + (Offset)) = (ULONGLONG)(Value))

static BYTE *
PerfProcWriteInstance(BYTE *Out, const WCHAR *Name, const BYTE *Data)
{
    PERF_INSTANCE_DEFINITION *Instance = (PERF_INSTANCE_DEFINITION *)Out;
    DWORD NameSize = PerfProcNameSize(Name);

    RtlZeroMemory(Out, sizeof(*Instance) + NameSize);
    Instance->ByteLength = sizeof(*Instance) + NameSize;
    Instance->UniqueID = PERF_NO_UNIQUE_ID;
    Instance->NameOffset = sizeof(*Instance);
    Instance->NameLength = (DWORD)((wcslen(Name) + 1) * sizeof(WCHAR));
    wcscpy((WCHAR *)(Instance + 1), Name);
    memcpy(Out + Instance->ByteLength, Data, PROCESS_DATA_SIZE);
    return Out + Instance->ByteLength + PROCESS_DATA_SIZE;
}

static void
PerfProcFill(BYTE *Block, const SYSTEM_PROCESS_INFORMATION *Info)
{
    RtlZeroMemory(Block, PROCESS_DATA_SIZE);
    PUT32(Block, 0, PROCESS_DATA_SIZE);
    PUT64(Block, 8, Info->UserTime.QuadPart + Info->KernelTime.QuadPart);
    PUT64(Block, 16, Info->UserTime.QuadPart);
    PUT64(Block, 24, Info->KernelTime.QuadPart);
    PUT64(Block, 32, Info->PeakVirtualSize);
    PUT64(Block, 40, Info->VirtualSize);
    PUT32(Block, 48, Info->PageFaultCount);
    PUT32(Block, 52, Info->NumberOfThreads);
    PUT64(Block, 56, Info->PeakWorkingSetSize);
    PUT64(Block, 64, Info->WorkingSetSize);
    PUT64(Block, 72, Info->PeakPagefileUsage);
    PUT64(Block, 80, Info->PagefileUsage);
    PUT64(Block, 88, Info->PrivatePageCount);
    PUT64(Block, 96, Info->CreateTime.QuadPart);
    PUT32(Block, 104, Info->BasePriority);
    PUT32(Block, 108, (ULONG_PTR)Info->UniqueProcessId);
    PUT32(Block, 112, (ULONG_PTR)Info->InheritedFromUniqueProcessId);
    PUT32(Block, 116, Info->HandleCount);
    PUT32(Block, 120, Info->QuotaPagedPoolUsage);
    PUT32(Block, 124, Info->QuotaNonPagedPoolUsage);
    PUT64(Block, 128, Info->ReadOperationCount.QuadPart);
    PUT64(Block, 136, Info->WriteOperationCount.QuadPart);
    PUT64(Block, 144, Info->ReadOperationCount.QuadPart + Info->WriteOperationCount.QuadPart);
    PUT64(Block, 152, Info->OtherOperationCount.QuadPart);
    PUT64(Block, 160, Info->ReadTransferCount.QuadPart);
    PUT64(Block, 168, Info->WriteTransferCount.QuadPart);
    PUT64(Block, 176, Info->ReadTransferCount.QuadPart + Info->WriteTransferCount.QuadPart);
    PUT64(Block, 184, Info->OtherTransferCount.QuadPart);
    PUT64(Block, 192, Info->WorkingSetPrivateSize.QuadPart);
}

static PSYSTEM_PROCESS_INFORMATION
PerfProcSnapshot(void)
{
    ULONG Size = 256 * 1024, Needed = 0;
    PSYSTEM_PROCESS_INFORMATION Info;
    NTSTATUS Status;

    for (;;)
    {
        Info = HeapAlloc(GetProcessHeap(), 0, Size);
        if (!Info)
            return NULL;
        Status = NtQuerySystemInformation(SystemProcessInformation, Info, Size, &Needed);
        if (Status != STATUS_INFO_LENGTH_MISMATCH)
            break;
        HeapFree(GetProcessHeap(), 0, Info);
        Size = max(Size * 2, Needed + 64 * 1024);
    }
    if (!NT_SUCCESS(Status))
    {
        HeapFree(GetProcessHeap(), 0, Info);
        return NULL;
    }
    return Info;
}

static DWORD
PerfProcProcess(BYTE **Cursor, BYTE *End)
{
    PSYSTEM_PROCESS_INFORMATION Info, Entry;
    PERF_OBJECT_TYPE *Object;
    PERF_COUNTER_DEFINITION *Definition;
    BYTE Block[PROCESS_DATA_SIZE], Sum[PROCESS_DATA_SIZE];
    WCHAR Name[MAX_PATH], (*Names)[MAX_PATH];
    DWORD Total, Count = 0, i, j;
    LARGE_INTEGER Now;
    BYTE *Out;

    Info = PerfProcSnapshot();
    if (!Info)
        return ERROR_NOT_ENOUGH_MEMORY;
    for (Entry = Info;; Entry = (PSYSTEM_PROCESS_INFORMATION)((BYTE *)Entry + Entry->NextEntryOffset))
    {
        Count++;
        if (!Entry->NextEntryOffset)
            break;
    }
    Names = HeapAlloc(GetProcessHeap(), 0, Count * sizeof(*Names));
    if (!Names)
    {
        HeapFree(GetProcessHeap(), 0, Info);
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    /* Name every instance first: Windows tells processes sharing an image apart as "name#1", "name#2" */
    Total = sizeof(PERF_OBJECT_TYPE) + ARRAYSIZE(ProcessCounters) * sizeof(PERF_COUNTER_DEFINITION);
    for (Entry = Info, i = 0; i < Count; i++, Entry = (PSYSTEM_PROCESS_INFORMATION)((BYTE *)Entry + Entry->NextEntryOffset))
    {
        DWORD Same = 0;

        PerfProcBaseName(Entry, Name, ARRAYSIZE(Name) - 8);
        for (j = 0; j < i; j++)
        {
            WCHAR *Hash = wcschr(Names[j], L'#');
            SIZE_T Length = Hash ? (SIZE_T)(Hash - Names[j]) : wcslen(Names[j]);

            if (Length == wcslen(Name) && !_wcsnicmp(Names[j], Name, Length))
                Same++;
        }
        if (Same)
            _snwprintf(Names[i], MAX_PATH, L"%s#%lu", Name, Same);
        else
            wcscpy(Names[i], Name);
        Names[i][MAX_PATH - 1] = 0;
        Total += sizeof(PERF_INSTANCE_DEFINITION) + PerfProcNameSize(Names[i]) + PROCESS_DATA_SIZE;
    }
    Total += sizeof(PERF_INSTANCE_DEFINITION) + PerfProcNameSize(L"_Total") + PROCESS_DATA_SIZE;
    if (End - *Cursor < (SSIZE_T)Total)
    {
        HeapFree(GetProcessHeap(), 0, Names);
        HeapFree(GetProcessHeap(), 0, Info);
        return ERROR_MORE_DATA;
    }

    /* Elapsed Time counts from the creation time in the object's 100 ns system-time base */
    NtQuerySystemTime(&Now);
    Object = (PERF_OBJECT_TYPE *)*Cursor;
    RtlZeroMemory(Object, sizeof(*Object));
    Object->TotalByteLength = Total;
    Object->DefinitionLength = sizeof(PERF_OBJECT_TYPE) + ARRAYSIZE(ProcessCounters) * sizeof(PERF_COUNTER_DEFINITION);
    Object->HeaderLength = sizeof(PERF_OBJECT_TYPE);
    Object->ObjectNameTitleIndex = PERFPROC_PROCESS;
    Object->ObjectHelpTitleIndex = PERFPROC_PROCESS + 1;
    Object->DetailLevel = PERF_DETAIL_NOVICE;
    Object->NumCounters = ARRAYSIZE(ProcessCounters);
    Object->DefaultCounter = 0;
    Object->NumInstances = (LONG)Count + 1;
    Object->PerfTime = Now;
    Object->PerfFreq.QuadPart = 10000000;

    Definition = (PERF_COUNTER_DEFINITION *)(Object + 1);
    for (i = 0; i < ARRAYSIZE(ProcessCounters); i++, Definition++)
    {
        RtlZeroMemory(Definition, sizeof(*Definition));
        Definition->ByteLength = sizeof(*Definition);
        Definition->CounterNameTitleIndex = ProcessCounters[i].Name;
        Definition->CounterHelpTitleIndex = ProcessCounters[i].Name + 1;
        Definition->DefaultScale = ProcessCounters[i].Scale;
        Definition->DetailLevel = ProcessCounters[i].Detail;
        Definition->CounterType = ProcessCounters[i].Type;
        Definition->CounterSize = ProcessCounters[i].Size;
        Definition->CounterOffset = ProcessCounters[i].Offset;
    }

    Out = (BYTE *)Definition;
    RtlZeroMemory(Sum, sizeof(Sum));
    for (Entry = Info, i = 0; i < Count; i++, Entry = (PSYSTEM_PROCESS_INFORMATION)((BYTE *)Entry + Entry->NextEntryOffset))
    {
        PerfProcFill(Block, Entry);
        Out = PerfProcWriteInstance(Out, Names[i], Block);
        for (j = 0; j < ARRAYSIZE(ProcessCounters); j++)
        {
            DWORD Offset = ProcessCounters[j].Offset;

            if (ProcessCounters[j].Name == 684 || ProcessCounters[j].Name == 784 ||
                ProcessCounters[j].Name == 1410 || ProcessCounters[j].Name == 682)
            {
                continue;
            }
            if (ProcessCounters[j].Size == 8)
                *(ULONGLONG *)(Sum + Offset) += *(ULONGLONG *)(Block + Offset);
            else
                *(DWORD *)(Sum + Offset) += *(DWORD *)(Block + Offset);
        }
    }
    PUT32(Sum, 0, PROCESS_DATA_SIZE);
    PerfProcWriteInstance(Out, L"_Total", Sum);

    *Cursor += Total;
    HeapFree(GetProcessHeap(), 0, Names);
    HeapFree(GetProcessHeap(), 0, Info);
    return ERROR_SUCCESS;
}

DWORD WINAPI
OpenSysProcessObject(LPWSTR DeviceNames)
{
    InterlockedIncrement(&OpenCount);
    return ERROR_SUCCESS;
}

DWORD WINAPI
CloseSysProcessObject(void)
{
    InterlockedDecrement(&OpenCount);
    return ERROR_SUCCESS;
}

DWORD WINAPI
CollectSysProcessObjectData(LPWSTR ValueName, LPVOID *Data, LPDWORD TotalBytes, LPDWORD NumObjectTypes)
{
    BYTE *Start, *Cursor, *End;
    DWORD Objects = 0, Status = ERROR_SUCCESS;

    if (!Data || !*Data || !TotalBytes || !NumObjectTypes)
        return ERROR_INVALID_PARAMETER;
    Start = Cursor = *Data;
    End = Start + *TotalBytes;

    if (PerfProcWanted(ValueName, PERFPROC_PROCESS))
    {
        Status = PerfProcProcess(&Cursor, End);
        Objects += (Status == ERROR_SUCCESS);
    }
    if (Status != ERROR_SUCCESS)
    {
        *TotalBytes = 0;
        *NumObjectTypes = 0;
        return Status;
    }
    *TotalBytes = (DWORD)(Cursor - Start);
    *NumObjectTypes = Objects;
    *Data = Cursor;
    return ERROR_SUCCESS;
}

C_ASSERT(sizeof(PERF_INSTANCE_DEFINITION) == 24);
C_ASSERT(sizeof(PERF_COUNTER_DEFINITION) == 40);
C_ASSERT(sizeof(PERF_OBJECT_TYPE) == 64);
