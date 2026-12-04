/*
 * PROJECT:     LiberNT Performance Counters
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Network Interface performance object
 * COPYRIGHT:   Copyright 2026 LiberNT Project
 */

#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <winperf.h>

#define PERFNET_NETWORK_INTERFACE 510

typedef struct _PERFNET_COUNTER
{
    DWORD Name;
    LONG Scale;
    DWORD Detail;
    DWORD Type;
    DWORD Size;
    DWORD Offset;
} PERFNET_COUNTER;

/* Windows counter indices; the help text of a counter is its index plus one */
static const PERFNET_COUNTER InterfaceCounters[] =
{
    { 388, -4, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 8 },         /* Bytes Total/sec */
    { 400, -1, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 16 },        /* Packets/sec */
    { 266, -1, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 24 },        /* Packets Received/sec */
    { 452, -1, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 32 },        /* Packets Sent/sec */
    { 520, -6, PERF_DETAIL_ADVANCED, PERF_COUNTER_LARGE_RAWCOUNT, 8, 40 },    /* Current Bandwidth */
    { 264, -4, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 48 },        /* Bytes Received/sec */
    { 524, -1, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 56 },        /* Packets Received Unicast/sec */
    { 526, -1, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 64 },        /* Packets Received Non-Unicast/sec */
    { 528, 0, PERF_DETAIL_ADVANCED, PERF_COUNTER_LARGE_RAWCOUNT, 8, 72 },     /* Packets Received Discarded */
    { 530, 0, PERF_DETAIL_ADVANCED, PERF_COUNTER_LARGE_RAWCOUNT, 8, 80 },     /* Packets Received Errors */
    { 532, 0, PERF_DETAIL_ADVANCED, PERF_COUNTER_LARGE_RAWCOUNT, 8, 88 },     /* Packets Received Unknown */
    { 506, -4, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 96 },        /* Bytes Sent/sec */
    { 536, -1, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 104 },       /* Packets Sent Unicast/sec */
    { 538, -1, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 112 },       /* Packets Sent Non-Unicast/sec */
    { 540, 0, PERF_DETAIL_ADVANCED, PERF_COUNTER_LARGE_RAWCOUNT, 8, 120 },    /* Packets Outbound Discarded */
    { 542, 0, PERF_DETAIL_ADVANCED, PERF_COUNTER_LARGE_RAWCOUNT, 8, 128 },    /* Packets Outbound Errors */
    { 544, 0, PERF_DETAIL_ADVANCED, PERF_COUNTER_LARGE_RAWCOUNT, 8, 136 },    /* Output Queue Length */
};
#define INTERFACE_DATA_SIZE 144

static LONG OpenCount;

static BOOL
PerfNetWanted(const WCHAR *Query, DWORD Index)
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

/* The interfaces Windows shows: those of network hardware */
static BOOL
PerfNetShown(const MIB_IF_ROW2 *Row)
{
    return Row->InterfaceAndOperStatusFlags.HardwareInterface && !Row->InterfaceAndOperStatusFlags.FilterInterface &&
           Row->Type != IF_TYPE_SOFTWARE_LOOPBACK;
}

/* The instance name is the interface description, with the characters counter paths reserve replaced */
static void
PerfNetInstanceName(const MIB_IF_ROW2 *Row, WCHAR *Name, SIZE_T Count)
{
    SIZE_T i;

    lstrcpynW(Name, Row->Description, (int)Count);
    for (i = 0; Name[i]; i++)
    {
        if (Name[i] == L'(')
            Name[i] = L'[';
        else if (Name[i] == L')')
            Name[i] = L']';
        else if (Name[i] == L'#' || Name[i] == L'/' || Name[i] == L'\\')
            Name[i] = L'_';
    }
}

static DWORD
PerfNetNameSize(const WCHAR *Name)
{
    return (DWORD)(((wcslen(Name) + 1) * sizeof(WCHAR) + 7) & ~7);
}

#define PUT64(Block, Offset, Value) (*(ULONGLONG *)((BYTE *)(Block) + (Offset)) = (ULONGLONG)(Value))

static DWORD
PerfNetInterfaces(BYTE **Cursor, BYTE *End, LARGE_INTEGER Counter, LARGE_INTEGER Frequency)
{
    PMIB_IF_TABLE2 Table = NULL;
    PERF_OBJECT_TYPE *Object;
    PERF_COUNTER_DEFINITION *Definition;
    WCHAR Name[IF_MAX_STRING_SIZE + 1];
    DWORD Total, Shown = 0, i;
    BYTE *Out;

    if (GetIfTable2(&Table) != NO_ERROR)
        Table = NULL;
    Total = sizeof(PERF_OBJECT_TYPE) + ARRAYSIZE(InterfaceCounters) * sizeof(PERF_COUNTER_DEFINITION);
    for (i = 0; Table && i < Table->NumEntries; i++)
    {
        if (!PerfNetShown(&Table->Table[i]))
            continue;
        PerfNetInstanceName(&Table->Table[i], Name, ARRAYSIZE(Name));
        Total += sizeof(PERF_INSTANCE_DEFINITION) + PerfNetNameSize(Name) + INTERFACE_DATA_SIZE;
        Shown++;
    }
    if (End - *Cursor < (SSIZE_T)Total)
    {
        if (Table)
            FreeMibTable(Table);
        return ERROR_MORE_DATA;
    }

    Object = (PERF_OBJECT_TYPE *)*Cursor;
    RtlZeroMemory(Object, sizeof(*Object));
    Object->TotalByteLength = Total;
    Object->DefinitionLength = sizeof(PERF_OBJECT_TYPE) + ARRAYSIZE(InterfaceCounters) * sizeof(PERF_COUNTER_DEFINITION);
    Object->HeaderLength = sizeof(PERF_OBJECT_TYPE);
    Object->ObjectNameTitleIndex = PERFNET_NETWORK_INTERFACE;
    Object->ObjectHelpTitleIndex = PERFNET_NETWORK_INTERFACE + 1;
    Object->DetailLevel = PERF_DETAIL_ADVANCED;
    Object->NumCounters = ARRAYSIZE(InterfaceCounters);
    Object->DefaultCounter = 0;
    Object->NumInstances = (LONG)Shown;
    Object->PerfTime = Counter;
    Object->PerfFreq = Frequency;

    Definition = (PERF_COUNTER_DEFINITION *)(Object + 1);
    for (i = 0; i < ARRAYSIZE(InterfaceCounters); i++, Definition++)
    {
        RtlZeroMemory(Definition, sizeof(*Definition));
        Definition->ByteLength = sizeof(*Definition);
        Definition->CounterNameTitleIndex = InterfaceCounters[i].Name;
        Definition->CounterHelpTitleIndex = InterfaceCounters[i].Name + 1;
        Definition->DefaultScale = InterfaceCounters[i].Scale;
        Definition->DetailLevel = InterfaceCounters[i].Detail;
        Definition->CounterType = InterfaceCounters[i].Type;
        Definition->CounterSize = InterfaceCounters[i].Size;
        Definition->CounterOffset = InterfaceCounters[i].Offset;
    }

    Out = (BYTE *)Definition;
    for (i = 0; Table && i < Table->NumEntries; i++)
    {
        const MIB_IF_ROW2 *Row = &Table->Table[i];
        PERF_INSTANCE_DEFINITION *Instance = (PERF_INSTANCE_DEFINITION *)Out;
        DWORD NameSize;
        BYTE *Block;

        if (!PerfNetShown(Row))
            continue;
        PerfNetInstanceName(Row, Name, ARRAYSIZE(Name));
        NameSize = PerfNetNameSize(Name);
        RtlZeroMemory(Out, sizeof(*Instance) + NameSize + INTERFACE_DATA_SIZE);
        Instance->ByteLength = sizeof(*Instance) + NameSize;
        Instance->UniqueID = PERF_NO_UNIQUE_ID;
        Instance->NameOffset = sizeof(*Instance);
        Instance->NameLength = (DWORD)((wcslen(Name) + 1) * sizeof(WCHAR));
        wcscpy((WCHAR *)(Instance + 1), Name);

        Block = Out + Instance->ByteLength;
        *(DWORD *)Block = INTERFACE_DATA_SIZE;
        PUT64(Block, 8, Row->InOctets + Row->OutOctets);
        PUT64(Block, 16, Row->InUcastPkts + Row->InNUcastPkts + Row->OutUcastPkts + Row->OutNUcastPkts);
        PUT64(Block, 24, Row->InUcastPkts + Row->InNUcastPkts);
        PUT64(Block, 32, Row->OutUcastPkts + Row->OutNUcastPkts);
        PUT64(Block, 40, Row->TransmitLinkSpeed);
        PUT64(Block, 48, Row->InOctets);
        PUT64(Block, 56, Row->InUcastPkts);
        PUT64(Block, 64, Row->InNUcastPkts);
        PUT64(Block, 72, Row->InDiscards);
        PUT64(Block, 80, Row->InErrors);
        PUT64(Block, 88, Row->InUnknownProtos);
        PUT64(Block, 96, Row->OutOctets);
        PUT64(Block, 104, Row->OutUcastPkts);
        PUT64(Block, 112, Row->OutNUcastPkts);
        PUT64(Block, 120, Row->OutDiscards);
        PUT64(Block, 128, Row->OutErrors);
        PUT64(Block, 136, Row->OutQLen);
        Out = Block + INTERFACE_DATA_SIZE;
    }

    *Cursor += Total;
    if (Table)
        FreeMibTable(Table);
    return ERROR_SUCCESS;
}

DWORD WINAPI
OpenTcpIpPerformanceData(LPWSTR DeviceNames)
{
    InterlockedIncrement(&OpenCount);
    return ERROR_SUCCESS;
}

DWORD WINAPI
CloseTcpIpPerformanceData(void)
{
    InterlockedDecrement(&OpenCount);
    return ERROR_SUCCESS;
}

DWORD WINAPI
CollectTcpIpPerformanceData(LPWSTR ValueName, LPVOID *Data, LPDWORD TotalBytes, LPDWORD NumObjectTypes)
{
    BYTE *Start, *Cursor, *End;
    LARGE_INTEGER Counter, Frequency;
    DWORD Objects = 0, Status = ERROR_SUCCESS;

    if (!Data || !*Data || !TotalBytes || !NumObjectTypes)
        return ERROR_INVALID_PARAMETER;
    Start = Cursor = *Data;
    End = Start + *TotalBytes;
    QueryPerformanceCounter(&Counter);
    QueryPerformanceFrequency(&Frequency);

    if (PerfNetWanted(ValueName, PERFNET_NETWORK_INTERFACE))
    {
        Status = PerfNetInterfaces(&Cursor, End, Counter, Frequency);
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
