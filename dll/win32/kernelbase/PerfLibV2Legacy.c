/*
 * PROJECT:     LiberNT KernelBase
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     PERFLIB V2 counter sets in the legacy HKEY_PERFORMANCE_DATA interface
 * COPYRIGHT:   Copyright 2026 LiberNT Project
 */

/*
 * Windows shows the counter sets of a manifest-registered (lodctr /m) PERFLIB V2
 * provider to legacy consumers too: each set is an object type whose name index is
 * the set's "First Counter", counter k having index First Counter + 2 * (k + 1), the
 * help text of each the index after it. The names come from the string resources of
 * the provider's application, and the data from the provider through the V2
 * consumer functions of advapi32.
 */

#include <windows.h>
#include <winternl.h>
#include <winperf.h>
#include <perflib.h>
#include <stdio.h>
#include <stdlib.h>

#define PERFV2_PROVIDERS_KEY L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Perflib\\_V2Providers"
#define PERFV2_MULTI_INSTANCE 0x2

/* One record of a counter set's CounterBlock value, as lodctr /m writes it */
typedef struct _PERFV2_REG_COUNTER
{
    ULONG CounterId;
    ULONG Type;
    ULONGLONG Attrib;
    ULONG DetailLevel;
    LONG DefaultScale;
    ULONG NameResource;
    ULONG ExplainResource;
    ULONG AggregateFunc;
    ULONG BaseCounterId;
    ULONG PerfTimeId;
    ULONG PerfFreqId;
    ULONG MultiId;
    ULONG Reserved;
} PERFV2_REG_COUNTER;

C_ASSERT(sizeof(PERFV2_REG_COUNTER) == 56);

typedef struct _PERFV2_SET
{
    GUID Guid;
    WCHAR Application[MAX_PATH];
    ULONG NameResource;
    ULONG ExplainResource;
    ULONG InstanceType;
    ULONG FirstCounter;
    ULONG Count;
    PERFV2_REG_COUNTER *Counters;
} PERFV2_SET;

typedef ULONG (WINAPI *PFN_PERF_OPEN_QUERY_HANDLE)(const WCHAR *, HANDLE *);
typedef ULONG (WINAPI *PFN_PERF_CLOSE_QUERY_HANDLE)(HANDLE);
typedef ULONG (WINAPI *PFN_PERF_ADD_COUNTERS)(HANDLE, PERF_COUNTER_IDENTIFIER *, DWORD);
typedef ULONG (WINAPI *PFN_PERF_QUERY_COUNTER_DATA)(HANDLE, PERF_DATA_HEADER *, DWORD, DWORD *);

static DWORD
PerfV2QueryDword(HKEY Key, const WCHAR *Name, DWORD Default)
{
    DWORD Value, Size = sizeof(Value), Type;

    if (RegQueryValueExW(Key, Name, NULL, &Type, (BYTE *)&Value, &Size) || Type != REG_DWORD || Size != sizeof(Value))
        return Default;
    return Value;
}

static BOOL
PerfV2ReadSet(HKEY Provider, const WCHAR *Name, const WCHAR *Application, PERFV2_SET *Set)
{
    UNICODE_STRING String;
    DWORD Size, Type;
    HKEY Key;

    RtlZeroMemory(Set, sizeof(*Set));
    RtlInitUnicodeString(&String, Name);
    if (RtlGUIDFromString(&String, &Set->Guid))
        return FALSE;
    if (RegOpenKeyExW(Provider, Name, 0, KEY_READ, &Key))
        return FALSE;
    Set->NameResource = PerfV2QueryDword(Key, L"NameResource", 0);
    Set->ExplainResource = PerfV2QueryDword(Key, L"ExplainResource", 0);
    Set->InstanceType = PerfV2QueryDword(Key, L"InstanceType", 0);
    Set->FirstCounter = PerfV2QueryDword(Key, L"First Counter", 0);
    Set->Count = PerfV2QueryDword(Key, L"CounterCount", 0);
    Size = 0;
    if (!Set->FirstCounter || !Set->Count ||
        RegQueryValueExW(Key, L"CounterBlock", NULL, &Type, NULL, &Size) || Type != REG_BINARY ||
        Size < Set->Count * sizeof(PERFV2_REG_COUNTER) ||
        !(Set->Counters = HeapAlloc(GetProcessHeap(), 0, Size)) ||
        RegQueryValueExW(Key, L"CounterBlock", NULL, &Type, (BYTE *)Set->Counters, &Size))
    {
        HeapFree(GetProcessHeap(), 0, Set->Counters);
        Set->Counters = NULL;
        RegCloseKey(Key);
        return FALSE;
    }
    RegCloseKey(Key);
    lstrcpynW(Set->Application, Application, ARRAYSIZE(Set->Application));
    return TRUE;
}

static void
PerfV2FreeSets(PERFV2_SET *Sets, ULONG Count)
{
    ULONG i;

    for (i = 0; i < Count; i++)
        HeapFree(GetProcessHeap(), 0, Sets[i].Counters);
    HeapFree(GetProcessHeap(), 0, Sets);
}

/* The counter sets of every registered provider */
static ULONG
PerfV2LoadSets(PERFV2_SET **Result)
{
    PERFV2_SET *Sets = NULL, *Grown;
    ULONG Count = 0, Capacity = 0;
    WCHAR Name[64], Raw[MAX_PATH], Application[MAX_PATH];
    DWORD ProviderIndex, SetIndex, Length, Size, Type;
    HKEY Root, Provider;

    *Result = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, PERFV2_PROVIDERS_KEY, 0, KEY_READ, &Root))
        return 0;
    for (ProviderIndex = 0;; ProviderIndex++)
    {
        Length = ARRAYSIZE(Name);
        if (RegEnumKeyExW(Root, ProviderIndex, Name, &Length, NULL, NULL, NULL, NULL))
            break;
        if (RegOpenKeyExW(Root, Name, 0, KEY_READ, &Provider))
            continue;
        Size = sizeof(Raw) - sizeof(WCHAR);
        if (RegQueryValueExW(Provider, L"ApplicationIdentity", NULL, &Type, (BYTE *)Raw, &Size) ||
            (Type != REG_SZ && Type != REG_EXPAND_SZ))
        {
            RegCloseKey(Provider);
            continue;
        }
        Raw[Size / sizeof(WCHAR)] = 0;
        if (!ExpandEnvironmentStringsW(Raw, Application, ARRAYSIZE(Application)))
            lstrcpynW(Application, Raw, ARRAYSIZE(Application));
        for (SetIndex = 0;; SetIndex++)
        {
            Length = ARRAYSIZE(Name);
            if (RegEnumKeyExW(Provider, SetIndex, Name, &Length, NULL, NULL, NULL, NULL))
                break;
            if (Count == Capacity)
            {
                Capacity = Capacity ? Capacity * 2 : 16;
                Grown = Sets ? HeapReAlloc(GetProcessHeap(), 0, Sets, Capacity * sizeof(*Sets))
                             : HeapAlloc(GetProcessHeap(), 0, Capacity * sizeof(*Sets));
                if (!Grown)
                    break;
                Sets = Grown;
            }
            if (PerfV2ReadSet(Provider, Name, Application, &Sets[Count]))
                Count++;
        }
        RegCloseKey(Provider);
    }
    RegCloseKey(Root);
    *Result = Sets;
    return Count;
}

/* A string resource of the provider's application, without loading user32 */
static const WCHAR *
PerfV2String(HMODULE Module, ULONG Id, ULONG *Length)
{
    const WCHAR *Table;
    HRSRC Resource;
    HGLOBAL Data;
    ULONG i;

    *Length = 0;
    if (!Module || !Id)
        return NULL;
    Resource = FindResourceW(Module, MAKEINTRESOURCEW((Id >> 4) + 1), (LPCWSTR)RT_STRING);
    if (!Resource || !(Data = LoadResource(Module, Resource)) || !(Table = LockResource(Data)))
        return NULL;
    for (i = 0; i < (Id & 15); i++)
        Table += *Table + 1;
    *Length = *Table;
    return *Length ? Table + 1 : NULL;
}

static BOOL
PerfV2AppendText(WCHAR **Buffer, SIZE_T *Used, SIZE_T *Capacity, ULONG Index, const WCHAR *Text, ULONG Length)
{
    WCHAR Number[16];
    SIZE_T Digits, Need;
    WCHAR *Grown;

    Digits = swprintf(Number, ARRAYSIZE(Number), L"%lu", Index);
    Need = Digits + 1 + Length + 1;
    if (*Used + Need > *Capacity)
    {
        SIZE_T NewCapacity = max(*Capacity * 2, *Used + Need + 1024);

        Grown = *Buffer ? HeapReAlloc(GetProcessHeap(), 0, *Buffer, NewCapacity * sizeof(WCHAR))
                        : HeapAlloc(GetProcessHeap(), 0, NewCapacity * sizeof(WCHAR));
        if (!Grown)
            return FALSE;
        *Buffer = Grown;
        *Capacity = NewCapacity;
    }
    memcpy(*Buffer + *Used, Number, (Digits + 1) * sizeof(WCHAR));
    *Used += Digits + 1;
    memcpy(*Buffer + *Used, Text, Length * sizeof(WCHAR));
    *Used += Length;
    (*Buffer)[(*Used)++] = 0;
    return TRUE;
}

/*
 * The "index\0text\0" pairs of the registered counter sets for the Counter (Help FALSE)
 * or Help table, without the final terminator. The caller frees *Table.
 */
DWORD
PerfV2LegacyText(BOOL Help, WCHAR **Table, SIZE_T *Chars)
{
    SIZE_T Used = 0, Capacity = 0;
    WCHAR *Buffer = NULL;
    PERFV2_SET *Sets;
    ULONG Count, i, k, Length;
    const WCHAR *Text;
    DWORD Error = ERROR_SUCCESS;

    *Table = NULL;
    *Chars = 0;
    Count = PerfV2LoadSets(&Sets);
    for (i = 0; i < Count && !Error; i++)
    {
        HMODULE Module = LoadLibraryExW(Sets[i].Application, NULL,
                                        LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        ULONG Index = Sets[i].FirstCounter + (Help ? 1 : 0);

        if (!Module)
            continue;
        Text = PerfV2String(Module, Help ? Sets[i].ExplainResource : Sets[i].NameResource, &Length);
        if (Text && !PerfV2AppendText(&Buffer, &Used, &Capacity, Index, Text, Length))
            Error = ERROR_OUTOFMEMORY;
        for (k = 0; k < Sets[i].Count && !Error; k++)
        {
            const PERFV2_REG_COUNTER *Counter = &Sets[i].Counters[k];

            Text = PerfV2String(Module, Help ? Counter->ExplainResource : Counter->NameResource, &Length);
            if (Text && !PerfV2AppendText(&Buffer, &Used, &Capacity, Index + 2 * (k + 1), Text, Length))
                Error = ERROR_OUTOFMEMORY;
        }
        FreeLibrary(Module);
    }
    PerfV2FreeSets(Sets, Count);
    if (Error)
    {
        HeapFree(GetProcessHeap(), 0, Buffer);
        return Error;
    }
    *Table = Buffer;
    *Chars = Used;
    return ERROR_SUCCESS;
}

static BOOL
PerfV2Wanted(const WCHAR *Query, DWORD Index)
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

static ULONG
PerfV2CounterSize(const PERFV2_REG_COUNTER *Counter)
{
    return (Counter->Type & PERF_SIZE_LARGE) ? sizeof(ULONGLONG) : sizeof(DWORD);
}

/* Offsets of each counter in the legacy counter block; returns the block size */
static ULONG
PerfV2Layout(const PERFV2_SET *Set, ULONG *Offsets)
{
    ULONG Offset = sizeof(PERF_COUNTER_BLOCK), k;

    for (k = 0; k < Set->Count; k++)
    {
        ULONG Size = PerfV2CounterSize(&Set->Counters[k]);

        Offset = (Offset + Size - 1) & ~(Size - 1);
        Offsets[k] = Offset;
        Offset += Size;
    }
    return (Offset + 7) & ~7;
}

/* Copy the values of one instance, matched by counter id, into a legacy counter block */
static void
PerfV2FillBlock(const PERFV2_SET *Set, const ULONG *Offsets, ULONG BlockSize, BYTE *Block,
                const ULONG *Ids, ULONG IdCount, const BYTE *Data, const BYTE *DataEnd)
{
    ULONG j, k;

    RtlZeroMemory(Block, BlockSize);
    ((PERF_COUNTER_BLOCK *)Block)->ByteLength = BlockSize;
    for (j = 0; j < IdCount && Data + sizeof(PERF_COUNTER_DATA) <= DataEnd; j++)
    {
        const PERF_COUNTER_DATA *Value = (const PERF_COUNTER_DATA *)Data;

        if (Value->dwSize < sizeof(*Value) || Data + Value->dwSize > DataEnd)
            break;
        for (k = 0; k < Set->Count; k++)
        {
            if (Set->Counters[k].CounterId != Ids[j])
                continue;
            memcpy(Block + Offsets[k], Value + 1, min(Value->dwDataSize, PerfV2CounterSize(&Set->Counters[k])));
            break;
        }
        Data += Value->dwSize;
    }
}

static ULONG
PerfV2NameSize(const WCHAR *Name, ULONG MaxChars)
{
    ULONG Length = 0;

    while (Length < MaxChars && Name[Length])
        Length++;
    return (Length + 1) * sizeof(WCHAR);
}

/*
 * Write one legacy object for a counter set from its PERF_COUNTER_HEADER block.
 * Returns ERROR_MORE_DATA when it does not fit, ERROR_INVALID_DATA to skip the set.
 */
static DWORD
PerfV2WriteObject(const PERFV2_SET *Set, const PERF_DATA_HEADER *Header, const PERF_COUNTER_HEADER *Result,
                  BYTE **Cursor, BYTE *End)
{
    const BYTE *Data = (const BYTE *)(Result + 1), *DataEnd = (const BYTE *)Result + Result->dwSize;
    const PERF_MULTI_COUNTERS *Counters;
    const PERF_MULTI_INSTANCES *Multi = NULL;
    const ULONG *Ids;
    PERF_OBJECT_TYPE *Object;
    PERF_COUNTER_DEFINITION *Definition;
    ULONG *Offsets, BlockSize, Total, IdCount, Instances = 0, i, k;
    const BYTE *Walk;
    BYTE *Out;

    if (Result->dwStatus || (Result->dwType != PERF_MULTIPLE_COUNTERS && Result->dwType != PERF_COUNTERSET))
        return ERROR_INVALID_DATA;
    Counters = (const PERF_MULTI_COUNTERS *)Data;
    if (Data + sizeof(*Counters) > DataEnd || Counters->dwSize < sizeof(*Counters) ||
        Data + Counters->dwSize > DataEnd ||
        Counters->dwCounters > (Counters->dwSize - sizeof(*Counters)) / sizeof(ULONG))
        return ERROR_INVALID_DATA;
    Ids = (const ULONG *)(Counters + 1);
    IdCount = Counters->dwCounters;
    Data += Counters->dwSize;

    if (!(Offsets = HeapAlloc(GetProcessHeap(), 0, Set->Count * sizeof(*Offsets))))
        return ERROR_OUTOFMEMORY;
    BlockSize = PerfV2Layout(Set, Offsets);
    Total = sizeof(PERF_OBJECT_TYPE) + Set->Count * sizeof(PERF_COUNTER_DEFINITION);

    if (Result->dwType == PERF_COUNTERSET)
    {
        Multi = (const PERF_MULTI_INSTANCES *)Data;
        if (Data + sizeof(*Multi) > DataEnd || Data + Multi->dwTotalSize > DataEnd)
        {
            HeapFree(GetProcessHeap(), 0, Offsets);
            return ERROR_INVALID_DATA;
        }
        DataEnd = Data + Multi->dwTotalSize;
        Walk = (const BYTE *)(Multi + 1);
        for (i = 0; i < Multi->dwInstances; i++)
        {
            const PERF_INSTANCE_HEADER *Instance = (const PERF_INSTANCE_HEADER *)Walk;
            const WCHAR *Name = (const WCHAR *)(Instance + 1);

            if (Walk + sizeof(*Instance) > DataEnd || Instance->Size < sizeof(*Instance) ||
                Walk + Instance->Size > DataEnd)
                break;
            Total += sizeof(PERF_INSTANCE_DEFINITION) +
                     ((PerfV2NameSize(Name, (Instance->Size - sizeof(*Instance)) / sizeof(WCHAR)) + 7) & ~7) +
                     BlockSize;
            Walk += Instance->Size;
            for (k = 0; k < IdCount && Walk + sizeof(PERF_COUNTER_DATA) <= DataEnd; k++)
                Walk += max(((const PERF_COUNTER_DATA *)Walk)->dwSize, sizeof(PERF_COUNTER_DATA));
            Instances++;
        }
    }
    else
        Total += BlockSize;

    if (End - *Cursor < (SSIZE_T)Total)
    {
        HeapFree(GetProcessHeap(), 0, Offsets);
        return ERROR_MORE_DATA;
    }

    Object = (PERF_OBJECT_TYPE *)*Cursor;
    RtlZeroMemory(Object, sizeof(*Object));
    Object->TotalByteLength = Total;
    Object->DefinitionLength = sizeof(PERF_OBJECT_TYPE) + Set->Count * sizeof(PERF_COUNTER_DEFINITION);
    Object->HeaderLength = sizeof(PERF_OBJECT_TYPE);
    Object->ObjectNameTitleIndex = Set->FirstCounter;
    Object->ObjectHelpTitleIndex = Set->FirstCounter + 1;
    Object->DetailLevel = PERF_DETAIL_WIZARD;
    Object->NumCounters = Set->Count;
    Object->DefaultCounter = 0;
    Object->NumInstances = Multi ? (LONG)Instances : PERF_NO_INSTANCES;
    Object->PerfTime.QuadPart = Header->PerfTimeStamp;
    Object->PerfFreq.QuadPart = Header->PerfFreq;

    Definition = (PERF_COUNTER_DEFINITION *)(Object + 1);
    for (k = 0; k < Set->Count; k++, Definition++)
    {
        const PERFV2_REG_COUNTER *Counter = &Set->Counters[k];

        RtlZeroMemory(Definition, sizeof(*Definition));
        Definition->ByteLength = sizeof(*Definition);
        Definition->CounterNameTitleIndex = Set->FirstCounter + 2 * (k + 1);
        Definition->CounterHelpTitleIndex = Set->FirstCounter + 2 * (k + 1) + 1;
        Definition->DefaultScale = Counter->DefaultScale;
        Definition->DetailLevel = Counter->DetailLevel;
        Definition->CounterType = Counter->Type;
        Definition->CounterSize = PerfV2CounterSize(Counter);
        Definition->CounterOffset = Offsets[k];
        if (Counter->DetailLevel < Object->DetailLevel)
            Object->DetailLevel = Counter->DetailLevel;
    }
    Out = (BYTE *)Definition;

    if (!Multi)
        PerfV2FillBlock(Set, Offsets, BlockSize, Out, Ids, IdCount, Data, DataEnd);
    else
    {
        Walk = (const BYTE *)(Multi + 1);
        for (i = 0; i < Instances; i++)
        {
            const PERF_INSTANCE_HEADER *Instance = (const PERF_INSTANCE_HEADER *)Walk;
            const WCHAR *Name = (const WCHAR *)(Instance + 1);
            PERF_INSTANCE_DEFINITION *InstanceDefinition = (PERF_INSTANCE_DEFINITION *)Out;
            ULONG NameSize = PerfV2NameSize(Name, (Instance->Size - sizeof(*Instance)) / sizeof(WCHAR));
            const BYTE *Values = Walk + Instance->Size, *ValuesEnd = Values;

            for (k = 0; k < IdCount && ValuesEnd + sizeof(PERF_COUNTER_DATA) <= DataEnd; k++)
                ValuesEnd += max(((const PERF_COUNTER_DATA *)ValuesEnd)->dwSize, sizeof(PERF_COUNTER_DATA));
            RtlZeroMemory(InstanceDefinition, sizeof(*InstanceDefinition) + ((NameSize + 7) & ~7));
            InstanceDefinition->ByteLength = sizeof(*InstanceDefinition) + ((NameSize + 7) & ~7);
            InstanceDefinition->UniqueID = PERF_NO_UNIQUE_ID;
            InstanceDefinition->NameOffset = sizeof(*InstanceDefinition);
            InstanceDefinition->NameLength = NameSize;
            memcpy(InstanceDefinition + 1, Name, NameSize - sizeof(WCHAR));
            Out += InstanceDefinition->ByteLength;
            PerfV2FillBlock(Set, Offsets, BlockSize, Out, Ids, IdCount, Values, ValuesEnd);
            Out += BlockSize;
            Walk = ValuesEnd;
        }
    }

    *Cursor += Total;
    HeapFree(GetProcessHeap(), 0, Offsets);
    return ERROR_SUCCESS;
}

/*
 * Append the wanted counter sets of the running registered providers to a legacy
 * performance data block: *Size gives the room at Data and returns the bytes used.
 */
DWORD
PerfV2LegacyCollect(const WCHAR *Query, void *Data, DWORD *Size, DWORD *Objects)
{
    PFN_PERF_OPEN_QUERY_HANDLE pPerfOpenQueryHandle;
    PFN_PERF_CLOSE_QUERY_HANDLE pPerfCloseQueryHandle;
    PFN_PERF_ADD_COUNTERS pPerfAddCounters;
    PFN_PERF_QUERY_COUNTER_DATA pPerfQueryCounterData;
    PERF_COUNTER_IDENTIFIER *Ids = NULL;
    PERF_DATA_HEADER *Header = NULL;
    PERFV2_SET *Sets, **Added = NULL;
    ULONG Count, Wanted = 0, AddedCount = 0, i;
    DWORD IdsSize = 0, Actual = 0, Error = ERROR_SUCCESS;
    BYTE *Cursor = Data, *End = (BYTE *)Data + *Size;
    const BYTE *Walk, *WalkEnd;
    HANDLE Handle = NULL;
    HMODULE Advapi;

    *Size = 0;
    *Objects = 0;
    Count = PerfV2LoadSets(&Sets);
    for (i = 0; i < Count; i++)
        Wanted += PerfV2Wanted(Query, Sets[i].FirstCounter);
    if (!Wanted)
    {
        PerfV2FreeSets(Sets, Count);
        return ERROR_SUCCESS;
    }

    Advapi = LoadLibraryW(L"advapi32.dll");
    pPerfOpenQueryHandle = (PFN_PERF_OPEN_QUERY_HANDLE)GetProcAddress(Advapi, "PerfOpenQueryHandle");
    pPerfCloseQueryHandle = (PFN_PERF_CLOSE_QUERY_HANDLE)GetProcAddress(Advapi, "PerfCloseQueryHandle");
    pPerfAddCounters = (PFN_PERF_ADD_COUNTERS)GetProcAddress(Advapi, "PerfAddCounters");
    pPerfQueryCounterData = (PFN_PERF_QUERY_COUNTER_DATA)GetProcAddress(Advapi, "PerfQueryCounterData");
    if (!Advapi || !pPerfOpenQueryHandle || !pPerfCloseQueryHandle || !pPerfAddCounters || !pPerfQueryCounterData ||
        pPerfOpenQueryHandle(NULL, &Handle))
    {
        Handle = NULL;
        goto done;
    }

    /* Every counter of every instance: the instance name "*" of a multi-instance set */
    for (i = 0; i < Count; i++)
    {
        PERF_COUNTER_IDENTIFIER *Id;
        DWORD IdSize = sizeof(*Id) + ((Sets[i].InstanceType & PERFV2_MULTI_INSTANCE) ? 8 : 0);

        if (!PerfV2Wanted(Query, Sets[i].FirstCounter))
            continue;
        if (Ids)
            Id = HeapReAlloc(GetProcessHeap(), 0, Ids, IdsSize + IdSize);
        else
            Id = HeapAlloc(GetProcessHeap(), 0, IdSize);
        if (!Id)
        {
            Error = ERROR_OUTOFMEMORY;
            goto done;
        }
        Ids = Id;
        Id = (PERF_COUNTER_IDENTIFIER *)((BYTE *)Ids + IdsSize);
        RtlZeroMemory(Id, IdSize);
        Id->CounterSetGuid = Sets[i].Guid;
        Id->Size = IdSize;
        Id->CounterId = PERF_WILDCARD_COUNTER;
        Id->InstanceId = PERF_WILDCARD_COUNTER;
        if (IdSize > sizeof(*Id))
            ((WCHAR *)(Id + 1))[0] = L'*';
        IdsSize += IdSize;
    }
    if (pPerfAddCounters(Handle, Ids, IdsSize))
        goto done;

    /* The data has one result per counter set added, in order */
    if (!(Added = HeapAlloc(GetProcessHeap(), 0, Wanted * sizeof(*Added))))
    {
        Error = ERROR_OUTOFMEMORY;
        goto done;
    }
    Walk = (const BYTE *)Ids;
    for (i = 0; i < Count; i++)
    {
        const PERF_COUNTER_IDENTIFIER *Id = (const PERF_COUNTER_IDENTIFIER *)Walk;

        if (!PerfV2Wanted(Query, Sets[i].FirstCounter))
            continue;
        if (!Id->Status)
            Added[AddedCount++] = &Sets[i];
        Walk += Id->Size;
    }
    if (!AddedCount)
        goto done;

    for (;;)
    {
        ULONG Status = pPerfQueryCounterData(Handle, Header, Actual, &Actual);

        if (!Status)
            break;
        if (Status != ERROR_NOT_ENOUGH_MEMORY && Status != ERROR_MORE_DATA && Status != ERROR_INSUFFICIENT_BUFFER)
            goto done;
        HeapFree(GetProcessHeap(), 0, Header);
        if (!(Header = HeapAlloc(GetProcessHeap(), 0, Actual)))
        {
            Error = ERROR_OUTOFMEMORY;
            goto done;
        }
    }
    if (!Header || Actual < sizeof(*Header))
        goto done;

    Walk = (const BYTE *)(Header + 1);
    WalkEnd = (const BYTE *)Header + min(Actual, Header->dwTotalSize);
    for (i = 0; i < AddedCount && Walk + sizeof(PERF_COUNTER_HEADER) <= WalkEnd; i++)
    {
        const PERF_COUNTER_HEADER *Result = (const PERF_COUNTER_HEADER *)Walk;
        DWORD Status;

        if (Result->dwSize < sizeof(*Result) || Walk + Result->dwSize > WalkEnd)
            break;
        Status = PerfV2WriteObject(Added[i], Header, Result, &Cursor, End);
        if (Status == ERROR_SUCCESS)
            (*Objects)++;
        else if (Status != ERROR_INVALID_DATA)
        {
            Error = Status;
            break;
        }
        Walk += Result->dwSize;
    }

done:
    if (Handle)
        pPerfCloseQueryHandle(Handle);
    if (Advapi)
        FreeLibrary(Advapi);
    HeapFree(GetProcessHeap(), 0, Header);
    HeapFree(GetProcessHeap(), 0, Added);
    HeapFree(GetProcessHeap(), 0, Ids);
    PerfV2FreeSets(Sets, Count);
    if (Error)
    {
        *Objects = 0;
        return Error;
    }
    *Size = (DWORD)(Cursor - (BYTE *)Data);
    return ERROR_SUCCESS;
}
