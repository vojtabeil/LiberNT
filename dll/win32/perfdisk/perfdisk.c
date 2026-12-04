/*
 * PROJECT:     LiberNT Performance Counters
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     PhysicalDisk performance object
 * COPYRIGHT:   Copyright 2026 LiberNT Project
 */

#define WIN32_NO_STATUS
#include <windows.h>
#include <winioctl.h>
#include <ntddstor.h>
#include <winperf.h>
#include <stdio.h>
#define NTOS_MODE_USER
#include <ndk/ketypes.h>

#define PERFDISK_PHYSICALDISK 234
#define PERFDISK_MAX_DISKS 64

typedef struct _PERFDISK_COUNTER
{
    DWORD Name;
    LONG Scale;
    DWORD Detail;
    DWORD Type;
    DWORD Size;
    DWORD Offset;
} PERFDISK_COUNTER;

/* Windows counter indices; the help text of a counter is its index plus one */
static const PERFDISK_COUNTER DiskCounters[] =
{
    { 198, 1, PERF_DETAIL_NOVICE, PERF_COUNTER_RAWCOUNT, 4, 8 },              /* Current Disk Queue Length */
    { 1400, 2, PERF_DETAIL_NOVICE, PERF_COUNTER_100NS_QUEUELEN_TYPE, 8, 16 }, /* Avg. Disk Queue Length */
    { 1402, 2, PERF_DETAIL_ADVANCED, PERF_COUNTER_100NS_QUEUELEN_TYPE, 8, 24 },/* Avg. Disk Read Queue Length */
    { 1404, 2, PERF_DETAIL_ADVANCED, PERF_COUNTER_100NS_QUEUELEN_TYPE, 8, 32 },/* Avg. Disk Write Queue Length */
    { 212, -1, PERF_DETAIL_NOVICE, PERF_COUNTER_COUNTER, 4, 40 },             /* Disk Transfers/sec */
    { 214, -1, PERF_DETAIL_ADVANCED, PERF_COUNTER_COUNTER, 4, 44 },           /* Disk Reads/sec */
    { 216, -1, PERF_DETAIL_ADVANCED, PERF_COUNTER_COUNTER, 4, 48 },           /* Disk Writes/sec */
    { 218, -4, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 56 },        /* Disk Bytes/sec */
    { 220, -4, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 64 },        /* Disk Read Bytes/sec */
    { 222, -4, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 72 },        /* Disk Write Bytes/sec */
    { 1484, -1, PERF_DETAIL_WIZARD, PERF_COUNTER_COUNTER, 4, 80 },            /* Split IO/Sec */
    /* Each precision timer is followed by its base, the interrupt time the disk times are measured in */
    { 200, 0, PERF_DETAIL_NOVICE, PERF_PRECISION_100NS_TIMER, 8, 88 },        /* % Disk Time */
    { 200, 0, PERF_DETAIL_NOVICE, PERF_PRECISION_TIMESTAMP, 8, 120 },
    { 202, 0, PERF_DETAIL_ADVANCED, PERF_PRECISION_100NS_TIMER, 8, 96 },      /* % Disk Read Time */
    { 202, 0, PERF_DETAIL_ADVANCED, PERF_PRECISION_TIMESTAMP, 8, 120 },
    { 204, 0, PERF_DETAIL_ADVANCED, PERF_PRECISION_100NS_TIMER, 8, 104 },     /* % Disk Write Time */
    { 204, 0, PERF_DETAIL_ADVANCED, PERF_PRECISION_TIMESTAMP, 8, 120 },
    { 1482, 0, PERF_DETAIL_ADVANCED, PERF_PRECISION_100NS_TIMER, 8, 112 },    /* % Idle Time */
    { 1482, 0, PERF_DETAIL_ADVANCED, PERF_PRECISION_TIMESTAMP, 8, 120 },
};
#define DISK_DATA_SIZE 128

typedef struct _PERFDISK_DISK
{
    WCHAR Name[64];
    DISK_PERFORMANCE Perf;
} PERFDISK_DISK;

static LONG OpenCount;

static BOOL
PerfDiskWanted(const WCHAR *Query, DWORD Index)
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

/* "0 C: D:" as Windows names a physical disk instance, from the volumes on it */
static void
PerfDiskName(DWORD Number, WCHAR *Name, SIZE_T Count)
{
    WCHAR Letter, Path[8];
    DWORD Drives = GetLogicalDrives();

    _snwprintf(Name, Count, L"%lu", Number);
    Name[Count - 1] = 0;
    for (Letter = 'A'; Letter <= 'Z'; Letter++)
    {
        STORAGE_DEVICE_NUMBER DeviceNumber;
        HANDLE Volume;
        DWORD Returned;
        SIZE_T Length;

        if (!(Drives & (1UL << (Letter - 'A'))))
            continue;
        _snwprintf(Path, ARRAYSIZE(Path), L"\\\\.\\%c:", Letter);
        Path[ARRAYSIZE(Path) - 1] = 0;
        Volume = CreateFileW(Path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (Volume == INVALID_HANDLE_VALUE)
            continue;
        if (DeviceIoControl(Volume, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, &DeviceNumber, sizeof(DeviceNumber),
                            &Returned, NULL) &&
            DeviceNumber.DeviceType == FILE_DEVICE_DISK && DeviceNumber.DeviceNumber == Number)
        {
            Length = wcslen(Name);
            if (Length + 4 < Count)
                _snwprintf(Name + Length, Count - Length, L" %c:", Letter);
        }
        CloseHandle(Volume);
    }
}

static DWORD
PerfDiskQuery(PERFDISK_DISK *Disks, DWORD Max)
{
    DWORD Number, Found = 0, Missing = 0;

    for (Number = 0; Number < PERFDISK_MAX_DISKS && Found < Max && Missing < 8; Number++)
    {
        WCHAR Path[32];
        HANDLE Disk;
        DWORD Returned;

        _snwprintf(Path, ARRAYSIZE(Path), L"\\\\.\\PhysicalDrive%lu", Number);
        Path[ARRAYSIZE(Path) - 1] = 0;
        Disk = CreateFileW(Path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (Disk == INVALID_HANDLE_VALUE)
        {
            Missing++;
            continue;
        }
        Missing = 0;
        /* The first query also turns the disk counters on, as on Windows */
        if (DeviceIoControl(Disk, IOCTL_DISK_PERFORMANCE, NULL, 0, &Disks[Found].Perf, sizeof(Disks[Found].Perf),
                            &Returned, NULL))
        {
            PerfDiskName(Number, Disks[Found].Name, ARRAYSIZE(Disks[Found].Name));
            Found++;
        }
        CloseHandle(Disk);
    }
    return Found;
}

static DWORD
PerfDiskNameSize(const WCHAR *Name)
{
    return (DWORD)(((wcslen(Name) + 1) * sizeof(WCHAR) + 7) & ~7);
}

#define PUT32(Block, Offset, Value) (*(DWORD *)((BYTE *)(Block) + (Offset)) = (DWORD)(Value))
#define PUT64(Block, Offset, Value) (*(ULONGLONG *)((BYTE *)(Block) + (Offset)) = (ULONGLONG)(Value))

/* The interrupt time, which the disk driver measures busy and idle times in */
static ULONGLONG
PerfDiskInterruptTime(void)
{
    volatile KSYSTEM_TIME *Time = (volatile KSYSTEM_TIME *)(ULONG_PTR)0x7FFE0008;
    ULONG High;
    ULONG Low;

    do
    {
        High = Time->High1Time;
        Low = Time->LowPart;
    } while (High != (ULONG)Time->High2Time);
    return ((ULONGLONG)High << 32) | Low;
}

static BYTE *
PerfDiskWriteInstance(BYTE *Out, const WCHAR *Name, const DISK_PERFORMANCE *Perf, ULONGLONG Now)
{
    PERF_INSTANCE_DEFINITION *Instance = (PERF_INSTANCE_DEFINITION *)Out;
    DWORD NameSize = PerfDiskNameSize(Name);
    BYTE *Block;

    RtlZeroMemory(Out, sizeof(*Instance) + NameSize + DISK_DATA_SIZE);
    Instance->ByteLength = sizeof(*Instance) + NameSize;
    Instance->UniqueID = PERF_NO_UNIQUE_ID;
    Instance->NameOffset = sizeof(*Instance);
    Instance->NameLength = (DWORD)((wcslen(Name) + 1) * sizeof(WCHAR));
    wcscpy((WCHAR *)(Instance + 1), Name);

    Block = Out + Instance->ByteLength;
    PUT32(Block, 0, DISK_DATA_SIZE);
    PUT32(Block, 8, Perf->QueueDepth);
    PUT64(Block, 16, Perf->ReadTime.QuadPart + Perf->WriteTime.QuadPart);
    PUT64(Block, 24, Perf->ReadTime.QuadPart);
    PUT64(Block, 32, Perf->WriteTime.QuadPart);
    PUT32(Block, 40, Perf->ReadCount + Perf->WriteCount);
    PUT32(Block, 44, Perf->ReadCount);
    PUT32(Block, 48, Perf->WriteCount);
    PUT64(Block, 56, Perf->BytesRead.QuadPart + Perf->BytesWritten.QuadPart);
    PUT64(Block, 64, Perf->BytesRead.QuadPart);
    PUT64(Block, 72, Perf->BytesWritten.QuadPart);
    PUT32(Block, 80, Perf->SplitCount);
    PUT64(Block, 88, Perf->ReadTime.QuadPart + Perf->WriteTime.QuadPart);
    PUT64(Block, 96, Perf->ReadTime.QuadPart);
    PUT64(Block, 104, Perf->WriteTime.QuadPart);
    PUT64(Block, 112, Perf->IdleTime.QuadPart);
    PUT64(Block, 120, Now);
    return Block + DISK_DATA_SIZE;
}

static DWORD
PerfDiskPhysical(BYTE **Cursor, BYTE *End, LARGE_INTEGER Counter, LARGE_INTEGER Frequency)
{
    PERFDISK_DISK *Disks;
    DISK_PERFORMANCE Sum;
    PERF_OBJECT_TYPE *Object;
    PERF_COUNTER_DEFINITION *Definition;
    DWORD Count, Total, i;
    ULONGLONG Now;
    BYTE *Out;

    Disks = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, PERFDISK_MAX_DISKS * sizeof(*Disks));
    if (!Disks)
        return ERROR_NOT_ENOUGH_MEMORY;
    Count = PerfDiskQuery(Disks, PERFDISK_MAX_DISKS);

    RtlZeroMemory(&Sum, sizeof(Sum));
    Total = sizeof(PERF_OBJECT_TYPE) + ARRAYSIZE(DiskCounters) * sizeof(PERF_COUNTER_DEFINITION);
    for (i = 0; i < Count; i++)
    {
        Sum.BytesRead.QuadPart += Disks[i].Perf.BytesRead.QuadPart;
        Sum.BytesWritten.QuadPart += Disks[i].Perf.BytesWritten.QuadPart;
        Sum.ReadTime.QuadPart += Disks[i].Perf.ReadTime.QuadPart;
        Sum.WriteTime.QuadPart += Disks[i].Perf.WriteTime.QuadPart;
        Sum.ReadCount += Disks[i].Perf.ReadCount;
        Sum.WriteCount += Disks[i].Perf.WriteCount;
        Sum.QueueDepth += Disks[i].Perf.QueueDepth;
        Sum.SplitCount += Disks[i].Perf.SplitCount;
        Sum.IdleTime.QuadPart += Disks[i].Perf.IdleTime.QuadPart;
        Total += sizeof(PERF_INSTANCE_DEFINITION) + PerfDiskNameSize(Disks[i].Name) + DISK_DATA_SIZE;
    }
    Total += sizeof(PERF_INSTANCE_DEFINITION) + PerfDiskNameSize(L"_Total") + DISK_DATA_SIZE;
    if (End - *Cursor < (SSIZE_T)Total)
    {
        HeapFree(GetProcessHeap(), 0, Disks);
        return ERROR_MORE_DATA;
    }

    Object = (PERF_OBJECT_TYPE *)*Cursor;
    RtlZeroMemory(Object, sizeof(*Object));
    Object->TotalByteLength = Total;
    Object->DefinitionLength = sizeof(PERF_OBJECT_TYPE) + ARRAYSIZE(DiskCounters) * sizeof(PERF_COUNTER_DEFINITION);
    Object->HeaderLength = sizeof(PERF_OBJECT_TYPE);
    Object->ObjectNameTitleIndex = PERFDISK_PHYSICALDISK;
    Object->ObjectHelpTitleIndex = PERFDISK_PHYSICALDISK + 1;
    Object->DetailLevel = PERF_DETAIL_NOVICE;
    Object->NumCounters = ARRAYSIZE(DiskCounters);
    Object->DefaultCounter = 1;
    Object->NumInstances = (LONG)Count + 1;
    Object->PerfTime = Counter;
    Object->PerfFreq = Frequency;

    Definition = (PERF_COUNTER_DEFINITION *)(Object + 1);
    for (i = 0; i < ARRAYSIZE(DiskCounters); i++, Definition++)
    {
        RtlZeroMemory(Definition, sizeof(*Definition));
        Definition->ByteLength = sizeof(*Definition);
        Definition->CounterNameTitleIndex = DiskCounters[i].Name;
        Definition->CounterHelpTitleIndex = DiskCounters[i].Name + 1;
        Definition->DefaultScale = DiskCounters[i].Scale;
        Definition->DetailLevel = DiskCounters[i].Detail;
        Definition->CounterType = DiskCounters[i].Type;
        Definition->CounterSize = DiskCounters[i].Size;
        Definition->CounterOffset = DiskCounters[i].Offset;
    }

    Now = PerfDiskInterruptTime();
    Out = (BYTE *)Definition;
    for (i = 0; i < Count; i++)
        Out = PerfDiskWriteInstance(Out, Disks[i].Name, &Disks[i].Perf, Now);
    PerfDiskWriteInstance(Out, L"_Total", &Sum, Now);

    *Cursor += Total;
    HeapFree(GetProcessHeap(), 0, Disks);
    return ERROR_SUCCESS;
}

DWORD WINAPI
OpenDiskObject(LPWSTR DeviceNames)
{
    InterlockedIncrement(&OpenCount);
    return ERROR_SUCCESS;
}

DWORD WINAPI
CloseDiskObject(void)
{
    InterlockedDecrement(&OpenCount);
    return ERROR_SUCCESS;
}

DWORD WINAPI
CollectDiskObjectData(LPWSTR ValueName, LPVOID *Data, LPDWORD TotalBytes, LPDWORD NumObjectTypes)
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

    if (PerfDiskWanted(ValueName, PERFDISK_PHYSICALDISK))
    {
        Status = PerfDiskPhysical(&Cursor, End, Counter, Frequency);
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
