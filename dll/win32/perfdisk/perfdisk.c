/*
 * PROJECT:     LiberNT Performance Counters
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     PhysicalDisk and LogicalDisk performance objects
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
#define PERFDISK_LOGICALDISK 236
#define PERFDISK_MAX_DISKS 64
#define PERFDISK_MAX_VOLUMES 64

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
#define PERFDISK_IO_COUNTERS \
    { 198, 1, PERF_DETAIL_NOVICE, PERF_COUNTER_RAWCOUNT, 4, 8 },              /* Current Disk Queue Length */ \
    { 1400, 2, PERF_DETAIL_NOVICE, PERF_COUNTER_100NS_QUEUELEN_TYPE, 8, 16 }, /* Avg. Disk Queue Length */ \
    { 1402, 2, PERF_DETAIL_ADVANCED, PERF_COUNTER_100NS_QUEUELEN_TYPE, 8, 24 },/* Avg. Disk Read Queue Length */ \
    { 1404, 2, PERF_DETAIL_ADVANCED, PERF_COUNTER_100NS_QUEUELEN_TYPE, 8, 32 },/* Avg. Disk Write Queue Length */ \
    { 212, -1, PERF_DETAIL_NOVICE, PERF_COUNTER_COUNTER, 4, 40 },             /* Disk Transfers/sec */ \
    { 214, -1, PERF_DETAIL_ADVANCED, PERF_COUNTER_COUNTER, 4, 44 },           /* Disk Reads/sec */ \
    { 216, -1, PERF_DETAIL_ADVANCED, PERF_COUNTER_COUNTER, 4, 48 },           /* Disk Writes/sec */ \
    { 218, -4, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 56 },        /* Disk Bytes/sec */ \
    { 220, -4, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 64 },        /* Disk Read Bytes/sec */ \
    { 222, -4, PERF_DETAIL_ADVANCED, PERF_COUNTER_BULK_COUNT, 8, 72 },        /* Disk Write Bytes/sec */ \
    { 1484, -1, PERF_DETAIL_WIZARD, PERF_COUNTER_COUNTER, 4, 80 },            /* Split IO/Sec */ \
    /* Each precision timer is followed by its base, the interrupt time the disk times are measured in */ \
    { 200, 0, PERF_DETAIL_NOVICE, PERF_PRECISION_100NS_TIMER, 8, 88 },        /* % Disk Time */ \
    { 200, 0, PERF_DETAIL_NOVICE, PERF_PRECISION_TIMESTAMP, 8, 120 }, \
    { 202, 0, PERF_DETAIL_ADVANCED, PERF_PRECISION_100NS_TIMER, 8, 96 },      /* % Disk Read Time */ \
    { 202, 0, PERF_DETAIL_ADVANCED, PERF_PRECISION_TIMESTAMP, 8, 120 }, \
    { 204, 0, PERF_DETAIL_ADVANCED, PERF_PRECISION_100NS_TIMER, 8, 104 },     /* % Disk Write Time */ \
    { 204, 0, PERF_DETAIL_ADVANCED, PERF_PRECISION_TIMESTAMP, 8, 120 }, \
    { 1482, 0, PERF_DETAIL_ADVANCED, PERF_PRECISION_100NS_TIMER, 8, 112 },    /* % Idle Time */ \
    { 1482, 0, PERF_DETAIL_ADVANCED, PERF_PRECISION_TIMESTAMP, 8, 120 }

static const PERFDISK_COUNTER PhysicalCounters[] =
{
    PERFDISK_IO_COUNTERS
};
#define PHYSICAL_DATA_SIZE 128

static const PERFDISK_COUNTER LogicalCounters[] =
{
    PERFDISK_IO_COUNTERS,
    { 408, 0, PERF_DETAIL_NOVICE, PERF_RAW_FRACTION, 4, 128 },                /* % Free Space */
    { 408, 0, PERF_DETAIL_NOVICE, PERF_RAW_BASE, 4, 132 },
    { 410, 0, PERF_DETAIL_NOVICE, PERF_COUNTER_RAWCOUNT, 4, 136 },            /* Free Megabytes */
};
#define LOGICAL_DATA_SIZE 144

typedef struct _PERFDISK_ITEM
{
    WCHAR Name[MAX_PATH];
    DISK_PERFORMANCE Perf;
    ULONG FreeMegabytes;
    ULONG TotalMegabytes;
} PERFDISK_ITEM;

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
PerfDiskQueryDisks(PERFDISK_ITEM *Disks, DWORD Max)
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

/*
 * The name Windows gives a logical disk: its drive letter "C:", else its first folder
 * mount point without the final backslash, else its device name "HarddiskVolumeN"
 */
static void
PerfDiskVolumeName(const WCHAR *Volume, WCHAR *Name, SIZE_T Count)
{
    WCHAR Paths[MAX_PATH * 2], Device[MAX_PATH], Guid[MAX_PATH];
    const WCHAR *Path, *Last;
    DWORD Length = 0;
    SIZE_T Size;

    Name[0] = 0;
    if (GetVolumePathNamesForVolumeNameW(Volume, Paths, ARRAYSIZE(Paths), &Length) && Paths[0])
    {
        for (Path = Paths; *Path; Path += wcslen(Path) + 1)
        {
            if (wcslen(Path) == 3 && Path[1] == L':')
            {
                _snwprintf(Name, Count, L"%c:", Path[0]);
                Name[Count - 1] = 0;
                return;
            }
        }
        lstrcpynW(Name, Paths, (int)Count);
        Size = wcslen(Name);
        if (Size > 3 && Name[Size - 1] == L'\\')
            Name[Size - 1] = 0;
        return;
    }
    /* QueryDosDevice takes "Volume{...}" without the "\\?\" prefix and the final backslash */
    lstrcpynW(Guid, Volume + 4, ARRAYSIZE(Guid));
    Size = wcslen(Guid);
    if (Size && Guid[Size - 1] == L'\\')
        Guid[Size - 1] = 0;
    if (QueryDosDeviceW(Guid, Device, ARRAYSIZE(Device)) && (Last = wcsrchr(Device, L'\\')))
        lstrcpynW(Name, Last + 1, (int)Count);
    else
        lstrcpynW(Name, Guid, (int)Count);
}

static DWORD
PerfDiskQueryVolumes(PERFDISK_ITEM *Volumes, DWORD Max)
{
    WCHAR Volume[MAX_PATH], Path[MAX_PATH];
    ULARGE_INTEGER Free, Total;
    DWORD Found = 0, Returned;
    HANDLE Find, Handle;
    SIZE_T Length;

    Find = FindFirstVolumeW(Volume, ARRAYSIZE(Volume));
    if (Find == INVALID_HANDLE_VALUE)
        return 0;
    do
    {
        /* Logical disks are the volumes of the fixed disks */
        if (GetDriveTypeW(Volume) != DRIVE_FIXED)
            continue;
        lstrcpynW(Path, Volume, ARRAYSIZE(Path));
        Length = wcslen(Path);
        if (Length && Path[Length - 1] == L'\\')
            Path[Length - 1] = 0;
        Handle = CreateFileW(Path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (Handle == INVALID_HANDLE_VALUE)
            continue;
        RtlZeroMemory(&Volumes[Found], sizeof(Volumes[Found]));
        if (!DeviceIoControl(Handle, IOCTL_DISK_PERFORMANCE, NULL, 0, &Volumes[Found].Perf,
                             sizeof(Volumes[Found].Perf), &Returned, NULL))
        {
            CloseHandle(Handle);
            continue;
        }
        CloseHandle(Handle);
        if (GetDiskFreeSpaceExW(Volume, NULL, &Total, &Free))
        {
            Volumes[Found].FreeMegabytes = (ULONG)(Free.QuadPart >> 20);
            Volumes[Found].TotalMegabytes = (ULONG)(Total.QuadPart >> 20);
        }
        PerfDiskVolumeName(Volume, Volumes[Found].Name, ARRAYSIZE(Volumes[Found].Name));
        Found++;
    } while (Found < Max && FindNextVolumeW(Find, Volume, ARRAYSIZE(Volume)));
    FindVolumeClose(Find);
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
PerfDiskWriteInstance(BYTE *Out, const PERFDISK_ITEM *Item, DWORD DataSize, ULONGLONG Now)
{
    PERF_INSTANCE_DEFINITION *Instance = (PERF_INSTANCE_DEFINITION *)Out;
    const DISK_PERFORMANCE *Perf = &Item->Perf;
    DWORD NameSize = PerfDiskNameSize(Item->Name);
    BYTE *Block;

    RtlZeroMemory(Out, sizeof(*Instance) + NameSize + DataSize);
    Instance->ByteLength = sizeof(*Instance) + NameSize;
    Instance->UniqueID = PERF_NO_UNIQUE_ID;
    Instance->NameOffset = sizeof(*Instance);
    Instance->NameLength = (DWORD)((wcslen(Item->Name) + 1) * sizeof(WCHAR));
    wcscpy((WCHAR *)(Instance + 1), Item->Name);

    Block = Out + Instance->ByteLength;
    PUT32(Block, 0, DataSize);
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
    if (DataSize >= LOGICAL_DATA_SIZE)
    {
        PUT32(Block, 128, Item->FreeMegabytes);
        PUT32(Block, 132, Item->TotalMegabytes);
        PUT32(Block, 136, Item->FreeMegabytes);
    }
    return Block + DataSize;
}

static DWORD
PerfDiskWriteObject(BYTE **Cursor, BYTE *End, DWORD Index, const PERFDISK_COUNTER *Counters, DWORD CounterCount,
                    DWORD DataSize, PERFDISK_ITEM *Items, DWORD Count, LARGE_INTEGER Counter,
                    LARGE_INTEGER Frequency)
{
    PERFDISK_ITEM Sum;
    PERF_OBJECT_TYPE *Object;
    PERF_COUNTER_DEFINITION *Definition;
    DWORD Total, i;
    ULONGLONG Now;
    BYTE *Out;

    RtlZeroMemory(&Sum, sizeof(Sum));
    wcscpy(Sum.Name, L"_Total");
    Total = sizeof(PERF_OBJECT_TYPE) + CounterCount * sizeof(PERF_COUNTER_DEFINITION);
    for (i = 0; i < Count; i++)
    {
        const DISK_PERFORMANCE *Perf = &Items[i].Perf;

        Sum.Perf.BytesRead.QuadPart += Perf->BytesRead.QuadPart;
        Sum.Perf.BytesWritten.QuadPart += Perf->BytesWritten.QuadPart;
        Sum.Perf.ReadTime.QuadPart += Perf->ReadTime.QuadPart;
        Sum.Perf.WriteTime.QuadPart += Perf->WriteTime.QuadPart;
        Sum.Perf.IdleTime.QuadPart += Perf->IdleTime.QuadPart;
        Sum.Perf.ReadCount += Perf->ReadCount;
        Sum.Perf.WriteCount += Perf->WriteCount;
        Sum.Perf.QueueDepth += Perf->QueueDepth;
        Sum.Perf.SplitCount += Perf->SplitCount;
        Sum.FreeMegabytes += Items[i].FreeMegabytes;
        Sum.TotalMegabytes += Items[i].TotalMegabytes;
        Total += sizeof(PERF_INSTANCE_DEFINITION) + PerfDiskNameSize(Items[i].Name) + DataSize;
    }
    Total += sizeof(PERF_INSTANCE_DEFINITION) + PerfDiskNameSize(Sum.Name) + DataSize;
    if (End - *Cursor < (SSIZE_T)Total)
        return ERROR_MORE_DATA;

    Object = (PERF_OBJECT_TYPE *)*Cursor;
    RtlZeroMemory(Object, sizeof(*Object));
    Object->TotalByteLength = Total;
    Object->DefinitionLength = sizeof(PERF_OBJECT_TYPE) + CounterCount * sizeof(PERF_COUNTER_DEFINITION);
    Object->HeaderLength = sizeof(PERF_OBJECT_TYPE);
    Object->ObjectNameTitleIndex = Index;
    Object->ObjectHelpTitleIndex = Index + 1;
    Object->DetailLevel = PERF_DETAIL_NOVICE;
    Object->NumCounters = CounterCount;
    Object->DefaultCounter = 1;
    Object->NumInstances = (LONG)Count + 1;
    Object->PerfTime = Counter;
    Object->PerfFreq = Frequency;

    Definition = (PERF_COUNTER_DEFINITION *)(Object + 1);
    for (i = 0; i < CounterCount; i++, Definition++)
    {
        RtlZeroMemory(Definition, sizeof(*Definition));
        Definition->ByteLength = sizeof(*Definition);
        Definition->CounterNameTitleIndex = Counters[i].Name;
        Definition->CounterHelpTitleIndex = Counters[i].Name + 1;
        Definition->DefaultScale = Counters[i].Scale;
        Definition->DetailLevel = Counters[i].Detail;
        Definition->CounterType = Counters[i].Type;
        Definition->CounterSize = Counters[i].Size;
        Definition->CounterOffset = Counters[i].Offset;
    }

    Now = PerfDiskInterruptTime();
    Out = (BYTE *)Definition;
    for (i = 0; i < Count; i++)
        Out = PerfDiskWriteInstance(Out, &Items[i], DataSize, Now);
    PerfDiskWriteInstance(Out, &Sum, DataSize, Now);

    *Cursor += Total;
    return ERROR_SUCCESS;
}

static DWORD
PerfDiskCollect(BOOL Logical, BYTE **Cursor, BYTE *End, LARGE_INTEGER Counter, LARGE_INTEGER Frequency)
{
    DWORD Max = Logical ? PERFDISK_MAX_VOLUMES : PERFDISK_MAX_DISKS, Count, Status;
    PERFDISK_ITEM *Items;

    Items = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, Max * sizeof(*Items));
    if (!Items)
        return ERROR_NOT_ENOUGH_MEMORY;
    if (Logical)
    {
        Count = PerfDiskQueryVolumes(Items, Max);
        Status = PerfDiskWriteObject(Cursor, End, PERFDISK_LOGICALDISK, LogicalCounters, ARRAYSIZE(LogicalCounters),
                                     LOGICAL_DATA_SIZE, Items, Count, Counter, Frequency);
    }
    else
    {
        Count = PerfDiskQueryDisks(Items, Max);
        Status = PerfDiskWriteObject(Cursor, End, PERFDISK_PHYSICALDISK, PhysicalCounters,
                                     ARRAYSIZE(PhysicalCounters), PHYSICAL_DATA_SIZE, Items, Count, Counter,
                                     Frequency);
    }
    HeapFree(GetProcessHeap(), 0, Items);
    return Status;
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
        Status = PerfDiskCollect(FALSE, &Cursor, End, Counter, Frequency);
        Objects += (Status == ERROR_SUCCESS);
    }
    if (Status == ERROR_SUCCESS && PerfDiskWanted(ValueName, PERFDISK_LOGICALDISK))
    {
        Status = PerfDiskCollect(TRUE, &Cursor, End, Counter, Frequency);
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
