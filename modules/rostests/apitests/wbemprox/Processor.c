/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Test that Win32_Processor reports the SMBIOS processors, whatever their structure length
 * COPYRIGHT:   Copyright 2026 Vojta Beil <vojtabeil@centrum.cz>
 */

#include "wmitest.h"

#define RSMB_SIGNATURE (('R' << 24) | ('S' << 16) | ('M' << 8) | 'B')

static
ULONG
CountSmbiosProcessors(PUCHAR MinLength)
{
    ULONG Size = GetSystemFirmwareTable(RSMB_SIGNATURE, 0, NULL, 0), Count = 0, TableSize;
    UCHAR *Buffer, *Entry, *End, *Next;

    *MinLength = 0xff;
    if (!Size || !(Buffer = HeapAlloc(GetProcessHeap(), 0, Size)))
        return 0;
    GetSystemFirmwareTable(RSMB_SIGNATURE, 0, Buffer, Size);
    TableSize = *(ULONG *)(Buffer + 4);
    Entry = Buffer + 8;
    End = Entry + min(TableSize, Size - 8);
    while (Entry + 4 <= End && Entry[1] >= 4 && Entry[0] != 127)
    {
        for (Next = Entry + Entry[1]; Next + 1 < End && (Next[0] || Next[1]); Next++)
            ;
        if (Entry[0] == 4)
        {
            Count++;
            *MinLength = min(*MinLength, Entry[1]);
        }
        Entry = Next + 2;
    }
    HeapFree(GetProcessHeap(), 0, Buffer);
    return Count;
}

START_TEST(Processor)
{
    BSTR Language = SysAllocString(L"WQL");
    BSTR Query = SysAllocString(L"SELECT DeviceID, Name, Manufacturer, NumberOfCores, NumberOfLogicalProcessors "
                                L"FROM Win32_Processor");
    IEnumWbemClassObject *Enum = NULL;
    IWbemServices *Services;
    IWbemClassObject *Object;
    SYSTEM_INFO Info;
    ULONG SmbiosCount, Instances = 0, Got;
    LONG Logical = 0, Cores, Threads;
    WCHAR Text[256];
    UCHAR MinLength;
    HRESULT hr;

    SmbiosCount = CountSmbiosProcessors(&MinLength);
    trace("%lu SMBIOS processor structures, shortest 0x%x bytes\n", SmbiosCount, MinLength);
    GetSystemInfo(&Info);

    ok_hex(WmiInitialize(), S_OK);
    Services = WmiConnect(L"ROOT\\CIMV2", &hr);
    ok_hex(hr, S_OK);
    if (!Services)
        return;

    hr = IWbemServices_ExecQuery(Services, Language, Query, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL,
                                 &Enum);
    ok_hex(hr, S_OK);
    while (Enum && IEnumWbemClassObject_Next(Enum, WBEM_INFINITE, 1, &Object, &Got) == S_OK && Got)
    {
        Text[0] = 0;
        WmiGetString(Object, L"DeviceID", Text, RTL_NUMBER_OF(Text));
        ok(!wcsncmp(Text, L"CPU", 3), "instance %lu DeviceID %ls\n", Instances, Text);
        Text[0] = 0;
        WmiGetString(Object, L"Name", Text, RTL_NUMBER_OF(Text));
        ok(Text[0] != 0, "instance %lu has no Name\n", Instances);
        Text[0] = 0;
        WmiGetString(Object, L"Manufacturer", Text, RTL_NUMBER_OF(Text));
        ok(Text[0] != 0, "instance %lu has no Manufacturer\n", Instances);
        Cores = WmiGetLong(Object, L"NumberOfCores", -1);
        Threads = WmiGetLong(Object, L"NumberOfLogicalProcessors", -1);
        ok(Cores > 0, "instance %lu NumberOfCores %ld\n", Instances, Cores);
        ok(Threads >= Cores, "instance %lu NumberOfLogicalProcessors %ld, cores %ld\n", Instances, Threads, Cores);
        if (Threads > 0)
            Logical += Threads;
        Instances++;
        IWbemClassObject_Release(Object);
    }

    ok(Instances > 0, "no Win32_Processor instance\n");
    if (SmbiosCount)
        ok(Instances <= SmbiosCount, "%lu instances for %lu SMBIOS processors\n", Instances, SmbiosCount);
    ok(Logical == (LONG)Info.dwNumberOfProcessors, "%ld logical processors, GetSystemInfo reports %lu\n", Logical,
       Info.dwNumberOfProcessors);

    if (Enum)
        IEnumWbemClassObject_Release(Enum);
    IWbemServices_Release(Services);
    SysFreeString(Language);
    SysFreeString(Query);
}
