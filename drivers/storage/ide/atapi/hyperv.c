/*
 * PROJECT:     ATA Port Driver
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Leave Hyper-V IDE disks to the VMBus IDE accelerator
 * COPYRIGHT:   Copyright 2026 LiberNT Project
 */

#include "atapi.h"
#include <libernt/drivers/hvide.h>

#define HV_CPUID_VENDOR_AND_MAX      0x40000000
#define HV_CPUID_INTERFACE           0x40000001
#define HV_CPUID_INTERFACE_SIGNATURE 0x31237648 /* "Hv#1" */

#define HVIDE_MAX_CONTROLLERS 2
#define HVIDE_MAX_DEVICES     2

#ifndef CONFIGFLAG_DISABLED
#define CONFIGFLAG_DISABLED      0x00000001
#endif
#ifndef CONFIGFLAG_REINSTALL
#define CONFIGFLAG_REINSTALL     0x00000020
#endif
#ifndef CONFIGFLAG_FAILEDINSTALL
#define CONFIGFLAG_FAILEDINSTALL 0x00000040
#endif

/* 0: not decided yet, 1: atapi keeps the disk, 2: storvsc serves it */
static volatile LONG AtapHvDecision[HVIDE_MAX_CONTROLLERS][HVIDE_MAX_DEVICES];

static
BOOLEAN
AtapHvIsPresent(VOID)
{
    INT Registers[4];

    __cpuid(Registers, 1);
    if (!((ULONG)Registers[2] & 0x80000000UL))
        return FALSE;

    __cpuid(Registers, HV_CPUID_VENDOR_AND_MAX);
    if ((ULONG)Registers[0] < HV_CPUID_INTERFACE)
        return FALSE;

    __cpuid(Registers, HV_CPUID_INTERFACE);
    return (ULONG)Registers[0] == HV_CPUID_INTERFACE_SIGNATURE;
}

static
BOOLEAN
AtapHvQueryDword(
    _In_opt_ HANDLE RootKey,
    _In_ PCWSTR KeyPath,
    _In_ PCWSTR ValueName,
    _Out_ PULONG Value)
{
    UCHAR Buffer[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
    PKEY_VALUE_PARTIAL_INFORMATION Info = (PVOID)Buffer;
    OBJECT_ATTRIBUTES ObjectAttributes;
    UNICODE_STRING Name;
    HANDLE KeyHandle;
    ULONG Length;
    NTSTATUS Status;

    RtlInitUnicodeString(&Name, KeyPath);
    InitializeObjectAttributes(&ObjectAttributes, &Name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, RootKey, NULL);
    Status = ZwOpenKey(&KeyHandle, KEY_QUERY_VALUE, &ObjectAttributes);
    if (!NT_SUCCESS(Status))
        return FALSE;

    RtlInitUnicodeString(&Name, ValueName);
    Status = ZwQueryValueKey(KeyHandle, &Name, KeyValuePartialInformation, Info, sizeof(Buffer), &Length);
    ZwClose(KeyHandle);
    if (!NT_SUCCESS(Status) || Info->Type != REG_DWORD || Info->DataLength != sizeof(ULONG))
        return FALSE;

    *Value = *(PULONG)Info->Data;
    return TRUE;
}

static
BOOLEAN
AtapHvServiceIsStorvsc(
    _In_ HANDLE InstanceKey)
{
    UCHAR Buffer[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(L"storvsc")];
    PKEY_VALUE_PARTIAL_INFORMATION Info = (PVOID)Buffer;
    UNICODE_STRING Name, Service, Expected;
    ULONG Length;
    NTSTATUS Status;

    RtlInitUnicodeString(&Name, L"Service");
    Status = ZwQueryValueKey(InstanceKey, &Name, KeyValuePartialInformation, Info, sizeof(Buffer), &Length);
    if (!NT_SUCCESS(Status) || Info->Type != REG_SZ || Info->DataLength < sizeof(WCHAR))
        return FALSE;

    Service.Buffer = (PWCH)Info->Data;
    Service.Length = (USHORT)(Info->DataLength - sizeof(WCHAR));
    Service.MaximumLength = Service.Length;
    while (Service.Length != 0 && Service.Buffer[Service.Length / sizeof(WCHAR) - 1] == UNICODE_NULL)
        Service.Length -= sizeof(WCHAR);

    RtlInitUnicodeString(&Expected, L"storvsc");
    return RtlEqualUnicodeString(&Service, &Expected, TRUE);
}

/* Parse "{cccccccc-dddd-...}" into the controller and device numbers */
static
BOOLEAN
AtapHvParseInstance(
    _In_ PCUNICODE_STRING KeyName,
    _Out_ PULONG Controller,
    _Out_ PULONG Device)
{
    UNICODE_STRING Text;
    GUID Instance;

    Text = *KeyName;
    if (!NT_SUCCESS(RtlGUIDFromString(&Text, &Instance)))
        return FALSE;

    *Controller = HVIDE_INSTANCE_CONTROLLER(&Instance);
    *Device = HVIDE_INSTANCE_DEVICE(&Instance);
    return TRUE;
}

/*
 * Is an accelerator channel for this disk installed, bound to storvsc and
 * enabled, so that the storvsc boot driver serves the disk on this boot?
 */
static
BOOLEAN
AtapHvAcceleratorInstalled(
    _In_ ULONG Controller,
    _In_ ULONG Device)
{
    UCHAR Buffer[sizeof(KEY_BASIC_INFORMATION) + 64 * sizeof(WCHAR)];
    PKEY_BASIC_INFORMATION Info = (PVOID)Buffer;
    OBJECT_ATTRIBUTES ObjectAttributes;
    UNICODE_STRING Name;
    HANDLE EnumKey, InstanceKey;
    ULONG Index, Length, InstanceController, InstanceDevice, ConfigFlags;
    BOOLEAN Found = FALSE;
    NTSTATUS Status;

    RtlInitUnicodeString(&Name, HVIDE_ENUM_KEY);
    InitializeObjectAttributes(&ObjectAttributes, &Name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    Status = ZwOpenKey(&EnumKey, KEY_ENUMERATE_SUB_KEYS, &ObjectAttributes);
    if (!NT_SUCCESS(Status))
        return FALSE;

    for (Index = 0; !Found; Index++)
    {
        Status = ZwEnumerateKey(EnumKey, Index, KeyBasicInformation, Info, sizeof(Buffer) - sizeof(WCHAR), &Length);
        if (Status == STATUS_NO_MORE_ENTRIES)
            break;
        if (!NT_SUCCESS(Status))
            continue;

        Name.Buffer = Info->Name;
        Name.Length = (USHORT)Info->NameLength;
        Name.MaximumLength = Name.Length;
        if (!AtapHvParseInstance(&Name, &InstanceController, &InstanceDevice) ||
            InstanceController != Controller || InstanceDevice != Device)
        {
            continue;
        }

        InitializeObjectAttributes(&ObjectAttributes, &Name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, EnumKey, NULL);
        Status = ZwOpenKey(&InstanceKey, KEY_QUERY_VALUE, &ObjectAttributes);
        if (!NT_SUCCESS(Status))
            continue;

        if (AtapHvServiceIsStorvsc(InstanceKey))
        {
            /* A disabled or not fully installed device is not started at boot */
            ConfigFlags = 0;
            RtlInitUnicodeString(&Name, L"ConfigFlags");
            {
                UCHAR ValueBuffer[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
                PKEY_VALUE_PARTIAL_INFORMATION Value = (PVOID)ValueBuffer;

                if (NT_SUCCESS(ZwQueryValueKey(InstanceKey, &Name, KeyValuePartialInformation,
                                               Value, sizeof(ValueBuffer), &Length)) &&
                    Value->Type == REG_DWORD && Value->DataLength == sizeof(ULONG))
                {
                    ConfigFlags = *(PULONG)Value->Data;
                }
            }

            Found = !(ConfigFlags & (CONFIGFLAG_DISABLED | CONFIGFLAG_REINSTALL | CONFIGFLAG_FAILEDINSTALL));
        }

        ZwClose(InstanceKey);
    }

    ZwClose(EnumKey);
    return Found;
}

static
VOID
AtapHvRecordEmulatedDisk(
    _In_ ULONG Controller,
    _In_ ULONG Device)
{
    OBJECT_ATTRIBUTES ObjectAttributes;
    UNICODE_STRING Name;
    HANDLE ParametersKey, EmulatedKey;
    WCHAR ValueName[32];
    ULONG One = 1;
    NTSTATUS Status;

    RtlInitUnicodeString(&Name, HVIDE_PARAMETERS_KEY);
    InitializeObjectAttributes(&ObjectAttributes, &Name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    Status = ZwCreateKey(&ParametersKey, KEY_ALL_ACCESS, &ObjectAttributes, 0, NULL, REG_OPTION_NON_VOLATILE, NULL);
    if (!NT_SUCCESS(Status))
        return;
    ZwClose(ParametersKey);

    RtlInitUnicodeString(&Name, HVIDE_EMULATED_KEY);
    InitializeObjectAttributes(&ObjectAttributes, &Name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    Status = ZwCreateKey(&EmulatedKey, KEY_ALL_ACCESS, &ObjectAttributes, 0, NULL, REG_OPTION_VOLATILE, NULL);
    if (!NT_SUCCESS(Status))
    {
        DbgPrint("ATAPI: cannot record the emulated Hyper-V disk %lu:%lu, status 0x%lx\n", Controller, Device, Status);
        return;
    }

    RtlStringCchPrintfW(ValueName, RTL_NUMBER_OF(ValueName), HVIDE_EMULATED_VALUE_FORMAT, Controller, Device);
    RtlInitUnicodeString(&Name, ValueName);
    ZwSetValueKey(EmulatedKey, &Name, 0, REG_DWORD, &One, sizeof(One));
    ZwClose(EmulatedKey);
}

/*
 * Decide, once per boot, whether atapi exposes the ATA disk at this
 * controller and device, or leaves it to the Hyper-V IDE accelerator.
 * See hvide.h.
 */
BOOLEAN
AtaHvKeepAtaDisk(
    _In_ ULONG Controller,
    _In_ ULONG Device)
{
    ULONG Synthetic, Start;
    LONG Decision;

    if (Controller >= HVIDE_MAX_CONTROLLERS || Device >= HVIDE_MAX_DEVICES)
        return TRUE;

    Decision = AtapHvDecision[Controller][Device];
    if (Decision != 0)
        return Decision == 1;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !AtapHvIsPresent())
        return TRUE;

    Decision = 1;
    if (!AtapHvQueryDword(NULL, HVIDE_PARAMETERS_KEY, HVIDE_SYNTHETIC_VALUE, &Synthetic))
        Synthetic = 1;

    if (Synthetic != 0 &&
        AtapHvQueryDword(NULL, HVIDE_STORVSC_SERVICE_KEY, L"Start", &Start) && Start == SERVICE_BOOT_START &&
        AtapHvAcceleratorInstalled(Controller, Device))
    {
        Decision = 2;
    }

    /* The first decision stands for the whole boot */
    if (InterlockedCompareExchange(&AtapHvDecision[Controller][Device], Decision, 0) != 0)
        return AtapHvDecision[Controller][Device] == 1;

    if (Decision == 1)
    {
        AtapHvRecordEmulatedDisk(Controller, Device);
        DbgPrint("ATAPI: Hyper-V IDE disk %lu:%lu stays on the emulated controller\n", Controller, Device);
    }
    else
    {
        DbgPrint("ATAPI: Hyper-V IDE disk %lu:%lu is served by the VMBus IDE accelerator\n", Controller, Device);
    }

    return Decision == 1;
}
