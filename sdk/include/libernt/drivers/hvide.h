/*
 * PROJECT:     LiberNT Storage Stack
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Hand-off of Hyper-V Generation 1 IDE disks between atapi and storvsc
 * COPYRIGHT:   Copyright 2026 LiberNT Project
 */

#pragma once

/*
 * On a Generation 1 virtual machine every IDE hard disk is visible twice:
 * through the emulated PIIX4 controller (atapi) and through a VMBus "IDE
 * accelerator" channel (storvsc). Only one of the two may expose the disk.
 *
 * atapi decides once per boot, for each ATA disk, when it first identifies
 * it. It leaves the disk to storvsc only when the accelerator channel for
 * that controller and device is already installed with the boot-start
 * storvsc service, so the boot disk is always reachable: on the first boot
 * after the channel appears, atapi keeps the disk and storvsc takes it from
 * the next boot on. The emulated path also serves the boot loader (BIOS
 * INT 13h) and ATAPI (CD/DVD) devices, which have no accelerator channel.
 *
 * When atapi keeps a disk it records it in a volatile key, and storvsc does
 * not report a disk that is recorded there.
 */

/* VMBus interface type of the IDE accelerator channel */
#define HVIDE_INTERFACE_TYPE_STRING L"{32412632-86cb-44a2-9b5c-50d1417354f5}"

/*
 * The channel instance encodes the emulated location of its disk:
 * Data1 is the IDE controller (channel) and Data2 the device on it.
 */
#define HVIDE_INSTANCE_CONTROLLER(Guid) ((Guid)->Data1)
#define HVIDE_INSTANCE_DEVICE(Guid)     ((Guid)->Data2)

/* Installed accelerator channels (one subkey per instance) */
#define HVIDE_ENUM_KEY \
    L"\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\VMBUS\\" HVIDE_INTERFACE_TYPE_STRING

#define HVIDE_STORVSC_SERVICE_KEY \
    L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\storvsc"

/* REG_DWORD, default 1: 0 keeps every IDE disk on the emulated controller */
#define HVIDE_PARAMETERS_KEY \
    L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\atapi\\Parameters"
#define HVIDE_SYNTHETIC_VALUE L"HyperVSyntheticIde"

/* Volatile: one REG_DWORD value per disk that atapi serves this boot */
#define HVIDE_EMULATED_KEY  HVIDE_PARAMETERS_KEY L"\\HyperVEmulatedDisks"
#define HVIDE_EMULATED_VALUE_FORMAT L"Controller%luDevice%lu"
