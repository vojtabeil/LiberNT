/*
 * PROJECT:     LiberNT Kernel
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Hyper-V hypercall page and TLB flush hypercall support
 * COPYRIGHT:   Copyright 2026 Vojta Beil <vojtabeil@centrum.cz>
 */

/* INCLUDES ******************************************************************/

#include <ntoskrnl.h>

#define NDEBUG
#include <debug.h>

/* GLOBALS *******************************************************************/

#define TAG_HV_TB_FLUSH 'bTvH'

ULONG64 KiHvTbFlushFailure;

static volatile LONG KiHvTbFlushRecommendations;
static volatile LONG KiHvVpIndexPlusOne[KE_MAXIMUM_PROCESSORS];
static PULONG64 KiHvInput[KE_MAXIMUM_PROCESSORS];
static ULONG64 KiHvInputPa[KE_MAXIMUM_PROCESSORS];

ULONG64
NTAPI
KiHvHypercallPage(
    _In_ ULONG64 Control,
    _In_ ULONG64 InputPa,
    _In_ ULONG64 OutputPa);

/* FUNCTIONS *****************************************************************/

CODE_SEG("INIT")
static
ULONG
KiHvQueryRecommendations(
    _Out_ PULONG Privileges)
{
    INT CpuInfo[4];

    *Privileges = 0;

    __cpuid(CpuInfo, 1);
    if (!(CpuInfo[2] & 0x80000000))
        return 0;

    __cpuid(CpuInfo, 0x40000000);
    if ((ULONG)CpuInfo[0] < 0x40000005)
        return 0;

    __cpuid(CpuInfo, 0x40000001);
    if ((ULONG)CpuInfo[0] != HV_CPUID_INTERFACE_HV1)
        return 0;

    __cpuid(CpuInfo, 0x40000003);
    *Privileges = (ULONG)CpuInfo[0];

    __cpuid(CpuInfo, 0x40000004);
    return (ULONG)CpuInfo[0];
}

CODE_SEG("INIT")
static
BOOLEAN
KiHvPrepareInput(
    _In_ ULONG Cpu)
{
    PULONG64 Input;

    ASSERT(Cpu < KE_MAXIMUM_PROCESSORS);
    ASSERT(KeGetCurrentIrql() <= DISPATCH_LEVEL);

    if (KiHvInput[Cpu] != NULL)
        return TRUE;

    Input = ExAllocatePoolZero(NonPagedPoolNx, PAGE_SIZE, TAG_HV_TB_FLUSH);
    if (Input == NULL)
        return FALSE;

    if (BYTE_OFFSET(Input) != 0)
    {
        ExFreePoolWithTag(Input, TAG_HV_TB_FLUSH);
        return FALSE;
    }

    KiHvInputPa[Cpu] = (ULONG64)MmGetPhysicalAddress(Input).QuadPart;
    ASSERT(KiHvInputPa[Cpu] != 0 && BYTE_OFFSET(KiHvInputPa[Cpu]) == 0);
    KiHvInput[Cpu] = Input;
    return TRUE;
}

CODE_SEG("INIT")
VOID
KiHvInitializeTbFlush(VOID)
{
    PCHAR Options = KeLoaderBlock != NULL ? KeLoaderBlock->LoadOptions : NULL;
    ULONG Privileges, Recommendations;
    ULONG64 PagePa, Value;

    ASSERT(KeGetCurrentPrcb()->Number == 0);
    ASSERT(KeGetCurrentIrql() <= DISPATCH_LEVEL);
    ASSERT(ReadNoFence(&KiHvTbFlushRecommendations) == 0);

    Recommendations = KiHvQueryRecommendations(&Privileges);
    if (!(Recommendations & HV_REMOTE_TLB_FLUSH_RECOMMENDED) ||
        (Privileges & (HV_ACCESS_HYPERCALL_MSRS | HV_ACCESS_VP_INDEX)) !=
            (HV_ACCESS_HYPERCALL_MSRS | HV_ACCESS_VP_INDEX))
    {
        return;
    }

    if (KiDisableHypervisorTbFlush != 0 || (Options != NULL && strstr(Options, "NOHVTBFLUSH") != NULL))
    {
        DbgPrint("TLB shootdown: Hyper-V flush hypercalls disabled by configuration\n");
        return;
    }

    PagePa = (ULONG64)MmGetPhysicalAddress((PVOID)KiHvHypercallPage).QuadPart;
    if (BYTE_OFFSET(KiHvHypercallPage) != 0 || PagePa == 0)
        return;

    if (__readmsr(HV_X64_MSR_GUEST_OS_ID) == 0)
        __writemsr(HV_X64_MSR_GUEST_OS_ID, HV_GUEST_OS_ID_LIBERNT);

    Value = __readmsr(HV_X64_MSR_HYPERCALL);
    if (Value & HV_HYPERCALL_ENABLE)
    {
        DbgPrint("TLB shootdown: the hypercall page is already enabled at %I64x, flush hypercalls not used\n",
                 Value & ~(ULONG64)(PAGE_SIZE - 1));
        return;
    }

    __writemsr(HV_X64_MSR_HYPERCALL, (Value & HV_HYPERCALL_PRESERVED) | PagePa | HV_HYPERCALL_ENABLE);
    Value = __readmsr(HV_X64_MSR_HYPERCALL);
    if (!(Value & HV_HYPERCALL_ENABLE) || (Value & ~(ULONG64)(PAGE_SIZE - 1)) != PagePa)
    {
        DbgPrint("TLB shootdown: the hypervisor did not enable the hypercall page (%I64x)\n", Value);
        return;
    }

    if (!KiHvPrepareInput(0))
        return;

    WriteRelease(&KiHvVpIndexPlusOne[0], (LONG)((ULONG)__readmsr(HV_X64_MSR_VP_INDEX) + 1));
    WriteRelease(&KiHvTbFlushRecommendations, (LONG)Recommendations);

    DbgPrint("TLB shootdown: Hyper-V flush hypercalls, recommendations %08lx, boot VP index %lu\n",
             Recommendations, KiHvQueryVpIndex(0));
}

CODE_SEG("INIT")
VOID
KiHvPrepareProcessor(
    _In_ ULONG Cpu)
{
    ASSERT(Cpu != 0 && Cpu < KE_MAXIMUM_PROCESSORS);

    if (ReadNoFence(&KiHvTbFlushRecommendations) != 0)
        (VOID)KiHvPrepareInput(Cpu);
}

CODE_SEG("INIT")
VOID
KiHvInitializeProcessor(
    _In_ ULONG Cpu)
{
    ASSERT(Cpu < KE_MAXIMUM_PROCESSORS);
    ASSERT(KeGetCurrentPrcb()->Number == Cpu);

    if (Cpu == 0 || ReadAcquire(&KiHvTbFlushRecommendations) == 0)
        return;

    WriteRelease(&KiHvVpIndexPlusOne[Cpu], (LONG)((ULONG)__readmsr(HV_X64_MSR_VP_INDEX) + 1));
}

ULONG
KiHvQueryTbFlushRecommendations(VOID)
{
    return (ULONG)ReadAcquire(&KiHvTbFlushRecommendations);
}

ULONG
KiHvQueryVpIndex(
    _In_ ULONG Cpu)
{
    ASSERT(Cpu < KE_MAXIMUM_PROCESSORS);
    return (ULONG)ReadAcquire(&KiHvVpIndexPlusOne[Cpu]) - 1;
}

PULONG64
KiHvQueryHypercallInput(
    _In_ ULONG Cpu)
{
    ASSERT(Cpu < KE_MAXIMUM_PROCESSORS);
    ASSERT(Cpu == KeGetCurrentPrcb()->Number);
    return KiHvInput[Cpu];
}

ULONG64
KiHvFlushHypercall(
    _In_ ULONG Cpu,
    _In_ ULONG64 Control)
{
    ASSERT(Cpu == KeGetCurrentPrcb()->Number);
    ASSERT((__readeflags() & EFLAGS_INTERRUPT_MASK) == 0);
    ASSERT(KiHvInput[Cpu] != NULL && KiHvInputPa[Cpu] != 0);

    return KiHvHypercallPage(Control, KiHvInputPa[Cpu], 0);
}

VOID
KiHvStopTbFlushHypercalls(
    _In_ ULONG64 Result)
{
    if (InterlockedExchange(&KiHvTbFlushRecommendations, 0) != 0)
        KiHvTbFlushFailure = Result;
}
