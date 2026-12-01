/*
 * PROJECT:     LiberNT NT User-Mode DLL
 * PURPOSE:     Feature configuration (velocity / feature staging) queries
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 */

#include <ntdll.h>

/*
 * Windows components built with the Windows Implementation Library ask ntdll
 * whether a staged feature is configured on or off. LiberNT keeps no feature
 * store, so every feature is "not configured": callers then use the default
 * state that is compiled into them, as on a Windows image without overrides.
 */
NTSTATUS
NTAPI
RtlQueryFeatureConfiguration(
    _In_ ULONG FeatureId,
    _In_ ULONG FeatureType,
    _Inout_opt_ PULONGLONG ChangeStamp,
    _Out_ PVOID FeatureConfiguration)
{
    UNREFERENCED_PARAMETER(FeatureId);
    UNREFERENCED_PARAMETER(FeatureType);
    UNREFERENCED_PARAMETER(FeatureConfiguration);

    if (ChangeStamp != NULL)
        *ChangeStamp = 0;

    return STATUS_NOT_FOUND;
}

ULONGLONG
NTAPI
RtlQueryFeatureConfigurationChangeStamp(VOID)
{
    /* The (empty) feature store never changes */
    return 0;
}

/* Usage reports feed Windows telemetry, which LiberNT does not have: accept and drop them */
NTSTATUS
NTAPI
RtlNotifyFeatureUsage(
    _In_ PVOID FeatureUsageReport)
{
    UNREFERENCED_PARAMETER(FeatureUsageReport);
    return STATUS_SUCCESS;
}
