/*
 * PROJECT:     LiberNT Security Configuration Editor
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Common definitions
 * COPYRIGHT:   Copyright 2026 LiberNT Project
 */

#pragma once

#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#define WIN32_NO_STATUS
#include <windef.h>
#include <winbase.h>
#include <winreg.h>
#include <winnls.h>
#define NTOS_MODE_USER
#include <ndk/rtlfuncs.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <ntsecapi.h>
#include <ntsam.h>
#include <sddl.h>
#include <lm.h>
#include <strsafe.h>

#include <conutils.h>

#include "resource.h"

/* A security template: sections of key = value lines, in file order */
typedef struct _INF_ENTRY
{
    PWSTR Key;
    PWSTR Value;
    BOOL Spaced;        /* written as "key = value" rather than "key=value" */
} INF_ENTRY, *PINF_ENTRY;

typedef struct _INF_SECTION
{
    PWSTR Name;
    SIZE_T Count;
    PINF_ENTRY Entries;
} INF_SECTION, *PINF_SECTION;

typedef struct _INF_FILE
{
    SIZE_T Count;
    PINF_SECTION Sections;
} INF_FILE, *PINF_FILE;

VOID InfInit(_Out_ PINF_FILE Inf);
VOID InfFree(_Inout_ PINF_FILE Inf);
PINF_SECTION InfFindSection(_In_ const INF_FILE *Inf, _In_ PCWSTR Name);
PINF_SECTION InfAddSection(_Inout_ PINF_FILE Inf, _In_ PCWSTR Name);
PCWSTR InfGetValue(_In_ const INF_SECTION *Section, _In_ PCWSTR Key);
VOID InfSetValueRaw(_Inout_ PINF_SECTION Section, _In_ PCWSTR Key, _In_ PCWSTR Value, _In_ BOOL Spaced);
VOID InfSetValue(_Inout_ PINF_SECTION Section, _In_ PCWSTR Key, _In_ PCWSTR Value);
VOID InfSetNumber(_Inout_ PINF_SECTION Section, _In_ PCWSTR Key, _In_ LONG Number);
VOID InfMergeSection(_Inout_ PINF_FILE Inf, _In_ const INF_SECTION *Section);
DWORD InfReadFile(_In_ PCWSTR Path, _Out_ PINF_FILE Inf);
DWORD InfWriteFile(_In_ PCWSTR Path, _In_ const INF_FILE *Inf);
