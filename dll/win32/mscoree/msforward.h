/*
 * PROJECT:     LiberNT mscoree
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     Forwarding to Microsoft's .NET Framework runtime (msforward.c)
 */

#pragma once

#include <strsafe.h>

FARPROC mscoree_microsoft_export(const char *name);
BOOL mscoree_microsoft_runtime(void);

/* At the top of an export: when Microsoft's runtime is installed, call its export instead */
#define MSCOREE_FORWARD(ret, name, decl, args) \
    do { \
        FARPROC microsoft_proc = mscoree_microsoft_export(#name); \
        if (microsoft_proc) return ((ret (WINAPI *) decl)microsoft_proc) args; \
    } while (0)

#define MSCOREE_FORWARD_VOID(name, decl, args) \
    do { \
        FARPROC microsoft_proc = mscoree_microsoft_export(#name); \
        if (microsoft_proc) { ((void (WINAPI *) decl)microsoft_proc) args; return; } \
    } while (0)
