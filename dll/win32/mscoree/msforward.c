/*
 * PROJECT:     LiberNT mscoree
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     Hand over to Microsoft's .NET Framework runtime when it is installed
 *
 * On Windows, %SystemRoot%\System32\mscoree.dll is a thin shim: it finds the installed
 * runtime through HKLM\SOFTWARE\Microsoft\.NETFramework\InstallRoot and forwards its exports
 * to <InstallRoot>\v4.0.30319\mscoreei.dll, which loads clr.dll. The .NET Framework 4.x
 * setup installs mscoreei.dll and clr.dll but no mscoree.dll; it relies on the one the system
 * already has. So when Microsoft's mscoreei.dll is present, this mscoree forwards the same way;
 * otherwise it keeps running managed code on Wine Mono. Wine Mono never installs mscoreei.dll.
 */

#include <stdarg.h>
#include <windef.h>
#include <winbase.h>
#include <winreg.h>
#include <wine/debug.h>

#include "msforward.h"

WINE_DEFAULT_DEBUG_CHANNEL(mscoree);

static INIT_ONCE microsoft_once = INIT_ONCE_STATIC_INIT;
static HMODULE microsoft_shim;

static BOOL CALLBACK load_microsoft_shim(INIT_ONCE *once, void *param, void **context)
{
    WCHAR root[MAX_PATH], path[MAX_PATH];
    DWORD size = sizeof(root);

    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\.NETFramework", L"InstallRoot",
                     RRF_RT_REG_SZ, NULL, root, &size) != ERROR_SUCCESS)
        return TRUE;
    if (FAILED(StringCchPrintfW(path, ARRAY_SIZE(path), L"%s%sv4.0.30319\\mscoreei.dll", root,
                                (*root && root[lstrlenW(root) - 1] == '\\') ? L"" : L"\\")))
        return TRUE;
    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES)
        return TRUE;

    microsoft_shim = LoadLibraryExW(path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (microsoft_shim)
        TRACE("forwarding to %s\n", debugstr_w(path));
    else
        WARN("%s is installed but could not be loaded (%lu); staying on Wine Mono\n",
             debugstr_w(path), GetLastError());
    return TRUE;
}

/* The export of Microsoft's mscoreei.dll with this name, or NULL to use Wine Mono */
FARPROC mscoree_microsoft_export(const char *name)
{
    InitOnceExecuteOnce(&microsoft_once, load_microsoft_shim, NULL, NULL);
    return microsoft_shim ? GetProcAddress(microsoft_shim, name) : NULL;
}

/* What a forwarding thunk (msforward_thunks.c) jumps to: Microsoft's export, or without
 * Microsoft's runtime a stub that does what the spec file stub did before - report the call
 * and return 0. */
static INT_PTR WINAPI mscoree_stub_fallback(void)
{
    return 0;
}

void * __cdecl mscoree_forward_target(const char *name)
{
    FARPROC proc = mscoree_microsoft_export(name);

    if (proc)
        return (void *)proc;
    FIXME("calling stub %s() - Microsoft's .NET Framework runtime is not installed\n", name);
    return (void *)mscoree_stub_fallback;
}

/* Ordinal 24, exported without a name: clr.dll gets it with GetProcAddress(mscoree, 24) and asks
 * it for an interface of the shim; mscoreei.dll exports the implementation under the same
 * ordinal. Without Microsoft's runtime nothing calls it. */
HRESULT WINAPI mscoree_ordinal_24(REFIID riid, void **ppv)
{
    FARPROC proc;

    InitOnceExecuteOnce(&microsoft_once, load_microsoft_shim, NULL, NULL);
    proc = microsoft_shim ? GetProcAddress(microsoft_shim, (LPCSTR)(ULONG_PTR)24) : NULL;
    if (proc)
        return ((HRESULT (WINAPI *)(REFIID, void **))proc)(riid, ppv);
    if (ppv) *ppv = NULL;
    return E_NOTIMPL;
}

BOOL mscoree_microsoft_runtime(void)
{
    InitOnceExecuteOnce(&microsoft_once, load_microsoft_shim, NULL, NULL);
    return microsoft_shim != NULL;
}
