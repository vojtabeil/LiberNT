/*
 * PROJECT:     LiberNT WMI
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     mofcomp.exe, the MOF compiler front end
 * COPYRIGHT:   Copyright 2026 LiberNT contributors
 *
 * Compiles a MOF file into the WMI repository through the MOF Compiler class of
 * mofd.dll (IMofCompiler::CompileFile), as Windows' mofcomp.exe does. Installers run it
 * to register their WMI classes and providers (SQL Server Setup: sqlmgmprovider.mof).
 *
 * mofcomp [-check] [-N:namespace] [-class:createonly|forceupdate|safeupdate|updateonly]
 *         [-instance:createonly|updateonly] [-autorecover] [-U: -P: -A:] file
 */

#define COBJMACROS
#include <stdio.h>
#include <wchar.h>
#include <windef.h>
#include <winbase.h>
#include <objbase.h>
#include <initguid.h>
#include <wbemcli.h>

static void usage(void)
{
    fwprintf(stderr, L"Usage: mofcomp [-check] [-N:<namespace>] [-class:<option>] "
                     L"[-instance:<option>] [-autorecover] <MOF file>\n");
}

static BOOL is_switch(const WCHAR *arg, const WCHAR *name, const WCHAR **value)
{
    size_t len = wcslen(name);

    if (arg[0] != L'-' && arg[0] != L'/')
        return FALSE;
    if (_wcsnicmp(arg + 1, name, len))
        return FALSE;
    if (arg[1 + len] == 0)
    {
        *value = NULL;
        return TRUE;
    }
    if (arg[1 + len] == L':')
    {
        *value = arg + 2 + len;
        return TRUE;
    }
    return FALSE;
}

int wmain(int argc, WCHAR *argv[])
{
    WBEM_COMPILE_STATUS_INFO info;
    IMofCompiler *compiler = NULL;
    WCHAR *file = NULL, *ns = NULL, *user = NULL, *password = NULL, *authority = NULL;
    LONG options = 0, class_flags = 0, instance_flags = 0;
    const WCHAR *value;
    HRESULT hr;
    int i, ret = 1;

    fwprintf(stdout, L"LiberNT MOF Compiler\n");

    for (i = 1; i < argc; i++)
    {
        if (is_switch(argv[i], L"check", &value))
            options |= WBEM_FLAG_CHECK_ONLY;
        else if (is_switch(argv[i], L"autorecover", &value))
            options |= WBEM_FLAG_AUTORECOVER;
        else if (is_switch(argv[i], L"N", &value) && value)
            ns = (WCHAR *)value;
        else if (is_switch(argv[i], L"U", &value) && value)
            user = (WCHAR *)value;
        else if (is_switch(argv[i], L"P", &value) && value)
            password = (WCHAR *)value;
        else if (is_switch(argv[i], L"A", &value) && value)
            authority = (WCHAR *)value;
        else if (is_switch(argv[i], L"class", &value) && value)
        {
            if (!_wcsicmp(value, L"createonly")) class_flags |= WBEM_FLAG_CREATE_ONLY;
            else if (!_wcsicmp(value, L"updateonly")) class_flags |= WBEM_FLAG_UPDATE_ONLY;
            else if (!_wcsicmp(value, L"safeupdate")) class_flags |= WBEM_FLAG_UPDATE_SAFE_MODE;
            else if (!_wcsicmp(value, L"forceupdate")) class_flags |= WBEM_FLAG_UPDATE_FORCE_MODE;
            else { usage(); return 1; }
        }
        else if (is_switch(argv[i], L"instance", &value) && value)
        {
            if (!_wcsicmp(value, L"createonly")) instance_flags |= WBEM_FLAG_CREATE_ONLY;
            else if (!_wcsicmp(value, L"updateonly")) instance_flags |= WBEM_FLAG_UPDATE_ONLY;
            else { usage(); return 1; }
        }
        else if ((argv[i][0] == L'-' || argv[i][0] == L'/') && argv[i][1])
        {
            /* -B:, -WMI, -MOF:, -MFL:, -AMENDMENT: and the like: not supported */
            fwprintf(stderr, L"Unsupported switch %ls\n", argv[i]);
            usage();
            return 1;
        }
        else if (!file)
            file = argv[i];
        else
        {
            usage();
            return 1;
        }
    }
    if (!file || !file[0])
    {
        usage();
        return 1;
    }

    hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(hr))
        return 1;
    hr = CoCreateInstance(&CLSID_MofCompiler, NULL, CLSCTX_INPROC_SERVER, &IID_IMofCompiler, (void **)&compiler);
    if (FAILED(hr))
    {
        fwprintf(stderr, L"The MOF compiler could not be created (0x%08lx).\n", hr);
        goto done;
    }

    fwprintf(stdout, L"Parsing MOF file: %ls\n", file);
    ZeroMemory(&info, sizeof(info));
    hr = IMofCompiler_CompileFile(compiler, file, ns, user, authority, password, options,
                                  class_flags, instance_flags, &info);
    if (hr == WBEM_S_NO_ERROR)
    {
        if (options & WBEM_FLAG_CHECK_ONLY)
            fwprintf(stdout, L"MOF file has been successfully parsed\n");
        else
            fwprintf(stdout, L"MOF file has been successfully parsed\nStoring data in the repository...\nDone!\n");
        ret = 0;
    }
    else
    {
        fwprintf(stderr, L"%ls (%ld): error 0x%08lX, phase %ld, object %ld (lines %ld-%ld)\n",
                 file, info.FirstLine, info.hRes ? info.hRes : hr, info.lPhaseError, info.ObjectNum,
                 info.FirstLine, info.LastLine);
        ret = (info.lPhaseError > 0) ? (int)info.lPhaseError : 1;
    }

done:
    if (compiler)
        IMofCompiler_Release(compiler);
    CoUninitialize();
    return ret;
}
