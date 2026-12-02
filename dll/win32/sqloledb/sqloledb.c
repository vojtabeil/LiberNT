/*
 * PROJECT:     LiberNT
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     SQLOLEDB, the OLE DB provider for SQL Server class
 * COPYRIGHT:   Copyright 2026 LiberNT contributors
 *
 * Windows ships the legacy "Microsoft OLE DB Provider for SQL Server" (SQLOLEDB) with the OS.
 * Setup programs still create it by CLSID - for example the WiX 3 SQL custom actions
 * (sqlutil: SQLNCLI11, then SQLOLEDB) that many MSIs carry - and fail with REGDB_E_CLASSNOTREG
 * when it is missing.
 *
 * LiberNT does not implement TDS. This provider class hands every instance to the OLE DB
 * driver for SQL Server that is installed on the machine - "Microsoft OLE DB Driver for SQL
 * Server" (MSOLEDBSQL19, then MSOLEDBSQL), which SQL Server setup installs - so the caller
 * gets a working SQL Server data source object with the same OLE DB interfaces. When no such
 * driver is installed, creating the class fails with REGDB_E_CLASSNOTREG, as before.
 */

#define COBJMACROS
#include <windef.h>
#include <winbase.h>
#include <winreg.h>
#include <objbase.h>
#include <olectl.h>
#include <wine/debug.h>

WINE_DEFAULT_DEBUG_CHANNEL(sqloledb);

/* {0C7FF16C-38E3-11d0-97AB-00C04FC2AD98} */
static const CLSID CLSID_SQLOLEDB = {0x0c7ff16c, 0x38e3, 0x11d0, {0x97, 0xab, 0x00, 0xc0, 0x4f, 0xc2, 0xad, 0x98}};
/* {EE5DE99A-4453-4C96-861C-F8832A7F59FE} MSOLEDBSQL19 */
static const CLSID CLSID_MSOLEDBSQL19 = {0xee5de99a, 0x4453, 0x4c96, {0x86, 0x1c, 0xf8, 0x83, 0x2a, 0x7f, 0x59, 0xfe}};
/* {5A23DE84-1D7B-4A16-8DED-B29C09CB648D} MSOLEDBSQL */
static const CLSID CLSID_MSOLEDBSQL = {0x5a23de84, 0x1d7b, 0x4a16, {0x8d, 0xed, 0xb2, 0x9c, 0x09, 0xcb, 0x64, 0x8d}};

static HINSTANCE sqloledb_instance;
static LONG server_locks;

static HRESULT WINAPI cf_QueryInterface(IClassFactory *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory))
    {
        *ppv = iface;
        IClassFactory_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI cf_AddRef(IClassFactory *iface)
{
    return 2;
}

static ULONG WINAPI cf_Release(IClassFactory *iface)
{
    return 1;
}

static HRESULT WINAPI cf_CreateInstance(IClassFactory *iface, IUnknown *outer, REFIID riid, void **ppv)
{
    HRESULT hr;

    TRACE("(%p, %s, %p)\n", outer, debugstr_guid(riid), ppv);

    if (!ppv)
        return E_POINTER;
    *ppv = NULL;
    if (outer && !IsEqualIID(riid, &IID_IUnknown))
        return CLASS_E_NOAGGREGATION;

    hr = CoCreateInstance(&CLSID_MSOLEDBSQL19, outer, CLSCTX_INPROC_SERVER, riid, ppv);
    if (hr == REGDB_E_CLASSNOTREG)
        hr = CoCreateInstance(&CLSID_MSOLEDBSQL, outer, CLSCTX_INPROC_SERVER, riid, ppv);
    if (FAILED(hr))
        WARN("no OLE DB driver for SQL Server is installed (0x%08lx)\n", hr);
    return hr;
}

static HRESULT WINAPI cf_LockServer(IClassFactory *iface, BOOL lock)
{
    if (lock)
        InterlockedIncrement(&server_locks);
    else
        InterlockedDecrement(&server_locks);
    return S_OK;
}

static IClassFactoryVtbl cf_vtbl =
{
    cf_QueryInterface,
    cf_AddRef,
    cf_Release,
    cf_CreateInstance,
    cf_LockServer
};

static IClassFactory sqloledb_cf = { &cf_vtbl };

HRESULT WINAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void **ppv)
{
    TRACE("(%s, %s, %p)\n", debugstr_guid(rclsid), debugstr_guid(riid), ppv);

    if (IsEqualCLSID(rclsid, &CLSID_SQLOLEDB))
        return IClassFactory_QueryInterface(&sqloledb_cf, riid, ppv);

    *ppv = NULL;
    return CLASS_E_CLASSNOTAVAILABLE;
}

HRESULT WINAPI DllCanUnloadNow(void)
{
    return server_locks ? S_FALSE : S_OK;
}

static LONG set_string(HKEY root, const WCHAR *subkey, const WCHAR *name, const WCHAR *value)
{
    HKEY key;
    LONG ret = RegCreateKeyExW(root, subkey, 0, NULL, 0, KEY_SET_VALUE, NULL, &key, NULL);
    if (ret)
        return ret;
    ret = RegSetValueExW(key, name, 0, REG_SZ, (const BYTE *)value, (lstrlenW(value) + 1) * sizeof(WCHAR));
    RegCloseKey(key);
    return ret;
}

static LONG set_dword(HKEY root, const WCHAR *subkey, const WCHAR *name, DWORD value)
{
    HKEY key;
    LONG ret = RegCreateKeyExW(root, subkey, 0, NULL, 0, KEY_SET_VALUE, NULL, &key, NULL);
    if (ret)
        return ret;
    ret = RegSetValueExW(key, name, 0, REG_DWORD, (const BYTE *)&value, sizeof(value));
    RegCloseKey(key);
    return ret;
}

#define CLSID_STRING L"{0C7FF16C-38E3-11d0-97AB-00C04FC2AD98}"
#define CLSID_KEY L"CLSID\\" CLSID_STRING
#define PROVIDER_NAME L"Microsoft OLE DB Provider for SQL Server"

HRESULT WINAPI DllRegisterServer(void)
{
    WCHAR path[MAX_PATH];
    LONG ret = 0;

    if (!GetModuleFileNameW(sqloledb_instance, path, sizeof(path) / sizeof(path[0])))
        return HRESULT_FROM_WIN32(GetLastError());

    ret |= set_string(HKEY_CLASSES_ROOT, CLSID_KEY, NULL, L"SQLOLEDB");
    ret |= set_dword(HKEY_CLASSES_ROOT, CLSID_KEY, L"OLEDB_SERVICES", 0xffffffff);
    ret |= set_string(HKEY_CLASSES_ROOT, CLSID_KEY L"\\InprocServer32", NULL, path);
    ret |= set_string(HKEY_CLASSES_ROOT, CLSID_KEY L"\\InprocServer32", L"ThreadingModel", L"Both");
    ret |= set_string(HKEY_CLASSES_ROOT, CLSID_KEY L"\\OLE DB Provider", NULL, PROVIDER_NAME);
    ret |= set_string(HKEY_CLASSES_ROOT, CLSID_KEY L"\\ProgID", NULL, L"SQLOLEDB.1");
    ret |= set_string(HKEY_CLASSES_ROOT, CLSID_KEY L"\\VersionIndependentProgID", NULL, L"SQLOLEDB");
    ret |= set_string(HKEY_CLASSES_ROOT, L"SQLOLEDB", NULL, PROVIDER_NAME);
    ret |= set_string(HKEY_CLASSES_ROOT, L"SQLOLEDB\\CLSID", NULL, CLSID_STRING);
    ret |= set_string(HKEY_CLASSES_ROOT, L"SQLOLEDB\\CurVer", NULL, L"SQLOLEDB.1");
    ret |= set_string(HKEY_CLASSES_ROOT, L"SQLOLEDB.1", NULL, PROVIDER_NAME);
    ret |= set_string(HKEY_CLASSES_ROOT, L"SQLOLEDB.1\\CLSID", NULL, CLSID_STRING);

    return ret ? SELFREG_E_CLASS : S_OK;
}

HRESULT WINAPI DllUnregisterServer(void)
{
    RegDeleteTreeW(HKEY_CLASSES_ROOT, CLSID_KEY);
    RegDeleteTreeW(HKEY_CLASSES_ROOT, L"SQLOLEDB");
    RegDeleteTreeW(HKEY_CLASSES_ROOT, L"SQLOLEDB.1");
    return S_OK;
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, void *reserved)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        sqloledb_instance = instance;
        DisableThreadLibraryCalls(instance);
    }
    return TRUE;
}
