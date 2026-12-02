/*
 * PROJECT:     LiberNT ADSI WinNT provider
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     WinNT:// namespace for the local computer's groups and users
 * COPYRIGHT:   Copyright 2026 Ahmed ARIF <arif.ing@outlook.com>
 */

#define COBJMACROS
#include <stdarg.h>
#include <windef.h>
#include <winbase.h>
#include <winnls.h>
#include <objbase.h>
#include <oleauto.h>
#include <iads.h>
#include <adserr.h>
#include <lm.h>
#include <sddl.h>
#include <strsafe.h>
#include <wine/debug.h>

NTSYSAPI NTSTATUS NTAPI RtlGetVersion(PRTL_OSVERSIONINFOW);

WINE_DEFAULT_DEBUG_CHANNEL(adsnt);

/* The WinNT Namespace Object class Windows 11 registers for the WinNT provider */
static const CLSID CLSID_WinNTNamespaceObject = {0x250e91a0, 0x0367, 0x11cf, {0xab, 0xc4, 0x02, 0x60, 0x8c, 0x9e, 0x75, 0x53}};
/* The WinNT Provider Object class Windows 11 registers under the WinNT ProgID */
static const CLSID CLSID_WinNTProviderObject = {0x8b20cd60, 0x0f29, 0x11cf, {0xab, 0xc4, 0x02, 0x60, 0x8c, 0x9e, 0x75, 0x53}};
static const GUID LIBID_ActiveDsTypeLibrary = {0x97d25db0, 0x0363, 0x11cf, {0xab, 0xc4, 0x02, 0x60, 0x8c, 0x9e, 0x75, 0x53}};

static const WCHAR WinNTPrefix[] = L"WinNT://";

typedef enum
{
    ObjectGroup,
    ObjectUser,
    ObjectComputer
} OBJECT_TYPE;

typedef struct
{
    IADsGroup IADsGroup_iface;
    IADsContainer IADsContainer_iface;
    LONG ref;
    OBJECT_TYPE type;
    WCHAR name[UNLEN + 1];
    WCHAR container[MAX_COMPUTERNAME_LENGTH + 1];
    BOOL pending;       /* made by IADsContainer::Create, not yet written by SetInfo */
    BSTR description;   /* a Description put in the property cache, written by SetInfo */
    VARIANT filter;     /* IADsContainer::Filter of the computer: the classes enumeration returns */
} ADS_OBJECT;

/* IADsUser methods reached through IDispatch (users share the IADs vtable) */
#define DISPID_ADSUSER_GROUPS          0x42
#define DISPID_ADSUSER_SETPASSWORD     0x43
#define DISPID_ADSUSER_CHANGEPASSWORD  0x44

/* An ADSI collection: IADsMembers (a group's members, a user's groups); it holds the objects it hands out */
typedef struct
{
    IADsMembers IADsMembers_iface;
    LONG ref;
    ULONG count;
    IDispatch **items;
    VARIANT filter;
} MEMBERS;

/* The enumerator of IADsMembers and IADsContainer */
typedef struct
{
    IEnumVARIANT IEnumVARIANT_iface;
    LONG ref;
    ULONG pos;
    ULONG count;
    IDispatch **items;
} ENUMERATOR;

typedef struct
{
    IADsOpenDSObject IADsOpenDSObject_iface;
    LONG ref;
} NAMESPACE;

typedef struct
{
    IParseDisplayName IParseDisplayName_iface;
    LONG ref;
} PROVIDER;

static HRESULT get_type_info(REFIID iid, ITypeInfo **info)
{
    ITypeLib *lib;
    HRESULT hr;

    *info = NULL;
    hr = LoadRegTypeLib(&LIBID_ActiveDsTypeLibrary, 1, 0, LOCALE_SYSTEM_DEFAULT, &lib);
    if (FAILED(hr))
        return hr;
    hr = ITypeLib_GetTypeInfoOfGuid(lib, iid, info);
    ITypeLib_Release(lib);
    return hr;
}

static HRESULT open_object(PCWSTR path, IDispatch **disp);
static HRESULT create_members(IDispatch **items, ULONG count, IADsMembers **members);
static HRESULT create_enumerator(IDispatch **items, ULONG count, IUnknown **unk);

static HRESULT status_to_hresult(NET_API_STATUS status)
{
    return status == NERR_Success ? S_OK : HRESULT_FROM_WIN32(status);
}

static BOOL is_local_container(PCWSTR container)
{
    WCHAR computer[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD size = ARRAYSIZE(computer);

    return GetComputerNameW(computer, &size) && !lstrcmpiW(container, computer);
}

/* WinNT://container/name[,class] or WinNT://container/computer/name[,class]; the container is the local computer */
static HRESULT parse_path(PCWSTR path, WCHAR *container, WCHAR *name, WCHAR *cls, SIZE_T cls_size)
{
    PCWSTR rest, slash, last, comma;
    SIZE_T len;

    container[0] = name[0] = cls[0] = 0;
    if (!path || _wcsnicmp(path, WinNTPrefix, ARRAYSIZE(WinNTPrefix) - 1))
        return E_ADS_BAD_PATHNAME;

    rest = path + ARRAYSIZE(WinNTPrefix) - 1;
    slash = wcschr(rest, '/');
    comma = slash ? NULL : wcschr(rest, ',');
    len = slash ? (SIZE_T)(slash - rest) : comma ? (SIZE_T)(comma - rest) : wcslen(rest);
    if (!len || len > MAX_COMPUTERNAME_LENGTH)
        return E_ADS_BAD_PATHNAME;
    memcpy(container, rest, len * sizeof(WCHAR));
    container[len] = 0;

    if (!slash)
    {
        if (comma)
        {
            if (wcslen(comma + 1) >= cls_size)
                return E_ADS_BAD_PATHNAME;
            lstrcpyW(cls, comma + 1);
        }
        /* TODO: a domain or another computer */
        if (!is_local_container(container))
            return HRESULT_FROM_WIN32(ERROR_BAD_NETPATH);
        return S_OK;
    }

    last = wcsrchr(slash, '/') + 1;
    comma = wcschr(last, ',');
    len = comma ? (SIZE_T)(comma - last) : wcslen(last);
    if (!len || len > UNLEN)
        return E_ADS_BAD_PATHNAME;
    memcpy(name, last, len * sizeof(WCHAR));
    name[len] = 0;

    if (comma)
    {
        if (wcslen(comma + 1) >= cls_size)
            return E_ADS_BAD_PATHNAME;
        lstrcpyW(cls, comma + 1);
    }

    /* TODO: objects of a domain or of another computer */
    if (!is_local_container(container))
        return HRESULT_FROM_WIN32(ERROR_BAD_NETPATH);

    return S_OK;
}

/*
 * WinNT://NT AUTHORITY/NETWORK SERVICE, WinNT://NT SERVICE/<service>, WinNT://BUILTIN/...:
 * accounts of the well-known domains every computer has. Windows' provider accepts them
 * where it accepts the local computer's accounts.
 */
static BOOL lookup_well_known(PCWSTR container, PCWSTR name, BYTE *sid, DWORD *sid_size, SID_NAME_USE *use)
{
    WCHAR account[DNLEN + UNLEN + 2] = {0};
    WCHAR domain[DNLEN + 1];
    DWORD domain_size = ARRAYSIZE(domain);

    if (lstrcmpiW(container, L"NT AUTHORITY") && lstrcmpiW(container, L"NT SERVICE") &&
        lstrcmpiW(container, L"BUILTIN"))
        return FALSE;
    _snwprintf(account, ARRAYSIZE(account) - 1, L"%s\\%s", container, name);
    return LookupAccountNameW(NULL, account, sid, sid_size, domain, &domain_size, use) &&
           !lstrcmpiW(domain, container);
}

/* A member is named by its WinNT path or by WinNT://S-1-... */
static HRESULT member_sid(BSTR path, PSID *sid)
{
    WCHAR container[MAX_COMPUTERNAME_LENGTH + 1], name[UNLEN + 1], cls[32];
    WCHAR account[MAX_COMPUTERNAME_LENGTH + UNLEN + 2] = {0};
    BYTE buffer[SECURITY_MAX_SID_SIZE];
    WCHAR domain[DNLEN + 1];
    DWORD sid_size = sizeof(buffer), domain_size = ARRAYSIZE(domain);
    SID_NAME_USE use;
    HRESULT hr;

    *sid = NULL;
    if (path && !_wcsnicmp(path, WinNTPrefix, ARRAYSIZE(WinNTPrefix) - 1) &&
        !_wcsnicmp(path + ARRAYSIZE(WinNTPrefix) - 1, L"S-1-", 4) && !wcschr(path + ARRAYSIZE(WinNTPrefix) - 1, '/'))
    {
        return ConvertStringSidToSidW(path + ARRAYSIZE(WinNTPrefix) - 1, sid) ? S_OK : E_ADS_BAD_PATHNAME;
    }

    hr = parse_path(path, container, name, cls, ARRAYSIZE(cls));
    if (hr == HRESULT_FROM_WIN32(ERROR_BAD_NETPATH) && name[0] &&
        lookup_well_known(container, name, buffer, &sid_size, &use))
    {
        hr = S_OK;
    }
    else
    {
        if (FAILED(hr))
            return hr;
        if (!name[0])
            return E_ADS_BAD_PATHNAME;

        _snwprintf(account, ARRAYSIZE(account) - 1, L"%s\\%s", container, name);
        if (!LookupAccountNameW(NULL, account, buffer, &sid_size, domain, &domain_size, &use))
            return HRESULT_FROM_WIN32(GetLastError());
    }

    *sid = LocalAlloc(LMEM_FIXED, sid_size);
    if (!*sid)
        return E_OUTOFMEMORY;
    CopySid(sid_size, *sid, buffer);
    return S_OK;
}

static inline ADS_OBJECT *impl_from_IADsGroup(IADsGroup *iface)
{
    return CONTAINING_RECORD(iface, ADS_OBJECT, IADsGroup_iface);
}

static HRESULT WINAPI object_QueryInterface(IADsGroup *iface, REFIID riid, void **obj)
{
    ADS_OBJECT *object = impl_from_IADsGroup(iface);

    *obj = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch) || IsEqualGUID(riid, &IID_IADs) ||
        (object->type == ObjectGroup && IsEqualGUID(riid, &IID_IADsGroup)))
    {
        *obj = iface;
        IADsGroup_AddRef(iface);
        return S_OK;
    }
    if (object->type == ObjectComputer && IsEqualGUID(riid, &IID_IADsContainer))
    {
        *obj = &object->IADsContainer_iface;
        IADsGroup_AddRef(iface);
        return S_OK;
    }

    /* TODO: IADsUser, IADsComputer, IADsComputerOperations and IADsPropertyList */
    FIXME("unsupported interface %s\n", debugstr_guid(riid));
    return E_NOINTERFACE;
}

static ULONG WINAPI object_AddRef(IADsGroup *iface)
{
    return InterlockedIncrement(&impl_from_IADsGroup(iface)->ref);
}

static ULONG WINAPI object_Release(IADsGroup *iface)
{
    ADS_OBJECT *object = impl_from_IADsGroup(iface);
    LONG ref = InterlockedDecrement(&object->ref);

    if (!ref)
    {
        SysFreeString(object->description);
        VariantClear(&object->filter);
        HeapFree(GetProcessHeap(), 0, object);
    }
    return ref;
}

static HRESULT WINAPI object_GetTypeInfoCount(IADsGroup *iface, UINT *count)
{
    *count = 1;
    return S_OK;
}

static HRESULT WINAPI object_GetTypeInfo(IADsGroup *iface, UINT index, LCID lcid, ITypeInfo **info)
{
    ADS_OBJECT *object = impl_from_IADsGroup(iface);

    if (index)
        return DISP_E_BADINDEX;
    return get_type_info(object->type == ObjectGroup ? &IID_IADsGroup : &IID_IADs, info);
}

static HRESULT WINAPI object_GetIDsOfNames(IADsGroup *iface, REFIID riid, LPOLESTR *names, UINT count, LCID lcid,
                                           DISPID *ids)
{
    ADS_OBJECT *object = impl_from_IADsGroup(iface);
    ITypeInfo *info;
    HRESULT hr;

    if (object->type == ObjectUser && count == 1 && names && names[0])
    {
        /* The IADsUser methods that System.DirectoryServices.AccountManagement and scripts call by name */
        if (!lstrcmpiW(names[0], L"Groups"))
        {
            ids[0] = DISPID_ADSUSER_GROUPS;
            return S_OK;
        }
        if (!lstrcmpiW(names[0], L"SetPassword"))
        {
            ids[0] = DISPID_ADSUSER_SETPASSWORD;
            return S_OK;
        }
        if (!lstrcmpiW(names[0], L"ChangePassword"))
        {
            ids[0] = DISPID_ADSUSER_CHANGEPASSWORD;
            return S_OK;
        }
    }

    hr = object_GetTypeInfo(iface, 0, lcid, &info);
    if (FAILED(hr))
        return hr;
    hr = ITypeInfo_GetIDsOfNames(info, names, count, ids);
    ITypeInfo_Release(info);
    return hr;
}

static HRESULT user_groups(ADS_OBJECT *object, IADsMembers **members);
static HRESULT user_set_password(ADS_OBJECT *object, BSTR old_password, BSTR password);

static HRESULT WINAPI object_Invoke(IADsGroup *iface, DISPID id, REFIID riid, LCID lcid, WORD flags,
                                    DISPPARAMS *params, VARIANT *result, EXCEPINFO *excep, UINT *arg)
{
    ADS_OBJECT *object = impl_from_IADsGroup(iface);
    ITypeInfo *info;
    HRESULT hr;

    if (object->type == ObjectUser &&
        (id == DISPID_ADSUSER_GROUPS || id == DISPID_ADSUSER_SETPASSWORD || id == DISPID_ADSUSER_CHANGEPASSWORD))
    {
        UINT need = id == DISPID_ADSUSER_GROUPS ? 0 : id == DISPID_ADSUSER_SETPASSWORD ? 1 : 2;
        VARIANT args[2];
        UINT i;

        if (!(flags & DISPATCH_METHOD))
            return DISP_E_MEMBERNOTFOUND;
        if ((need && !params) || (params ? params->cArgs : 0) != need)
            return DISP_E_BADPARAMCOUNT;
        /* The arguments come in reverse order */
        for (i = 0; i < need; i++)
        {
            VariantInit(&args[i]);
            hr = VariantChangeType(&args[i], &params->rgvarg[need - 1 - i], 0, VT_BSTR);
            if (FAILED(hr))
            {
                if (arg)
                    *arg = need - 1 - i;
                while (i--)
                    VariantClear(&args[i]);
                return DISP_E_TYPEMISMATCH;
            }
        }

        if (id == DISPID_ADSUSER_GROUPS)
        {
            IADsMembers *members;

            hr = user_groups(object, &members);
            if (SUCCEEDED(hr))
            {
                if (result)
                {
                    V_VT(result) = VT_DISPATCH;
                    V_DISPATCH(result) = (IDispatch *)members;
                }
                else
                    IADsMembers_Release(members);
            }
        }
        else if (id == DISPID_ADSUSER_SETPASSWORD)
            hr = user_set_password(object, NULL, V_BSTR(&args[0]));
        else
            hr = user_set_password(object, V_BSTR(&args[0]), V_BSTR(&args[1]));

        for (i = 0; i < need; i++)
            VariantClear(&args[i]);
        return hr;
    }

    hr = object_GetTypeInfo(iface, 0, lcid, &info);
    if (FAILED(hr))
        return hr;
    hr = ITypeInfo_Invoke(info, iface, id, flags, params, result, excep, arg);
    ITypeInfo_Release(info);
    return hr;
}

static HRESULT WINAPI object_get_Name(IADsGroup *iface, BSTR *retval)
{
    *retval = SysAllocString(impl_from_IADsGroup(iface)->name);
    return *retval ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI object_get_Class(IADsGroup *iface, BSTR *retval)
{
    static const PCWSTR classes[] = { L"Group", L"User", L"Computer" };

    *retval = SysAllocString(classes[impl_from_IADsGroup(iface)->type]);
    return *retval ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI object_get_GUID(IADsGroup *iface, BSTR *retval)
{
    /* TODO: the class GUIDs of the WinNT schema */
    *retval = NULL;
    return E_NOTIMPL;
}

static HRESULT WINAPI object_get_ADsPath(IADsGroup *iface, BSTR *retval)
{
    ADS_OBJECT *object = impl_from_IADsGroup(iface);
    WCHAR path[ARRAYSIZE(WinNTPrefix) + MAX_COMPUTERNAME_LENGTH + UNLEN + 2] = {0};

    if (object->type == ObjectComputer)
        _snwprintf(path, ARRAYSIZE(path) - 1, L"%s%s", WinNTPrefix, object->container);
    else
        _snwprintf(path, ARRAYSIZE(path) - 1, L"%s%s/%s", WinNTPrefix, object->container, object->name);
    *retval = SysAllocString(path);
    return *retval ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI object_get_Parent(IADsGroup *iface, BSTR *retval)
{
    ADS_OBJECT *object = impl_from_IADsGroup(iface);
    WCHAR path[ARRAYSIZE(WinNTPrefix) + MAX_COMPUTERNAME_LENGTH + 1] = {0};

    if (object->type == ObjectComputer)
        lstrcpyW(path, L"WinNT:");
    else
        _snwprintf(path, ARRAYSIZE(path) - 1, L"%s%s", WinNTPrefix, object->container);
    *retval = SysAllocString(path);
    return *retval ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI object_get_Schema(IADsGroup *iface, BSTR *retval)
{
    /* TODO: the WinNT schema objects */
    *retval = NULL;
    return E_NOTIMPL;
}

static HRESULT WINAPI object_GetInfo(IADsGroup *iface)
{
    return S_OK;
}

static HRESULT WINAPI object_SetInfo(IADsGroup *iface)
{
    ADS_OBJECT *object = impl_from_IADsGroup(iface);
    NET_API_STATUS status;

    if (object->pending)
    {
        LOCALGROUP_INFO_1 info = { object->name, object->description };

        /* Only groups are created; IADsContainer::Create refuses the other classes */
        status = NetLocalGroupAdd(NULL, 1, (LPBYTE)&info, NULL);
        if (status != NERR_Success)
            return status_to_hresult(status);
        object->pending = FALSE;
    }
    else if (object->description && object->type == ObjectGroup)
    {
        LOCALGROUP_INFO_1002 info = { object->description };

        status = NetLocalGroupSetInfo(NULL, object->name, 1002, (LPBYTE)&info, NULL);
        if (status != NERR_Success)
            return status_to_hresult(status);
    }
    SysFreeString(object->description);
    object->description = NULL;
    return S_OK;
}

/* The account's SID: the local computer's accounts, BUILTIN's groups, or a well-known domain's account */
static HRESULT object_sid(ADS_OBJECT *object, BYTE *sid, DWORD *sid_size)
{
    WCHAR account[DNLEN + UNLEN + 2], domain[DNLEN + 1];
    PCWSTR prefixes[3];
    DWORD size, domain_size, i, n = 0;
    SID_NAME_USE use;

    if (!is_local_container(object->container))
        prefixes[n++] = object->container;
    else
    {
        if (object->type == ObjectGroup)
            prefixes[n++] = L"BUILTIN";
        prefixes[n++] = object->container;
        prefixes[n++] = NULL;
    }

    for (i = 0; i < n; i++)
    {
        if (prefixes[i])
            StringCchPrintfW(account, ARRAYSIZE(account), L"%s\\%s", prefixes[i], object->name);
        else
            StringCchCopyW(account, ARRAYSIZE(account), object->name);
        size = *sid_size;
        domain_size = ARRAYSIZE(domain);
        if (!LookupAccountNameW(NULL, account, sid, &size, domain, &domain_size, &use))
            continue;
        /* A user is not the group of the same name, and the other way round */
        if (object->type == ObjectGroup && use != SidTypeAlias && use != SidTypeGroup && use != SidTypeWellKnownGroup)
            continue;
        if (object->type == ObjectUser && is_local_container(object->container) && use != SidTypeUser)
            continue;
        *sid_size = size;
        return S_OK;
    }
    return E_ADS_PROPERTY_NOT_FOUND;
}

static HRESULT bytes_property(const void *data, DWORD size, VARIANT *prop)
{
    SAFEARRAY *array;
    void *bytes;

    array = SafeArrayCreateVector(VT_UI1, 0, size);
    if (!array)
        return E_OUTOFMEMORY;
    SafeArrayAccessData(array, &bytes);
    memcpy(bytes, data, size);
    SafeArrayUnaccessData(array);
    V_VT(prop) = VT_ARRAY | VT_UI1;
    V_ARRAY(prop) = array;
    return S_OK;
}

static HRESULT object_sid_property(ADS_OBJECT *object, VARIANT *prop)
{
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD size = sizeof(sid);
    HRESULT hr;

    hr = object_sid(object, sid, &size);
    if (FAILED(hr))
        return hr;
    return bytes_property(sid, GetLengthSid(sid), prop);
}

static HRESULT string_property(PCWSTR value, VARIANT *prop)
{
    V_VT(prop) = VT_BSTR;
    V_BSTR(prop) = SysAllocString(value ? value : L"");
    return V_BSTR(prop) ? S_OK : E_OUTOFMEMORY;
}

static HRESULT long_property(LONG value, VARIANT *prop)
{
    V_VT(prop) = VT_I4;
    V_I4(prop) = value;
    return S_OK;
}

/* Seconds since 1970 (UTC), as NetUserGetInfo gives them, to the local VT_DATE Windows' provider returns */
static HRESULT time_property(DWORD seconds, VARIANT *prop)
{
    LARGE_INTEGER time;
    FILETIME utc, local;
    SYSTEMTIME st;
    DOUBLE date;

    time.QuadPart = (LONGLONG)seconds * 10000000 + 116444736000000000;
    utc.dwLowDateTime = time.LowPart;
    utc.dwHighDateTime = time.HighPart;
    if (!FileTimeToLocalFileTime(&utc, &local) || !FileTimeToSystemTime(&local, &st) ||
        !SystemTimeToVariantTime(&st, &date))
        return E_FAIL;
    V_VT(prop) = VT_DATE;
    V_DATE(prop) = date;
    return S_OK;
}

/* The WinNT schema's User properties, from the SAM account (USER_INFO_3) */
static HRESULT user_property(ADS_OBJECT *object, PCWSTR name, VARIANT *prop)
{
    USER_INFO_3 *info = NULL;
    NET_API_STATUS status;
    HRESULT hr = E_ADS_PROPERTY_NOT_FOUND;

    if (!is_local_container(object->container))
        return E_ADS_PROPERTY_NOT_FOUND;
    status = NetUserGetInfo(NULL, object->name, 3, (LPBYTE *)&info);
    if (status != NERR_Success)
        return status_to_hresult(status);

    if (!lstrcmpiW(name, L"FullName"))
        hr = string_property(info->usri3_full_name, prop);
    else if (!lstrcmpiW(name, L"Description"))
        hr = string_property(info->usri3_comment, prop);
    else if (!lstrcmpiW(name, L"UserFlags"))
        hr = long_property(info->usri3_flags, prop);
    else if (!lstrcmpiW(name, L"PasswordAge"))
        hr = long_property(info->usri3_password_age, prop);
    else if (!lstrcmpiW(name, L"PrimaryGroupID"))
        hr = long_property(info->usri3_primary_group_id, prop);
    else if (!lstrcmpiW(name, L"HomeDirectory"))
        hr = string_property(info->usri3_home_dir, prop);
    else if (!lstrcmpiW(name, L"HomeDirDrive"))
        hr = string_property(info->usri3_home_dir_drive, prop);
    else if (!lstrcmpiW(name, L"LoginScript"))
        hr = string_property(info->usri3_script_path, prop);
    else if (!lstrcmpiW(name, L"Profile"))
        hr = string_property(info->usri3_profile, prop);
    else if (!lstrcmpiW(name, L"BadPasswordAttempts"))
        hr = long_property(info->usri3_bad_pw_count, prop);
    else if (!lstrcmpiW(name, L"MaxStorage"))
        hr = long_property(info->usri3_max_storage, prop);
    else if (!lstrcmpiW(name, L"PasswordExpired"))
        hr = long_property(info->usri3_password_expired, prop);
    else if (!lstrcmpiW(name, L"LastLogin"))
    {
        /* Never logged on: Windows' provider has no value */
        if (info->usri3_last_logon)
            hr = time_property(info->usri3_last_logon, prop);
    }
    else if (!lstrcmpiW(name, L"AccountExpirationDate"))
    {
        if (info->usri3_acct_expires != TIMEQ_FOREVER)
            hr = time_property(info->usri3_acct_expires, prop);
    }
    else if (!lstrcmpiW(name, L"LoginHours"))
    {
        if (info->usri3_logon_hours)
            hr = bytes_property(info->usri3_logon_hours, 21, prop);
    }

    NetApiBufferFree(info);
    return hr;
}

static HRESULT WINAPI object_Get(IADsGroup *iface, BSTR name, VARIANT *prop)
{
    ADS_OBJECT *object = impl_from_IADsGroup(iface);

    VariantInit(prop);
    if (name && !lstrcmpiW(name, L"Name"))
    {
        V_VT(prop) = VT_BSTR;
        return object_get_Name(iface, &V_BSTR(prop));
    }
    if (name && !lstrcmpiW(name, L"Description") && object->type == ObjectGroup)
    {
        V_VT(prop) = VT_BSTR;
        if (object->description || object->pending)
        {
            V_BSTR(prop) = SysAllocString(object->description ? object->description : L"");
            return V_BSTR(prop) ? S_OK : E_OUTOFMEMORY;
        }
        return IADsGroup_get_Description(iface, &V_BSTR(prop));
    }

    if (name && object->type == ObjectComputer &&
        (!lstrcmpiW(name, L"OperatingSystem") || !lstrcmpiW(name, L"OperatingSystemVersion")))
    {
        /* As Windows' WinNT provider: "Windows NT" and "<major>.<minor>" of the running system.
         * System.DirectoryServices.AccountManagement refuses a machine context without them. */
        RTL_OSVERSIONINFOW version = { sizeof(version) };
        WCHAR text[32];

        if (!lstrcmpiW(name, L"OperatingSystem"))
            lstrcpyW(text, L"Windows NT");
        else
        {
            RtlGetVersion(&version);
            StringCchPrintfW(text, ARRAYSIZE(text), L"%lu.%lu", version.dwMajorVersion, version.dwMinorVersion);
        }
        V_VT(prop) = VT_BSTR;
        V_BSTR(prop) = SysAllocString(text);
        return V_BSTR(prop) ? S_OK : E_OUTOFMEMORY;
    }

    if (name && object->type != ObjectComputer && !lstrcmpiW(name, L"objectSid"))
        return object_sid_property(object, prop);
    if (name && object->type == ObjectGroup && !lstrcmpiW(name, L"groupType"))
    {
        /* Every group of the WinNT provider on a computer is a local group */
        V_VT(prop) = VT_I4;
        V_I4(prop) = ADS_GROUP_TYPE_LOCAL_GROUP;
        return S_OK;
    }
    if (name && object->type == ObjectUser)
        return user_property(object, name, prop);

    /* TODO: the other properties of the WinNT schema */
    return E_ADS_PROPERTY_NOT_FOUND;
}

static HRESULT WINAPI object_Put(IADsGroup *iface, BSTR name, VARIANT prop)
{
    ADS_OBJECT *object = impl_from_IADsGroup(iface);
    VARIANT value;
    HRESULT hr;

    /* The property cache: SetInfo writes it */
    if (name && !lstrcmpiW(name, L"Description") && object->type == ObjectGroup)
    {
        VariantInit(&value);
        hr = VariantChangeType(&value, &prop, 0, VT_BSTR);
        if (FAILED(hr))
            return hr;
        SysFreeString(object->description);
        object->description = V_BSTR(&value);
        return S_OK;
    }

    /* TODO: the other properties of the WinNT schema */
    FIXME("%s\n", debugstr_w(name));
    return E_NOTIMPL;
}

static HRESULT WINAPI object_GetEx(IADsGroup *iface, BSTR name, VARIANT *prop)
{
    SAFEARRAY *array;
    VARIANT value, *element;
    HRESULT hr;

    /* GetEx returns the values as an array of VARIANTs, even a single value */
    VariantInit(prop);
    hr = object_Get(iface, name, &value);
    if (FAILED(hr))
        return hr;
    array = SafeArrayCreateVector(VT_VARIANT, 0, 1);
    if (!array)
    {
        VariantClear(&value);
        return E_OUTOFMEMORY;
    }
    SafeArrayAccessData(array, (void **)&element);
    *element = value;
    SafeArrayUnaccessData(array);
    V_VT(prop) = VT_ARRAY | VT_VARIANT;
    V_ARRAY(prop) = array;
    return S_OK;
}

static HRESULT WINAPI object_PutEx(IADsGroup *iface, LONG code, BSTR name, VARIANT prop)
{
    return E_NOTIMPL;
}

static HRESULT WINAPI object_GetInfoEx(IADsGroup *iface, VARIANT props, LONG reserved)
{
    return S_OK;
}

static HRESULT WINAPI group_get_Description(IADsGroup *iface, BSTR *retval)
{
    ADS_OBJECT *object = impl_from_IADsGroup(iface);
    LOCALGROUP_INFO_1 *info = NULL;
    NET_API_STATUS status;

    *retval = NULL;
    status = NetLocalGroupGetInfo(NULL, object->name, 1, (LPBYTE *)&info);
    if (status != NERR_Success)
        return status_to_hresult(status);
    *retval = SysAllocString(info->lgrpi1_comment ? info->lgrpi1_comment : L"");
    NetApiBufferFree(info);
    return *retval ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI group_put_Description(IADsGroup *iface, BSTR value)
{
    ADS_OBJECT *object = impl_from_IADsGroup(iface);
    LOCALGROUP_INFO_1002 info = { value };

    return status_to_hresult(NetLocalGroupSetInfo(NULL, object->name, 1002, (LPBYTE)&info, NULL));
}

/* The object a SID names: WinNT://<domain>/<name> as LookupAccountSid names it */
static HRESULT open_sid(PSID sid, IDispatch **disp)
{
    WCHAR name[UNLEN + 1], domain[DNLEN + 1], path[ARRAYSIZE(WinNTPrefix) + DNLEN + UNLEN + 2];
    DWORD name_size = ARRAYSIZE(name), domain_size = ARRAYSIZE(domain);
    SID_NAME_USE use;

    *disp = NULL;
    if (!LookupAccountSidW(NULL, sid, name, &name_size, domain, &domain_size, &use))
        return HRESULT_FROM_WIN32(GetLastError());
    if (!domain[0])
        return E_ADS_UNKNOWN_OBJECT;
    if (!lstrcmpiW(domain, L"BUILTIN"))
    {
        /* BUILTIN's groups are the computer's local groups in the WinNT namespace */
        DWORD size = ARRAYSIZE(domain);
        GetComputerNameW(domain, &size);
    }
    StringCchPrintfW(path, ARRAYSIZE(path), L"%s%s/%s", WinNTPrefix, domain, name);
    return open_object(path, disp);
}

static void free_items(IDispatch **items, ULONG count)
{
    ULONG i;

    for (i = 0; i < count; i++)
        if (items[i])
            IDispatch_Release(items[i]);
    HeapFree(GetProcessHeap(), 0, items);
}

static HRESULT WINAPI group_Members(IADsGroup *iface, IADsMembers **members)
{
    ADS_OBJECT *object = impl_from_IADsGroup(iface);
    LOCALGROUP_MEMBERS_INFO_0 *info = NULL;
    DWORD read = 0, total = 0, i;
    NET_API_STATUS status;
    IDispatch **items;
    ULONG count = 0;
    HRESULT hr;

    *members = NULL;
    status = NetLocalGroupGetMembers(NULL, object->name, 0, (LPBYTE *)&info, MAX_PREFERRED_LENGTH, &read, &total, NULL);
    if (status != NERR_Success)
        return status_to_hresult(status);

    items = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (read + 1) * sizeof(*items));
    if (!items)
    {
        NetApiBufferFree(info);
        return E_OUTOFMEMORY;
    }
    for (i = 0; i < read; i++)
    {
        /* A member whose account no longer resolves is left out */
        if (SUCCEEDED(open_sid(info[i].lgrmi0_sid, &items[count])))
            count++;
    }
    NetApiBufferFree(info);

    hr = create_members(items, count, members);
    free_items(items, count);
    return hr;
}

/* IADsUser::Groups: the computer's local groups the user is a direct member of */
static HRESULT user_groups(ADS_OBJECT *object, IADsMembers **members)
{
    WCHAR path[ARRAYSIZE(WinNTPrefix) + MAX_COMPUTERNAME_LENGTH + GNLEN + 16];
    LOCALGROUP_USERS_INFO_0 *info = NULL;
    DWORD read = 0, total = 0, i;
    NET_API_STATUS status;
    IDispatch **items;
    ULONG count = 0;
    HRESULT hr;

    *members = NULL;
    if (!is_local_container(object->container))
        return E_ADS_UNKNOWN_OBJECT;
    status = NetUserGetLocalGroups(NULL, object->name, 0, 0, (LPBYTE *)&info, MAX_PREFERRED_LENGTH, &read, &total);
    if (status != NERR_Success)
        return status_to_hresult(status);

    items = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (read + 1) * sizeof(*items));
    if (!items)
    {
        NetApiBufferFree(info);
        return E_OUTOFMEMORY;
    }
    for (i = 0; i < read; i++)
    {
        StringCchPrintfW(path, ARRAYSIZE(path), L"%s%s/%s,group", WinNTPrefix, object->container, info[i].lgrui0_name);
        if (SUCCEEDED(open_object(path, &items[count])))
            count++;
    }
    NetApiBufferFree(info);

    hr = create_members(items, count, members);
    free_items(items, count);
    return hr;
}

/* IADsUser::SetPassword (no old password) and IADsUser::ChangePassword */
static HRESULT user_set_password(ADS_OBJECT *object, BSTR old_password, BSTR password)
{
    USER_INFO_1003 info;

    if (!is_local_container(object->container))
        return E_ADS_UNKNOWN_OBJECT;
    if (old_password)
        return status_to_hresult(NetUserChangePassword(NULL, object->name, old_password, password));
    info.usri1003_password = password;
    return status_to_hresult(NetUserSetInfo(NULL, object->name, 1003, (LPBYTE)&info, NULL));
}

static HRESULT WINAPI group_IsMember(IADsGroup *iface, BSTR member, VARIANT_BOOL *is_member)
{
    ADS_OBJECT *object = impl_from_IADsGroup(iface);
    LOCALGROUP_MEMBERS_INFO_0 *members = NULL;
    DWORD read = 0, total = 0, i;
    NET_API_STATUS status;
    PSID sid;
    HRESULT hr;

    *is_member = VARIANT_FALSE;
    hr = member_sid(member, &sid);
    if (FAILED(hr))
        return hr;

    status = NetLocalGroupGetMembers(NULL, object->name, 0, (LPBYTE *)&members, MAX_PREFERRED_LENGTH, &read, &total, NULL);
    for (i = 0; status == NERR_Success && i < read; i++)
    {
        if (EqualSid(members[i].lgrmi0_sid, sid))
            *is_member = VARIANT_TRUE;
    }
    if (members)
        NetApiBufferFree(members);
    LocalFree(sid);
    return status_to_hresult(status);
}

static HRESULT change_member(ADS_OBJECT *object, BSTR member, BOOL add)
{
    LOCALGROUP_MEMBERS_INFO_0 info;
    NET_API_STATUS status;
    PSID sid;
    HRESULT hr;

    hr = member_sid(member, &sid);
    if (FAILED(hr))
        return hr;

    info.lgrmi0_sid = sid;
    status = add ? NetLocalGroupAddMembers(NULL, object->name, 0, (LPBYTE)&info, 1)
                 : NetLocalGroupDelMembers(NULL, object->name, 0, (LPBYTE)&info, 1);
    LocalFree(sid);
    TRACE("%s %s %s: %lu\n", add ? "add" : "remove", debugstr_w(member), debugstr_w(object->name), status);
    return status_to_hresult(status);
}

static HRESULT WINAPI group_Add(IADsGroup *iface, BSTR member)
{
    return change_member(impl_from_IADsGroup(iface), member, TRUE);
}

static HRESULT WINAPI group_Remove(IADsGroup *iface, BSTR member)
{
    return change_member(impl_from_IADsGroup(iface), member, FALSE);
}

static const IADsGroupVtbl ObjectVtbl =
{
    object_QueryInterface,
    object_AddRef,
    object_Release,
    object_GetTypeInfoCount,
    object_GetTypeInfo,
    object_GetIDsOfNames,
    object_Invoke,
    object_get_Name,
    object_get_Class,
    object_get_GUID,
    object_get_ADsPath,
    object_get_Parent,
    object_get_Schema,
    object_GetInfo,
    object_SetInfo,
    object_Get,
    object_Put,
    object_GetEx,
    object_PutEx,
    object_GetInfoEx,
    group_get_Description,
    group_put_Description,
    group_Members,
    group_IsMember,
    group_Add,
    group_Remove
};

static inline ADS_OBJECT *impl_from_IADsContainer(IADsContainer *iface)
{
    return CONTAINING_RECORD(iface, ADS_OBJECT, IADsContainer_iface);
}

static HRESULT WINAPI container_QueryInterface(IADsContainer *iface, REFIID riid, void **obj)
{
    return IADsGroup_QueryInterface(&impl_from_IADsContainer(iface)->IADsGroup_iface, riid, obj);
}

static ULONG WINAPI container_AddRef(IADsContainer *iface)
{
    return IADsGroup_AddRef(&impl_from_IADsContainer(iface)->IADsGroup_iface);
}

static ULONG WINAPI container_Release(IADsContainer *iface)
{
    return IADsGroup_Release(&impl_from_IADsContainer(iface)->IADsGroup_iface);
}

static HRESULT WINAPI container_GetTypeInfoCount(IADsContainer *iface, UINT *count)
{
    *count = 1;
    return S_OK;
}

static HRESULT WINAPI container_GetTypeInfo(IADsContainer *iface, UINT index, LCID lcid, ITypeInfo **info)
{
    if (index)
        return DISP_E_BADINDEX;
    return get_type_info(&IID_IADsContainer, info);
}

static HRESULT WINAPI container_GetIDsOfNames(IADsContainer *iface, REFIID riid, LPOLESTR *names, UINT count,
                                              LCID lcid, DISPID *ids)
{
    ITypeInfo *info;
    HRESULT hr;

    hr = container_GetTypeInfo(iface, 0, lcid, &info);
    if (FAILED(hr))
        return hr;
    hr = ITypeInfo_GetIDsOfNames(info, names, count, ids);
    ITypeInfo_Release(info);
    return hr;
}

static HRESULT WINAPI container_Invoke(IADsContainer *iface, DISPID id, REFIID riid, LCID lcid, WORD flags,
                                       DISPPARAMS *params, VARIANT *result, EXCEPINFO *excep, UINT *arg)
{
    ITypeInfo *info;
    HRESULT hr;

    hr = container_GetTypeInfo(iface, 0, lcid, &info);
    if (FAILED(hr))
        return hr;
    hr = ITypeInfo_Invoke(info, iface, id, flags, params, result, excep, arg);
    ITypeInfo_Release(info);
    return hr;
}

/* Does the class filter (empty, a class name, or an array of them) let this class through? */
static BOOL filter_allows(const VARIANT *filter, PCWSTR cls)
{
    SAFEARRAY *array;
    LONG lower, upper, i;
    BOOL allow = FALSE;
    VARIANT *values;

    if (V_VT(filter) == VT_EMPTY || V_VT(filter) == VT_NULL)
        return TRUE;
    if (V_VT(filter) == VT_BSTR)
        return V_BSTR(filter) && !lstrcmpiW(V_BSTR(filter), cls);
    if (V_VT(filter) == (VT_ARRAY | VT_VARIANT))
    {
        array = V_ARRAY(filter);
        if (!array || SafeArrayGetDim(array) != 1 || FAILED(SafeArrayGetLBound(array, 1, &lower)) ||
            FAILED(SafeArrayGetUBound(array, 1, &upper)))
            return FALSE;
        /* An empty array is no filter */
        if (upper < lower)
            return TRUE;
        if (FAILED(SafeArrayAccessData(array, (void **)&values)))
            return FALSE;
        for (i = 0; i <= upper - lower; i++)
            if (V_VT(&values[i]) == VT_BSTR && V_BSTR(&values[i]) && !lstrcmpiW(V_BSTR(&values[i]), cls))
                allow = TRUE;
        SafeArrayUnaccessData(array);
        return allow;
    }
    return FALSE;
}

static HRESULT add_item(IDispatch ***items, ULONG *count, ULONG *capacity, IDispatch *item)
{
    if (*count == *capacity)
    {
        ULONG size = *capacity ? *capacity * 2 : 16;
        IDispatch **grown = *items ? HeapReAlloc(GetProcessHeap(), 0, *items, size * sizeof(**items))
                                   : HeapAlloc(GetProcessHeap(), 0, size * sizeof(**items));
        if (!grown)
        {
            IDispatch_Release(item);
            return E_OUTOFMEMORY;
        }
        *items = grown;
        *capacity = size;
    }
    (*items)[(*count)++] = item;
    return S_OK;
}

/* The computer's users and local groups, as the WinNT provider lists them under the computer */
static HRESULT container_items(ADS_OBJECT *object, IDispatch ***items, ULONG *count)
{
    WCHAR path[ARRAYSIZE(WinNTPrefix) + MAX_COMPUTERNAME_LENGTH + UNLEN + 16];
    ULONG capacity = 0;
    DWORD read, total, i;
    NET_API_STATUS status;
    IDispatch *item;
    HRESULT hr = S_OK;

    *items = NULL;
    *count = 0;
    if (object->type != ObjectComputer)
        return S_OK;

    if (filter_allows(&object->filter, L"User"))
    {
        USER_INFO_0 *users;
        DWORD resume = 0;

        do
        {
            users = NULL;
            status = NetUserEnum(NULL, 0, FILTER_NORMAL_ACCOUNT, (LPBYTE *)&users, MAX_PREFERRED_LENGTH, &read, &total, &resume);
            if (status != NERR_Success && status != ERROR_MORE_DATA)
                break;
            for (i = 0; SUCCEEDED(hr) && i < read; i++)
            {
                StringCchPrintfW(path, ARRAYSIZE(path), L"%s%s/%s,user", WinNTPrefix, object->container, users[i].usri0_name);
                if (SUCCEEDED(open_object(path, &item)))
                    hr = add_item(items, count, &capacity, item);
            }
            if (users)
                NetApiBufferFree(users);
        } while (SUCCEEDED(hr) && status == ERROR_MORE_DATA);
    }

    if (SUCCEEDED(hr) && filter_allows(&object->filter, L"Group"))
    {
        LOCALGROUP_INFO_0 *groups;
        DWORD_PTR resume = 0;

        do
        {
            groups = NULL;
            status = NetLocalGroupEnum(NULL, 0, (LPBYTE *)&groups, MAX_PREFERRED_LENGTH, &read, &total, &resume);
            if (status != NERR_Success && status != ERROR_MORE_DATA)
                break;
            for (i = 0; SUCCEEDED(hr) && i < read; i++)
            {
                StringCchPrintfW(path, ARRAYSIZE(path), L"%s%s/%s,group", WinNTPrefix, object->container, groups[i].lgrpi0_name);
                if (SUCCEEDED(open_object(path, &item)))
                    hr = add_item(items, count, &capacity, item);
            }
            if (groups)
                NetApiBufferFree(groups);
        } while (SUCCEEDED(hr) && status == ERROR_MORE_DATA);
    }

    /* TODO: services, print queues, file shares and the other WinNT classes */
    if (FAILED(hr))
    {
        free_items(*items, *count);
        *items = NULL;
        *count = 0;
    }
    return hr;
}

static HRESULT WINAPI container_get_Count(IADsContainer *iface, LONG *count)
{
    IDispatch **items;
    ULONG n;
    HRESULT hr;

    if (!count)
        return E_POINTER;
    hr = container_items(impl_from_IADsContainer(iface), &items, &n);
    if (FAILED(hr))
        return hr;
    free_items(items, n);
    *count = n;
    return S_OK;
}

static HRESULT WINAPI container_get__NewEnum(IADsContainer *iface, IUnknown **enumerator)
{
    IDispatch **items;
    ULONG n;
    HRESULT hr;

    if (!enumerator)
        return E_POINTER;
    *enumerator = NULL;
    hr = container_items(impl_from_IADsContainer(iface), &items, &n);
    if (FAILED(hr))
        return hr;
    hr = create_enumerator(items, n, enumerator);
    free_items(items, n);
    return hr;
}

static HRESULT WINAPI container_get_Filter(IADsContainer *iface, VARIANT *filter)
{
    if (!filter)
        return E_POINTER;
    VariantInit(filter);
    return VariantCopy(filter, &impl_from_IADsContainer(iface)->filter);
}

static HRESULT WINAPI container_put_Filter(IADsContainer *iface, VARIANT filter)
{
    ADS_OBJECT *object = impl_from_IADsContainer(iface);
    VARIANT copy;
    HRESULT hr;

    VariantInit(&copy);
    hr = VariantCopyInd(&copy, &filter);
    if (FAILED(hr))
        return hr;
    VariantClear(&object->filter);
    object->filter = copy;
    return S_OK;
}

static HRESULT WINAPI container_get_Hints(IADsContainer *iface, VARIANT *hints)
{
    FIXME("%p\n", hints);
    return E_NOTIMPL;
}

static HRESULT WINAPI container_put_Hints(IADsContainer *iface, VARIANT hints)
{
    FIXME("%s\n", debugstr_variant(&hints));
    return E_NOTIMPL;
}

static HRESULT WINAPI container_GetObject(IADsContainer *iface, BSTR cls, BSTR relative, IDispatch **disp)
{
    ADS_OBJECT *object = impl_from_IADsContainer(iface);
    WCHAR path[ARRAYSIZE(WinNTPrefix) + MAX_COMPUTERNAME_LENGTH + UNLEN + 64];
    HRESULT hr;

    TRACE("%s %s %p\n", debugstr_w(cls), debugstr_w(relative), disp);

    if (!disp)
        return E_POINTER;
    *disp = NULL;
    if (!relative || !relative[0])
        return E_ADS_BAD_PATHNAME;
    if (cls && cls[0])
        hr = StringCchPrintfW(path, ARRAYSIZE(path), L"%s%s/%s,%s", WinNTPrefix, object->name, relative, cls);
    else
        hr = StringCchPrintfW(path, ARRAYSIZE(path), L"%s%s/%s", WinNTPrefix, object->name, relative);
    if (FAILED(hr))
        return E_ADS_BAD_PATHNAME;
    return open_object(path, disp);
}

static const IADsContainerVtbl ContainerVtbl;

static HRESULT WINAPI container_Create(IADsContainer *iface, BSTR cls, BSTR relative, IDispatch **disp)
{
    ADS_OBJECT *container = impl_from_IADsContainer(iface);
    LOCALGROUP_INFO_0 *group = NULL;
    ADS_OBJECT *object;

    TRACE("%s %s %p\n", debugstr_w(cls), debugstr_w(relative), disp);

    if (!disp)
        return E_POINTER;
    *disp = NULL;
    if (!relative || !relative[0] || wcslen(relative) > GNLEN || wcspbrk(relative, L"/\\,"))
        return E_ADS_BAD_PATHNAME;

    /* TODO: users (NetUserAdd needs the password SetPassword gives) */
    if (!cls || lstrcmpiW(cls, L"group"))
    {
        FIXME("class %s\n", debugstr_w(cls));
        return E_NOTIMPL;
    }
    if (NetLocalGroupGetInfo(NULL, relative, 0, (LPBYTE *)&group) == NERR_Success)
    {
        NetApiBufferFree(group);
        return E_ADS_OBJECT_EXISTS;
    }

    /* As in ADSI, the group comes into being when SetInfo commits it */
    object = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*object));
    if (!object)
        return E_OUTOFMEMORY;
    object->IADsGroup_iface.lpVtbl = &ObjectVtbl;
    object->IADsContainer_iface.lpVtbl = &ContainerVtbl;
    object->ref = 1;
    object->type = ObjectGroup;
    object->pending = TRUE;
    lstrcpyW(object->container, container->container);
    lstrcpyW(object->name, relative);

    *disp = (IDispatch *)&object->IADsGroup_iface;
    return S_OK;
}

static HRESULT WINAPI container_Delete(IADsContainer *iface, BSTR cls, BSTR relative)
{
    /* TODO: delete a local user or group */
    FIXME("%s %s\n", debugstr_w(cls), debugstr_w(relative));
    return E_NOTIMPL;
}

static HRESULT WINAPI container_CopyHere(IADsContainer *iface, BSTR source, BSTR name, IDispatch **disp)
{
    FIXME("%s %s %p\n", debugstr_w(source), debugstr_w(name), disp);
    return E_NOTIMPL;
}

static HRESULT WINAPI container_MoveHere(IADsContainer *iface, BSTR source, BSTR name, IDispatch **disp)
{
    /* TODO: rename a local user or group */
    FIXME("%s %s %p\n", debugstr_w(source), debugstr_w(name), disp);
    return E_NOTIMPL;
}

static const IADsContainerVtbl ContainerVtbl =
{
    container_QueryInterface,
    container_AddRef,
    container_Release,
    container_GetTypeInfoCount,
    container_GetTypeInfo,
    container_GetIDsOfNames,
    container_Invoke,
    container_get_Count,
    container_get__NewEnum,
    container_get_Filter,
    container_put_Filter,
    container_get_Hints,
    container_put_Hints,
    container_GetObject,
    container_Create,
    container_Delete,
    container_CopyHere,
    container_MoveHere
};

static inline ENUMERATOR *impl_from_IEnumVARIANT(IEnumVARIANT *iface)
{
    return CONTAINING_RECORD(iface, ENUMERATOR, IEnumVARIANT_iface);
}

static HRESULT WINAPI enum_QueryInterface(IEnumVARIANT *iface, REFIID riid, void **obj)
{
    *obj = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IEnumVARIANT))
    {
        *obj = iface;
        IEnumVARIANT_AddRef(iface);
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG WINAPI enum_AddRef(IEnumVARIANT *iface)
{
    return InterlockedIncrement(&impl_from_IEnumVARIANT(iface)->ref);
}

static ULONG WINAPI enum_Release(IEnumVARIANT *iface)
{
    ENUMERATOR *e = impl_from_IEnumVARIANT(iface);
    LONG ref = InterlockedDecrement(&e->ref);

    if (!ref)
    {
        free_items(e->items, e->count);
        HeapFree(GetProcessHeap(), 0, e);
    }
    return ref;
}

static HRESULT WINAPI enum_Next(IEnumVARIANT *iface, ULONG celt, VARIANT *var, ULONG *fetched)
{
    ENUMERATOR *e = impl_from_IEnumVARIANT(iface);
    ULONG n = 0;

    if (!var)
        return E_POINTER;
    while (n < celt && e->pos < e->count)
    {
        V_VT(&var[n]) = VT_DISPATCH;
        V_DISPATCH(&var[n]) = e->items[e->pos++];
        IDispatch_AddRef(V_DISPATCH(&var[n]));
        n++;
    }
    if (fetched)
        *fetched = n;
    return n == celt ? S_OK : S_FALSE;
}

static HRESULT WINAPI enum_Skip(IEnumVARIANT *iface, ULONG celt)
{
    ENUMERATOR *e = impl_from_IEnumVARIANT(iface);

    if (celt > e->count - e->pos)
    {
        e->pos = e->count;
        return S_FALSE;
    }
    e->pos += celt;
    return S_OK;
}

static HRESULT WINAPI enum_Reset(IEnumVARIANT *iface)
{
    impl_from_IEnumVARIANT(iface)->pos = 0;
    return S_OK;
}

static HRESULT WINAPI enum_Clone(IEnumVARIANT *iface, IEnumVARIANT **clone)
{
    ENUMERATOR *e = impl_from_IEnumVARIANT(iface);
    IUnknown *unk;
    HRESULT hr;

    *clone = NULL;
    hr = create_enumerator(e->items, e->count, &unk);
    if (FAILED(hr))
        return hr;
    impl_from_IEnumVARIANT((IEnumVARIANT *)unk)->pos = e->pos;
    *clone = (IEnumVARIANT *)unk;
    return S_OK;
}

static const IEnumVARIANTVtbl EnumVtbl =
{
    enum_QueryInterface,
    enum_AddRef,
    enum_Release,
    enum_Next,
    enum_Skip,
    enum_Reset,
    enum_Clone
};

/* The enumerator takes its own references to the items */
static HRESULT create_enumerator(IDispatch **items, ULONG count, IUnknown **unk)
{
    ENUMERATOR *e;
    ULONG i;

    *unk = NULL;
    e = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*e));
    if (!e)
        return E_OUTOFMEMORY;
    e->items = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (count + 1) * sizeof(*e->items));
    if (!e->items)
    {
        HeapFree(GetProcessHeap(), 0, e);
        return E_OUTOFMEMORY;
    }
    for (i = 0; i < count; i++)
    {
        e->items[i] = items[i];
        IDispatch_AddRef(items[i]);
    }
    e->count = count;
    e->IEnumVARIANT_iface.lpVtbl = &EnumVtbl;
    e->ref = 1;
    *unk = (IUnknown *)&e->IEnumVARIANT_iface;
    return S_OK;
}

static inline MEMBERS *impl_from_IADsMembers(IADsMembers *iface)
{
    return CONTAINING_RECORD(iface, MEMBERS, IADsMembers_iface);
}

static HRESULT WINAPI members_QueryInterface(IADsMembers *iface, REFIID riid, void **obj)
{
    *obj = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch) || IsEqualGUID(riid, &IID_IADsMembers))
    {
        *obj = iface;
        IADsMembers_AddRef(iface);
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG WINAPI members_AddRef(IADsMembers *iface)
{
    return InterlockedIncrement(&impl_from_IADsMembers(iface)->ref);
}

static ULONG WINAPI members_Release(IADsMembers *iface)
{
    MEMBERS *m = impl_from_IADsMembers(iface);
    LONG ref = InterlockedDecrement(&m->ref);

    if (!ref)
    {
        free_items(m->items, m->count);
        VariantClear(&m->filter);
        HeapFree(GetProcessHeap(), 0, m);
    }
    return ref;
}

static HRESULT WINAPI members_GetTypeInfoCount(IADsMembers *iface, UINT *count)
{
    *count = 1;
    return S_OK;
}

static HRESULT WINAPI members_GetTypeInfo(IADsMembers *iface, UINT index, LCID lcid, ITypeInfo **info)
{
    if (index)
        return DISP_E_BADINDEX;
    return get_type_info(&IID_IADsMembers, info);
}

static HRESULT WINAPI members_GetIDsOfNames(IADsMembers *iface, REFIID riid, LPOLESTR *names, UINT count, LCID lcid,
                                            DISPID *ids)
{
    UINT i;

    for (i = 0; i < count; i++)
    {
        if (!lstrcmpiW(names[i], L"Count"))
            ids[i] = 2;
        else if (!lstrcmpiW(names[i], L"_NewEnum"))
            ids[i] = DISPID_NEWENUM;
        else if (!lstrcmpiW(names[i], L"Filter"))
            ids[i] = 3;
        else
        {
            ids[i] = DISPID_UNKNOWN;
            return DISP_E_UNKNOWNNAME;
        }
    }
    return S_OK;
}

static HRESULT WINAPI members_get_Count(IADsMembers *iface, LONG *count);
static HRESULT WINAPI members_get__NewEnum(IADsMembers *iface, IUnknown **enumerator);

/* IADsMembers' dispatch interface, by its DISPIDs (Count 2, _NewEnum -4, Filter 3) */
static HRESULT WINAPI members_Invoke(IADsMembers *iface, DISPID id, REFIID riid, LCID lcid, WORD flags,
                                     DISPPARAMS *params, VARIANT *result, EXCEPINFO *excep, UINT *arg)
{
    MEMBERS *m = impl_from_IADsMembers(iface);
    HRESULT hr;

    switch (id)
    {
    case 2:
        if (!result)
            return E_INVALIDARG;
        V_VT(result) = VT_I4;
        return members_get_Count(iface, &V_I4(result));
    case DISPID_NEWENUM:
        if (!result)
            return E_INVALIDARG;
        hr = members_get__NewEnum(iface, &V_UNKNOWN(result));
        if (SUCCEEDED(hr))
            V_VT(result) = VT_UNKNOWN;
        return hr;
    case 3:
        if (flags & (DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF))
        {
            if (!params || params->cArgs != 1)
                return DISP_E_BADPARAMCOUNT;
            VariantClear(&m->filter);
            return VariantCopyInd(&m->filter, &params->rgvarg[0]);
        }
        if (!result)
            return E_INVALIDARG;
        VariantInit(result);
        return VariantCopy(result, &m->filter);
    }
    return DISP_E_MEMBERNOTFOUND;
}

/* Is the collection's item of a class its filter lets through? */
static BOOL members_allow(MEMBERS *m, IDispatch *item)
{
    BOOL allow = TRUE;
    BSTR cls;

    if (V_VT(&m->filter) == VT_EMPTY)
        return TRUE;
    if (SUCCEEDED(IADs_get_Class((IADs *)item, &cls)))
    {
        allow = filter_allows(&m->filter, cls);
        SysFreeString(cls);
    }
    return allow;
}

static HRESULT WINAPI members_get_Count(IADsMembers *iface, LONG *count)
{
    MEMBERS *m = impl_from_IADsMembers(iface);
    ULONG i;

    if (!count)
        return E_POINTER;
    *count = 0;
    for (i = 0; i < m->count; i++)
        if (members_allow(m, m->items[i]))
            (*count)++;
    return S_OK;
}

static HRESULT WINAPI members_get__NewEnum(IADsMembers *iface, IUnknown **enumerator)
{
    MEMBERS *m = impl_from_IADsMembers(iface);
    IDispatch **items;
    ULONG i, n = 0;
    HRESULT hr;

    if (!enumerator)
        return E_POINTER;
    items = HeapAlloc(GetProcessHeap(), 0, (m->count + 1) * sizeof(*items));
    if (!items)
        return E_OUTOFMEMORY;
    for (i = 0; i < m->count; i++)
        if (members_allow(m, m->items[i]))
            items[n++] = m->items[i];
    hr = create_enumerator(items, n, enumerator);
    HeapFree(GetProcessHeap(), 0, items);
    return hr;
}

static HRESULT WINAPI members_get_Filter(IADsMembers *iface, VARIANT *filter)
{
    if (!filter)
        return E_POINTER;
    VariantInit(filter);
    return VariantCopy(filter, &impl_from_IADsMembers(iface)->filter);
}

static HRESULT WINAPI members_put_Filter(IADsMembers *iface, VARIANT filter)
{
    MEMBERS *m = impl_from_IADsMembers(iface);
    VARIANT copy;
    HRESULT hr;

    VariantInit(&copy);
    hr = VariantCopyInd(&copy, &filter);
    if (FAILED(hr))
        return hr;
    VariantClear(&m->filter);
    m->filter = copy;
    return S_OK;
}

static const IADsMembersVtbl MembersVtbl =
{
    members_QueryInterface,
    members_AddRef,
    members_Release,
    members_GetTypeInfoCount,
    members_GetTypeInfo,
    members_GetIDsOfNames,
    members_Invoke,
    members_get_Count,
    members_get__NewEnum,
    members_get_Filter,
    members_put_Filter
};

/* The collection takes its own references to the items */
static HRESULT create_members(IDispatch **items, ULONG count, IADsMembers **members)
{
    MEMBERS *m;
    ULONG i;

    *members = NULL;
    m = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*m));
    if (!m)
        return E_OUTOFMEMORY;
    m->items = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (count + 1) * sizeof(*m->items));
    if (!m->items)
    {
        HeapFree(GetProcessHeap(), 0, m);
        return E_OUTOFMEMORY;
    }
    for (i = 0; i < count; i++)
    {
        m->items[i] = items[i];
        IDispatch_AddRef(items[i]);
    }
    m->count = count;
    m->IADsMembers_iface.lpVtbl = &MembersVtbl;
    m->ref = 1;
    *members = &m->IADsMembers_iface;
    return S_OK;
}

static HRESULT find_account(PCWSTR name, PCWSTR cls, OBJECT_TYPE *type)
{
    BOOL want_group = !lstrcmpiW(cls, L"group"), want_user = !lstrcmpiW(cls, L"user");
    LOCALGROUP_INFO_0 *group = NULL;
    USER_INFO_0 *user = NULL;
    NET_API_STATUS status;

    *type = ObjectGroup;
    /* TODO: services, printers and the other WinNT classes */
    if (cls[0] && !want_group && !want_user)
        return E_ADS_UNKNOWN_OBJECT;

    if (!want_user)
    {
        status = NetLocalGroupGetInfo(NULL, name, 0, (LPBYTE *)&group);
        if (status == NERR_Success)
        {
            NetApiBufferFree(group);
            *type = ObjectGroup;
            return S_OK;
        }
        if (want_group)
            return status_to_hresult(status);
    }

    status = NetUserGetInfo(NULL, name, 0, (LPBYTE *)&user);
    if (status != NERR_Success)
        return status_to_hresult(status);
    NetApiBufferFree(user);
    *type = ObjectUser;
    return S_OK;
}

/* A path without a class names the local group or the user of that name, or the computer itself */
static HRESULT open_object(PCWSTR path, IDispatch **disp)
{
    WCHAR container[MAX_COMPUTERNAME_LENGTH + 1], name[UNLEN + 1], cls[32];
    OBJECT_TYPE type;
    ADS_OBJECT *object;
    HRESULT hr;

    *disp = NULL;
    hr = parse_path(path, container, name, cls, ARRAYSIZE(cls));
    if (hr == HRESULT_FROM_WIN32(ERROR_BAD_NETPATH) && name[0])
    {
        BYTE sid[SECURITY_MAX_SID_SIZE];
        DWORD sid_size = sizeof(sid);
        SID_NAME_USE use;

        /* An account of a well-known domain: it can be named, and added to a group */
        if (!lookup_well_known(container, name, sid, &sid_size, &use))
            return hr;
        if (cls[0] && lstrcmpiW(cls, L"user") && lstrcmpiW(cls, L"group"))
            return E_ADS_UNKNOWN_OBJECT;
        type = ObjectUser;
        goto create;
    }
    if (FAILED(hr))
        return hr;

    if (!name[0])
    {
        if (cls[0] && lstrcmpiW(cls, L"computer"))
            return E_ADS_BAD_PATHNAME;
        type = ObjectComputer;
    }
    else
    {
        hr = find_account(name, cls, &type);
        if (FAILED(hr))
            return hr;
    }

create:
    object = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*object));
    if (!object)
        return E_OUTOFMEMORY;
    object->IADsGroup_iface.lpVtbl = &ObjectVtbl;
    object->IADsContainer_iface.lpVtbl = &ContainerVtbl;
    object->ref = 1;
    object->type = type;
    lstrcpyW(object->container, container);
    lstrcpyW(object->name, type == ObjectComputer ? container : name);

    *disp = (IDispatch *)&object->IADsGroup_iface;
    return S_OK;
}

static inline NAMESPACE *impl_from_IADsOpenDSObject(IADsOpenDSObject *iface)
{
    return CONTAINING_RECORD(iface, NAMESPACE, IADsOpenDSObject_iface);
}

static HRESULT WINAPI namespace_QueryInterface(IADsOpenDSObject *iface, REFIID riid, void **obj)
{
    *obj = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch) ||
        IsEqualGUID(riid, &IID_IADsOpenDSObject))
    {
        *obj = iface;
        IADsOpenDSObject_AddRef(iface);
        return S_OK;
    }

    /* TODO: IADs, IADsContainer and IParseDisplayName on the namespace */
    FIXME("unsupported interface %s\n", debugstr_guid(riid));
    return E_NOINTERFACE;
}

static ULONG WINAPI namespace_AddRef(IADsOpenDSObject *iface)
{
    return InterlockedIncrement(&impl_from_IADsOpenDSObject(iface)->ref);
}

static ULONG WINAPI namespace_Release(IADsOpenDSObject *iface)
{
    NAMESPACE *ns = impl_from_IADsOpenDSObject(iface);
    LONG ref = InterlockedDecrement(&ns->ref);

    if (!ref)
        HeapFree(GetProcessHeap(), 0, ns);
    return ref;
}

static HRESULT WINAPI namespace_GetTypeInfoCount(IADsOpenDSObject *iface, UINT *count)
{
    *count = 1;
    return S_OK;
}

static HRESULT WINAPI namespace_GetTypeInfo(IADsOpenDSObject *iface, UINT index, LCID lcid, ITypeInfo **info)
{
    if (index)
        return DISP_E_BADINDEX;
    return get_type_info(&IID_IADsOpenDSObject, info);
}

static HRESULT WINAPI namespace_GetIDsOfNames(IADsOpenDSObject *iface, REFIID riid, LPOLESTR *names, UINT count,
                                              LCID lcid, DISPID *ids)
{
    ITypeInfo *info;
    HRESULT hr;

    hr = namespace_GetTypeInfo(iface, 0, lcid, &info);
    if (FAILED(hr))
        return hr;
    hr = ITypeInfo_GetIDsOfNames(info, names, count, ids);
    ITypeInfo_Release(info);
    return hr;
}

static HRESULT WINAPI namespace_Invoke(IADsOpenDSObject *iface, DISPID id, REFIID riid, LCID lcid, WORD flags,
                                       DISPPARAMS *params, VARIANT *result, EXCEPINFO *excep, UINT *arg)
{
    ITypeInfo *info;
    HRESULT hr;

    hr = namespace_GetTypeInfo(iface, 0, lcid, &info);
    if (FAILED(hr))
        return hr;
    hr = ITypeInfo_Invoke(info, iface, id, flags, params, result, excep, arg);
    ITypeInfo_Release(info);
    return hr;
}

static HRESULT WINAPI namespace_OpenDSObject(IADsOpenDSObject *iface, BSTR path, BSTR user, BSTR password,
                                             LONG reserved, IDispatch **obj)
{
    TRACE("%s %s %#lx\n", debugstr_w(path), debugstr_w(user), reserved);

    /* TODO: credentials for another computer or a domain */
    if (!obj)
        return E_POINTER;
    return open_object(path, obj);
}

static const IADsOpenDSObjectVtbl NamespaceVtbl =
{
    namespace_QueryInterface,
    namespace_AddRef,
    namespace_Release,
    namespace_GetTypeInfoCount,
    namespace_GetTypeInfo,
    namespace_GetIDsOfNames,
    namespace_Invoke,
    namespace_OpenDSObject
};

static inline PROVIDER *impl_from_IParseDisplayName(IParseDisplayName *iface)
{
    return CONTAINING_RECORD(iface, PROVIDER, IParseDisplayName_iface);
}

static HRESULT WINAPI provider_QueryInterface(IParseDisplayName *iface, REFIID riid, void **obj)
{
    *obj = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IParseDisplayName))
    {
        *obj = iface;
        IParseDisplayName_AddRef(iface);
        return S_OK;
    }

    /* TODO: IADs and IADsContainer on the provider object */
    FIXME("unsupported interface %s\n", debugstr_guid(riid));
    return E_NOINTERFACE;
}

static ULONG WINAPI provider_AddRef(IParseDisplayName *iface)
{
    return InterlockedIncrement(&impl_from_IParseDisplayName(iface)->ref);
}

static ULONG WINAPI provider_Release(IParseDisplayName *iface)
{
    PROVIDER *provider = impl_from_IParseDisplayName(iface);
    LONG ref = InterlockedDecrement(&provider->ref);

    if (!ref)
        HeapFree(GetProcessHeap(), 0, provider);
    return ref;
}

static HRESULT WINAPI provider_ParseDisplayName(IParseDisplayName *iface, IBindCtx *ctx, LPOLESTR name, ULONG *eaten,
                                                IMoniker **moniker)
{
    IDispatch *disp;
    HRESULT hr;

    TRACE("%p %s %p %p\n", ctx, debugstr_w(name), eaten, moniker);

    if (!name || !eaten || !moniker)
        return E_POINTER;
    *eaten = 0;
    *moniker = NULL;
    hr = open_object(name, &disp);
    if (FAILED(hr))
        return hr;
    hr = CreatePointerMoniker((IUnknown *)disp, moniker);
    IDispatch_Release(disp);
    if (SUCCEEDED(hr))
        *eaten = lstrlenW(name);
    return hr;
}

static const IParseDisplayNameVtbl ProviderVtbl =
{
    provider_QueryInterface,
    provider_AddRef,
    provider_Release,
    provider_ParseDisplayName
};

static HRESULT WINAPI factory_QueryInterface(IClassFactory *iface, REFIID riid, void **obj)
{
    *obj = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IClassFactory))
    {
        *obj = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG WINAPI factory_AddRef(IClassFactory *iface)
{
    return 2;
}

static ULONG WINAPI factory_Release(IClassFactory *iface)
{
    return 1;
}

static HRESULT WINAPI factory_CreateInstance(IClassFactory *iface, IUnknown *outer, REFIID riid, void **obj)
{
    NAMESPACE *ns;
    HRESULT hr;

    *obj = NULL;
    if (outer)
        return CLASS_E_NOAGGREGATION;

    ns = HeapAlloc(GetProcessHeap(), 0, sizeof(*ns));
    if (!ns)
        return E_OUTOFMEMORY;
    ns->IADsOpenDSObject_iface.lpVtbl = &NamespaceVtbl;
    ns->ref = 1;

    hr = IADsOpenDSObject_QueryInterface(&ns->IADsOpenDSObject_iface, riid, obj);
    IADsOpenDSObject_Release(&ns->IADsOpenDSObject_iface);
    return hr;
}

static HRESULT WINAPI factory_LockServer(IClassFactory *iface, BOOL lock)
{
    return S_OK;
}

static const IClassFactoryVtbl FactoryVtbl =
{
    factory_QueryInterface,
    factory_AddRef,
    factory_Release,
    factory_CreateInstance,
    factory_LockServer
};

static IClassFactory NamespaceFactory = { &FactoryVtbl };

static HRESULT WINAPI provider_factory_CreateInstance(IClassFactory *iface, IUnknown *outer, REFIID riid, void **obj)
{
    PROVIDER *provider;
    HRESULT hr;

    *obj = NULL;
    if (outer)
        return CLASS_E_NOAGGREGATION;

    provider = HeapAlloc(GetProcessHeap(), 0, sizeof(*provider));
    if (!provider)
        return E_OUTOFMEMORY;
    provider->IParseDisplayName_iface.lpVtbl = &ProviderVtbl;
    provider->ref = 1;

    hr = IParseDisplayName_QueryInterface(&provider->IParseDisplayName_iface, riid, obj);
    IParseDisplayName_Release(&provider->IParseDisplayName_iface);
    return hr;
}

static const IClassFactoryVtbl ProviderFactoryVtbl =
{
    factory_QueryInterface,
    factory_AddRef,
    factory_Release,
    provider_factory_CreateInstance,
    factory_LockServer
};

static IClassFactory ProviderFactory = { &ProviderFactoryVtbl };

HRESULT WINAPI DllGetClassObject(REFCLSID clsid, REFIID riid, void **obj)
{
    TRACE("%s %s %p\n", debugstr_guid(clsid), debugstr_guid(riid), obj);

    if (IsEqualGUID(clsid, &CLSID_WinNTNamespaceObject))
        return IClassFactory_QueryInterface(&NamespaceFactory, riid, obj);
    if (IsEqualGUID(clsid, &CLSID_WinNTProviderObject))
        return IClassFactory_QueryInterface(&ProviderFactory, riid, obj);

    *obj = NULL;
    return CLASS_E_CLASSNOTAVAILABLE;
}
