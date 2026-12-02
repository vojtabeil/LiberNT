/*
 * PROJECT:     LiberNT Services
 * LICENSE:     GPL - See COPYING in the top level directory
 * PURPOSE:     Query/Set the service SID type and the required privileges
 */

#include "sc.h"

static const struct
{
    LPCTSTR lpName;
    DWORD dwValue;
} SidTypes[] =
{
    { _T("none"),         SERVICE_SID_TYPE_NONE         },
    { _T("unrestricted"), SERVICE_SID_TYPE_UNRESTRICTED },
    { _T("restricted"),   SERVICE_SID_TYPE_RESTRICTED   }
};

static SC_HANDLE
OpenScService(LPCTSTR ServiceName, DWORD dwAccess, SC_HANDLE *phManager)
{
    SC_HANDLE hService;

    *phManager = OpenSCManager(NULL, NULL, SC_MANAGER_CONNECT);
    if (*phManager == NULL)
    {
        _tprintf(_T("[SC] OpenSCManager FAILED %lu:\n\n"), GetLastError());
        return NULL;
    }

    hService = OpenService(*phManager, ServiceName, dwAccess);
    if (hService == NULL)
        _tprintf(_T("[SC] OpenService FAILED %lu:\n\n"), GetLastError());

    return hService;
}

static BOOL
CloseScService(SC_HANDLE hService, SC_HANDLE hManager, BOOL bResult)
{
    DWORD dwError = GetLastError();

    if (hService)
        CloseServiceHandle(hService);
    if (hManager)
        CloseServiceHandle(hManager);

    if (!bResult)
    {
        SetLastError(dwError);
        ReportLastError();
    }
    return bResult;
}

/* Returns a heap buffer with the requested QueryServiceConfig2 level, or NULL */
static LPBYTE
QueryConfig2(SC_HANDLE hService, DWORD dwLevel)
{
    DWORD cbNeeded = 0;
    LPBYTE pBuffer;

    if (!QueryServiceConfig2(hService, dwLevel, NULL, 0, &cbNeeded) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER)
    {
        _tprintf(_T("[SC] QueryServiceConfig2 FAILED %lu:\n\n"), GetLastError());
        return NULL;
    }

    pBuffer = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cbNeeded + sizeof(TCHAR) * 2);
    if (pBuffer == NULL)
    {
        SetLastError(ERROR_OUTOFMEMORY);
        return NULL;
    }

    if (!QueryServiceConfig2(hService, dwLevel, pBuffer, cbNeeded, &cbNeeded))
    {
        _tprintf(_T("[SC] QueryServiceConfig2 FAILED %lu:\n\n"), GetLastError());
        HeapFree(GetProcessHeap(), 0, pBuffer);
        return NULL;
    }

    return pBuffer;
}

BOOL QuerySidType(LPCTSTR ServiceName)
{
    SC_HANDLE hManager = NULL, hService;
    LPSERVICE_SID_INFO pInfo;
    LPCTSTR lpName = _T("UNKNOWN");
    INT i;

    hService = OpenScService(ServiceName, SERVICE_QUERY_CONFIG, &hManager);
    if (hService == NULL)
        return CloseScService(hService, hManager, FALSE);

    pInfo = (LPSERVICE_SID_INFO)QueryConfig2(hService, SERVICE_CONFIG_SERVICE_SID_INFO);
    if (pInfo == NULL)
        return CloseScService(hService, hManager, FALSE);

    for (i = 0; i < ARRAYSIZE(SidTypes); i++)
    {
        if (SidTypes[i].dwValue == pInfo->dwServiceSidType)
            lpName = SidTypes[i].lpName;
    }

    _tprintf(_T("[SC] QueryServiceConfig2 SUCCESS\n\n"));
    _tprintf(_T("SERVICE_NAME: %s\n"), ServiceName);
    _tprintf(_T("SERVICE_SID_TYPE:  "));
    for (; *lpName; lpName++)
        _tprintf(_T("%c"), _totupper(*lpName));
    _tprintf(_T("\n"));

    HeapFree(GetProcessHeap(), 0, pInfo);
    return CloseScService(hService, hManager, TRUE);
}

BOOL SetSidType(LPCTSTR *ServiceArgs, INT ArgCount)
{
    SC_HANDLE hManager = NULL, hService;
    SERVICE_SID_INFO Info;
    INT i;

    if (ArgCount != 2)
    {
        SetSidTypeUsage();
        return FALSE;
    }

    for (i = 0; i < ARRAYSIZE(SidTypes); i++)
    {
        if (!lstrcmpi(ServiceArgs[1], SidTypes[i].lpName))
            break;
    }
    if (i == ARRAYSIZE(SidTypes))
    {
        SetSidTypeUsage();
        return FALSE;
    }
    Info.dwServiceSidType = SidTypes[i].dwValue;

    hService = OpenScService(ServiceArgs[0], SERVICE_CHANGE_CONFIG, &hManager);
    if (hService == NULL)
        return CloseScService(hService, hManager, FALSE);

    if (!ChangeServiceConfig2(hService, SERVICE_CONFIG_SERVICE_SID_INFO, &Info))
    {
        _tprintf(_T("[SC] ChangeServiceConfig2 FAILED %lu:\n\n"), GetLastError());
        return CloseScService(hService, hManager, FALSE);
    }

    _tprintf(_T("[SC] ChangeServiceConfig2 SUCCESS\n"));
    return CloseScService(hService, hManager, TRUE);
}

BOOL QueryPrivs(LPCTSTR ServiceName)
{
    SC_HANDLE hManager = NULL, hService;
    LPSERVICE_REQUIRED_PRIVILEGES_INFO pInfo;
    LPCTSTR p;
    BOOL bFirst = TRUE;

    hService = OpenScService(ServiceName, SERVICE_QUERY_CONFIG, &hManager);
    if (hService == NULL)
        return CloseScService(hService, hManager, FALSE);

    pInfo = (LPSERVICE_REQUIRED_PRIVILEGES_INFO)QueryConfig2(hService, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO);
    if (pInfo == NULL)
        return CloseScService(hService, hManager, FALSE);

    _tprintf(_T("[SC] QueryServiceConfig2 SUCCESS\n\n"));
    _tprintf(_T("SERVICE_NAME: %s\n"), ServiceName);
    for (p = pInfo->pmszRequiredPrivileges; p != NULL && *p; p += _tcslen(p) + 1)
    {
        _tprintf(bFirst ? _T("        PRIVILEGES       : %s\n") : _T("                         : %s\n"), p);
        bFirst = FALSE;
    }

    HeapFree(GetProcessHeap(), 0, pInfo);
    return CloseScService(hService, hManager, TRUE);
}

BOOL SetPrivs(LPCTSTR *ServiceArgs, INT ArgCount)
{
    SC_HANDLE hManager = NULL, hService;
    SERVICE_REQUIRED_PRIVILEGES_INFO Info;
    LPTSTR pszMulti, p;
    SIZE_T cch;
    BOOL bResult;

    if (ArgCount != 2)
    {
        SetPrivsUsage();
        return FALSE;
    }

    /* "Priv1/Priv2/..." becomes a double-null-terminated multi-string */
    cch = _tcslen(ServiceArgs[1]);
    pszMulti = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (cch + 2) * sizeof(TCHAR));
    if (pszMulti == NULL)
    {
        SetLastError(ERROR_OUTOFMEMORY);
        ReportLastError();
        return FALSE;
    }
    CopyMemory(pszMulti, ServiceArgs[1], cch * sizeof(TCHAR));
    for (p = pszMulti; *p; p++)
    {
        if (*p == _T('/'))
            *p = _T('\0');
    }
    Info.pmszRequiredPrivileges = pszMulti;

    hService = OpenScService(ServiceArgs[0], SERVICE_CHANGE_CONFIG, &hManager);
    if (hService == NULL)
    {
        HeapFree(GetProcessHeap(), 0, pszMulti);
        return CloseScService(hService, hManager, FALSE);
    }

    bResult = ChangeServiceConfig2(hService, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &Info);
    if (bResult)
        _tprintf(_T("[SC] ChangeServiceConfig2 SUCCESS\n"));
    else
        _tprintf(_T("[SC] ChangeServiceConfig2 FAILED %lu:\n\n"), GetLastError());

    HeapFree(GetProcessHeap(), 0, pszMulti);
    return CloseScService(hService, hManager, bResult);
}
