/*
 * Win32_Service methods implementation
 *
 * Copyright 2012 Hans Leidekker for CodeWeavers
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

#define COBJMACROS

#include <stdarg.h>

#include "windef.h"
#include "winbase.h"
#include "wbemcli.h"
#include "winsvc.h"

#include "wine/debug.h"
#include "wbemprox_private.h"

WINE_DEFAULT_DEBUG_CHANNEL(wbemprox);

static UINT map_error( DWORD error )
{
    switch (error)
    {
    case ERROR_SUCCESS:       return 0;
    case ERROR_ACCESS_DENIED: return 2;
    case ERROR_DEPENDENT_SERVICES_RUNNING: return 3;
    case ERROR_INVALID_SERVICE_CONTROL:    return 4;
    case ERROR_SERVICE_CANNOT_ACCEPT_CTRL: return 5;
    case ERROR_SERVICE_NOT_ACTIVE:         return 6;
    case ERROR_SERVICE_REQUEST_TIMEOUT:    return 7;
    case ERROR_SERVICE_ALREADY_RUNNING:    return 10;
    default:
        WARN( "unknown error %lu\n", error );
        break;
    }
    return 8;
}

static HRESULT control_service( const WCHAR *name, DWORD control, VARIANT *retval )
{
    SC_HANDLE manager, service = NULL;
    SERVICE_STATUS status;
    UINT error = 0;

    if (!(manager = OpenSCManagerW( NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE )))
    {
        error = map_error( GetLastError() );
        goto done;
    }
    if (!(service = OpenServiceW( manager, name, SERVICE_STOP|SERVICE_START|SERVICE_PAUSE_CONTINUE )))
    {
        error = map_error( GetLastError() );
        goto done;
    }
    if (!ControlService( service, control, &status )) error = map_error( GetLastError() );
    CloseServiceHandle( service );

done:
    set_variant( VT_UI4, error, NULL, retval );
    if (manager) CloseServiceHandle( manager );
    return S_OK;
}

HRESULT service_pause_service( IWbemClassObject *obj, IWbemContext *context, IWbemClassObject *in, IWbemClassObject **out )
{
    VARIANT name, retval;
    IWbemClassObject *sig, *out_params = NULL;
    HRESULT hr;

    TRACE("%p, %p, %p, %p\n", obj, context, in, out);

    hr = IWbemClassObject_Get( obj, L"Name", 0, &name, NULL, NULL );
    if (hr != S_OK) return hr;

    hr = create_signature( WBEMPROX_NAMESPACE_CIMV2, L"Win32_Service", L"PauseService", PARAM_OUT, &sig );
    if (hr != S_OK)
    {
        VariantClear( &name );
        return hr;
    }
    if (out)
    {
        hr = IWbemClassObject_SpawnInstance( sig, 0, &out_params );
        if (hr != S_OK)
        {
            VariantClear( &name );
            IWbemClassObject_Release( sig );
            return hr;
        }
    }
    hr = control_service( V_BSTR(&name), SERVICE_CONTROL_PAUSE, &retval );
    if (hr != S_OK) goto done;

    if (out_params)
        hr = IWbemClassObject_Put( out_params, L"ReturnValue", 0, &retval, CIM_UINT32 );

done:
    VariantClear( &name );
    IWbemClassObject_Release( sig );
    if (hr == S_OK && out)
    {
        *out = out_params;
        IWbemClassObject_AddRef( out_params );
    }
    if (out_params) IWbemClassObject_Release( out_params );
    return hr;
}

HRESULT service_resume_service( IWbemClassObject *obj, IWbemContext *context, IWbemClassObject *in, IWbemClassObject **out )
{
    VARIANT name, retval;
    IWbemClassObject *sig, *out_params = NULL;
    HRESULT hr;

    TRACE("%p, %p, %p, %p\n", obj, context, in, out);

    hr = IWbemClassObject_Get( obj, L"Name", 0, &name, NULL, NULL );
    if (hr != S_OK) return hr;

    hr = create_signature( WBEMPROX_NAMESPACE_CIMV2, L"Win32_Service", L"ResumeService", PARAM_OUT, &sig );
    if (hr != S_OK)
    {
        VariantClear( &name );
        return hr;
    }
    if (out)
    {
        hr = IWbemClassObject_SpawnInstance( sig, 0, &out_params );
        if (hr != S_OK)
        {
            VariantClear( &name );
            IWbemClassObject_Release( sig );
            return hr;
        }
    }
    hr = control_service( V_BSTR(&name), SERVICE_CONTROL_CONTINUE, &retval );
    if (hr != S_OK) goto done;

    if (out_params)
        hr = IWbemClassObject_Put( out_params, L"ReturnValue", 0, &retval, CIM_UINT32 );

done:
    VariantClear( &name );
    IWbemClassObject_Release( sig );
    if (hr == S_OK && out)
    {
        *out = out_params;
        IWbemClassObject_AddRef( out_params );
    }
    if (out_params) IWbemClassObject_Release( out_params );
    return hr;
}

static HRESULT start_service( const WCHAR *name, VARIANT *retval )
{
    SC_HANDLE manager, service = NULL;
    UINT error = 0;

    if (!(manager = OpenSCManagerW( NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE )))
    {
        error = map_error( GetLastError() );
        goto done;
    }
    if (!(service = OpenServiceW( manager, name, SERVICE_START )))
    {
        error = map_error( GetLastError() );
        goto done;
    }
    if (!StartServiceW( service, 0, NULL )) error = map_error( GetLastError() );
    CloseServiceHandle( service );

done:
    set_variant( VT_UI4, error, NULL, retval );
    if (manager) CloseServiceHandle( manager );
    return S_OK;
}

HRESULT service_start_service( IWbemClassObject *obj, IWbemContext *context, IWbemClassObject *in, IWbemClassObject **out )
{
    VARIANT name, retval;
    IWbemClassObject *sig, *out_params = NULL;
    HRESULT hr;

    TRACE("%p, %p, %p, %p\n", obj, context, in, out);

    hr = IWbemClassObject_Get( obj, L"Name", 0, &name, NULL, NULL );
    if (hr != S_OK) return hr;

    hr = create_signature( WBEMPROX_NAMESPACE_CIMV2, L"Win32_Service", L"StartService", PARAM_OUT, &sig );
    if (hr != S_OK)
    {
        VariantClear( &name );
        return hr;
    }
    if (out)
    {
        hr = IWbemClassObject_SpawnInstance( sig, 0, &out_params );
        if (hr != S_OK)
        {
            VariantClear( &name );
            IWbemClassObject_Release( sig );
            return hr;
        }
    }
    hr = start_service( V_BSTR(&name), &retval );
    if (hr != S_OK) goto done;

    if (out_params)
        hr = IWbemClassObject_Put( out_params, L"ReturnValue", 0, &retval, CIM_UINT32 );

done:
    VariantClear( &name );
    IWbemClassObject_Release( sig );
    if (hr == S_OK && out)
    {
        *out = out_params;
        IWbemClassObject_AddRef( out_params );
    }
    if (out_params) IWbemClassObject_Release( out_params );
    return hr;
}

/* A string parameter of Change, or NULL (no change) when the caller left it out */
static WCHAR *get_change_string( IWbemClassObject *in, const WCHAR *name )
{
    VARIANT v;
    WCHAR *ret = NULL;

    if (!in || IWbemClassObject_Get( in, name, 0, &v, NULL, NULL ) != S_OK) return NULL;
    if (V_VT( &v ) == VT_BSTR) ret = wcsdup( V_BSTR( &v ) );
    VariantClear( &v );
    return ret;
}

static DWORD get_change_uint( IWbemClassObject *in, const WCHAR *name )
{
    VARIANT v;
    DWORD ret = SERVICE_NO_CHANGE;

    if (!in || IWbemClassObject_Get( in, name, 0, &v, NULL, NULL ) != S_OK) return ret;
    if (V_VT( &v ) != VT_NULL && V_VT( &v ) != VT_EMPTY && VariantChangeType( &v, &v, 0, VT_UI4 ) == S_OK)
        ret = V_UI4( &v );
    VariantClear( &v );
    return ret;
}

/* A string array parameter of Change as a double-null-terminated list, or NULL (no change) */
static WCHAR *get_change_multisz( IWbemClassObject *in, const WCHAR *name )
{
    VARIANT v;
    WCHAR *ret = NULL, *p;
    LONG lower, upper, i;
    SIZE_T len = 1;
    BSTR str;

    if (!in || IWbemClassObject_Get( in, name, 0, &v, NULL, NULL ) != S_OK) return NULL;
    if (V_VT( &v ) != (VT_ARRAY | VT_BSTR) ||
        SafeArrayGetLBound( V_ARRAY( &v ), 1, &lower ) != S_OK ||
        SafeArrayGetUBound( V_ARRAY( &v ), 1, &upper ) != S_OK) goto done;
    for (i = lower; i <= upper; i++)
    {
        if (SafeArrayGetElement( V_ARRAY( &v ), &i, &str ) != S_OK) goto done;
        len += SysStringLen( str ) + 1;
        SysFreeString( str );
    }
    if (!(ret = calloc( len, sizeof(WCHAR) ))) goto done;
    for (i = lower, p = ret; i <= upper; i++)
    {
        if (SafeArrayGetElement( V_ARRAY( &v ), &i, &str ) != S_OK) break;
        memcpy( p, str, SysStringLen( str ) * sizeof(WCHAR) );
        p += SysStringLen( str ) + 1;
        SysFreeString( str );
    }
done:
    VariantClear( &v );
    return ret;
}

static DWORD get_change_startmode( IWbemClassObject *in )
{
    WCHAR *mode = get_change_string( in, L"StartMode" );
    DWORD ret = SERVICE_NO_CHANGE;

    if (!mode) return ret;
    if (!wcsicmp( mode, L"Boot" )) ret = SERVICE_BOOT_START;
    else if (!wcsicmp( mode, L"System" )) ret = SERVICE_SYSTEM_START;
    else if (!wcsicmp( mode, L"Automatic" )) ret = SERVICE_AUTO_START;
    else if (!wcsicmp( mode, L"Manual" )) ret = SERVICE_DEMAND_START;
    else if (!wcsicmp( mode, L"Disabled" )) ret = SERVICE_DISABLED;
    free( mode );
    return ret;
}

/* Win32_Service.Change: change a service's configuration with ChangeServiceConfig; parameters the
   caller leaves out stay as they are. Setup programs set a service's account this way. */
HRESULT service_change( IWbemClassObject *obj, IWbemContext *context, IWbemClassObject *in, IWbemClassObject **out )
{
    WCHAR *displayname, *pathname, *startname, *password, *group, *dependencies;
    DWORD type, errorcontrol, startmode;
    VARIANT name, retval;
    IWbemClassObject *sig, *out_params = NULL;
    SC_HANDLE manager = NULL, service = NULL;
    UINT error = 0;
    HRESULT hr;

    TRACE("%p, %p, %p, %p\n", obj, context, in, out);

    hr = IWbemClassObject_Get( obj, L"Name", 0, &name, NULL, NULL );
    if (hr != S_OK) return hr;

    hr = create_signature( WBEMPROX_NAMESPACE_CIMV2, L"Win32_Service", L"Change", PARAM_OUT, &sig );
    if (hr != S_OK)
    {
        VariantClear( &name );
        return hr;
    }
    if (out)
    {
        hr = IWbemClassObject_SpawnInstance( sig, 0, &out_params );
        if (hr != S_OK)
        {
            VariantClear( &name );
            IWbemClassObject_Release( sig );
            return hr;
        }
    }

    displayname  = get_change_string( in, L"DisplayName" );
    pathname     = get_change_string( in, L"PathName" );
    startname    = get_change_string( in, L"StartName" );
    password     = get_change_string( in, L"StartPassword" );
    group        = get_change_string( in, L"LoadOrderGroup" );
    dependencies = get_change_multisz( in, L"ServiceDependencies" );
    type         = get_change_uint( in, L"ServiceType" );
    errorcontrol = get_change_uint( in, L"ErrorControl" );
    startmode    = get_change_startmode( in );
    /* the Win32_Service type values are flags of their own: 1 kernel driver, 2 file system
       driver, 16 own process, 32 share process, 256 interactive */
    if (type != SERVICE_NO_CHANGE)
    {
        DWORD t = 0;
        if (type & 1) t |= SERVICE_KERNEL_DRIVER;
        if (type & 2) t |= SERVICE_FILE_SYSTEM_DRIVER;
        if (type & 16) t |= SERVICE_WIN32_OWN_PROCESS;
        if (type & 32) t |= SERVICE_WIN32_SHARE_PROCESS;
        if (type & 256) t |= SERVICE_INTERACTIVE_PROCESS;
        type = t;
    }

    if (!(manager = OpenSCManagerW( NULL, NULL, SC_MANAGER_CONNECT )) ||
        !(service = OpenServiceW( manager, V_BSTR(&name), SERVICE_CHANGE_CONFIG )) ||
        !ChangeServiceConfigW( service, type, startmode, errorcontrol, pathname, group, NULL,
                               dependencies, startname, password, displayname ))
    {
        error = map_error( GetLastError() );
    }
    CloseServiceHandle( service );
    CloseServiceHandle( manager );
    free( displayname );
    free( pathname );
    free( startname );
    if (password)
    {
        SecureZeroMemory( password, wcslen( password ) * sizeof(WCHAR) );
        free( password );
    }
    free( group );
    free( dependencies );

    if (out_params)
    {
        V_VT( &retval ) = VT_UI4;
        V_UI4( &retval ) = error;
        hr = IWbemClassObject_Put( out_params, L"ReturnValue", 0, &retval, CIM_UINT32 );
    }

    VariantClear( &name );
    IWbemClassObject_Release( sig );
    if (hr == S_OK && out)
    {
        *out = out_params;
        IWbemClassObject_AddRef( out_params );
    }
    if (out_params) IWbemClassObject_Release( out_params );
    return hr;
}

HRESULT service_stop_service( IWbemClassObject *obj, IWbemContext *context, IWbemClassObject *in, IWbemClassObject **out )
{
    VARIANT name, retval;
    IWbemClassObject *sig, *out_params = NULL;
    HRESULT hr;

    TRACE("%p, %p, %p, %p\n", obj, context, in, out);

    hr = IWbemClassObject_Get( obj, L"Name", 0, &name, NULL, NULL );
    if (hr != S_OK) return hr;

    hr = create_signature( WBEMPROX_NAMESPACE_CIMV2, L"Win32_Service", L"StopService", PARAM_OUT, &sig );
    if (hr != S_OK)
    {
        VariantClear( &name );
        return hr;
    }
    if (out)
    {
        hr = IWbemClassObject_SpawnInstance( sig, 0, &out_params );
        if (hr != S_OK)
        {
            VariantClear( &name );
            IWbemClassObject_Release( sig );
            return hr;
        }
    }
    hr = control_service( V_BSTR(&name), SERVICE_CONTROL_STOP, &retval );
    if (hr != S_OK) goto done;

    if (out_params)
        hr = IWbemClassObject_Put( out_params, L"ReturnValue", 0, &retval, CIM_UINT32 );

done:
    VariantClear( &name );
    IWbemClassObject_Release( sig );
    if (hr == S_OK && out)
    {
        *out = out_params;
        IWbemClassObject_AddRef( out_params );
    }
    if (out_params) IWbemClassObject_Release( out_params );
    return hr;
}
