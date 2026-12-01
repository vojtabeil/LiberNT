/*
 * PROJECT:     LiberNT WMI
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     Free-threaded marshaling for the in-process WMI objects
 * COPYRIGHT:   Copyright 2026 LiberNT contributors
 *
 * Windows reaches its WMI objects through proxies, or they are agile, so a client can
 * create them in one apartment and use them in another. LiberNT's WMI objects live in
 * process and no proxy/stub is registered for their interfaces, so marshaling one to
 * another apartment (what the .NET runtime does for an object created on its MTA helper
 * thread and used on an STA thread, e.g. System.Management) failed with E_NOINTERFACE.
 * The objects are thread-safe (ThreadingModel Both), so they hand out the free-threaded
 * marshaler, which passes the object pointer itself within the process.
 *
 * Include this in exactly one source file of a module; the other files call
 * wmi_query_marshal() through a prototype.
 */

#pragma once

struct wmi_marshal
{
    IMarshal IMarshal_iface;
    LONG refs;
    IUnknown *outer;
    IMarshal *ftm;
};

static inline struct wmi_marshal *wmi_marshal_from_IMarshal( IMarshal *iface )
{
    return CONTAINING_RECORD( iface, struct wmi_marshal, IMarshal_iface );
}

static HRESULT WINAPI wmi_marshal_QueryInterface( IMarshal *iface, REFIID riid, void **ppv )
{
    struct wmi_marshal *m = wmi_marshal_from_IMarshal( iface );
    return IUnknown_QueryInterface( m->outer, riid, ppv );
}

static ULONG WINAPI wmi_marshal_AddRef( IMarshal *iface )
{
    struct wmi_marshal *m = wmi_marshal_from_IMarshal( iface );
    return InterlockedIncrement( &m->refs );
}

static ULONG WINAPI wmi_marshal_Release( IMarshal *iface )
{
    struct wmi_marshal *m = wmi_marshal_from_IMarshal( iface );
    LONG refs = InterlockedDecrement( &m->refs );
    if (!refs)
    {
        IMarshal_Release( m->ftm );
        IUnknown_Release( m->outer );
        HeapFree( GetProcessHeap(), 0, m );
    }
    return refs;
}

static HRESULT WINAPI wmi_marshal_GetUnmarshalClass( IMarshal *iface, REFIID riid, void *pv, DWORD dest,
                                                     void *dest_ctx, DWORD flags, CLSID *clsid )
{
    struct wmi_marshal *m = wmi_marshal_from_IMarshal( iface );
    return IMarshal_GetUnmarshalClass( m->ftm, riid, pv, dest, dest_ctx, flags, clsid );
}

static HRESULT WINAPI wmi_marshal_GetMarshalSizeMax( IMarshal *iface, REFIID riid, void *pv, DWORD dest,
                                                     void *dest_ctx, DWORD flags, DWORD *size )
{
    struct wmi_marshal *m = wmi_marshal_from_IMarshal( iface );
    return IMarshal_GetMarshalSizeMax( m->ftm, riid, pv, dest, dest_ctx, flags, size );
}

static HRESULT WINAPI wmi_marshal_MarshalInterface( IMarshal *iface, IStream *stream, REFIID riid, void *pv,
                                                    DWORD dest, void *dest_ctx, DWORD flags )
{
    struct wmi_marshal *m = wmi_marshal_from_IMarshal( iface );
    return IMarshal_MarshalInterface( m->ftm, stream, riid, pv, dest, dest_ctx, flags );
}

static HRESULT WINAPI wmi_marshal_UnmarshalInterface( IMarshal *iface, IStream *stream, REFIID riid, void **ppv )
{
    struct wmi_marshal *m = wmi_marshal_from_IMarshal( iface );
    return IMarshal_UnmarshalInterface( m->ftm, stream, riid, ppv );
}

static HRESULT WINAPI wmi_marshal_ReleaseMarshalData( IMarshal *iface, IStream *stream )
{
    struct wmi_marshal *m = wmi_marshal_from_IMarshal( iface );
    return IMarshal_ReleaseMarshalData( m->ftm, stream );
}

static HRESULT WINAPI wmi_marshal_DisconnectObject( IMarshal *iface, DWORD reserved )
{
    struct wmi_marshal *m = wmi_marshal_from_IMarshal( iface );
    return IMarshal_DisconnectObject( m->ftm, reserved );
}

static const IMarshalVtbl wmi_marshal_vtbl =
{
    wmi_marshal_QueryInterface,
    wmi_marshal_AddRef,
    wmi_marshal_Release,
    wmi_marshal_GetUnmarshalClass,
    wmi_marshal_GetMarshalSizeMax,
    wmi_marshal_MarshalInterface,
    wmi_marshal_UnmarshalInterface,
    wmi_marshal_ReleaseMarshalData,
    wmi_marshal_DisconnectObject
};

/* Returns an IMarshal for 'outer' that marshals it free-threaded. */
HRESULT wmi_query_marshal( IUnknown *outer, void **ppv )
{
    struct wmi_marshal *m;
    IUnknown *unk;
    HRESULT hr;

    *ppv = NULL;
    if (!(m = HeapAlloc( GetProcessHeap(), 0, sizeof(*m) ))) return E_OUTOFMEMORY;
    if (FAILED(hr = CoCreateFreeThreadedMarshaler( NULL, &unk )))
    {
        HeapFree( GetProcessHeap(), 0, m );
        return hr;
    }
    hr = IUnknown_QueryInterface( unk, &IID_IMarshal, (void **)&m->ftm );
    IUnknown_Release( unk );
    if (FAILED(hr))
    {
        HeapFree( GetProcessHeap(), 0, m );
        return hr;
    }
    m->IMarshal_iface.lpVtbl = &wmi_marshal_vtbl;
    m->refs = 1;
    m->outer = outer;
    IUnknown_AddRef( outer );
    *ppv = &m->IMarshal_iface;
    return S_OK;
}
