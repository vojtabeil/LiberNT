/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Test queries and rendering of classic event log records through wevtapi
 * COPYRIGHT:   Copyright 2026 Vojta Beil <vojtabeil@centrum.cz>
 */

#include <apitest.h>
#include <windef.h>
#include <winbase.h>
#include <winevt.h>

#define TEST_SOURCE L"LiberNTWevtTest"
#define TEST_EVENT_ID 1234

static PEVT_VARIANT
Render(EVT_HANDLE Context, EVT_HANDLE Event, DWORD Flags, DWORD *Count)
{
    DWORD Used = 0, Error;
    PEVT_VARIANT Buffer;
    BOOL Ret;

    *Count = 0;
    SetLastError(0xdeadbeef);
    Ret = EvtRender(Context, Event, Flags, 0, NULL, &Used, Count);
    Error = GetLastError();
    ok(!Ret, "EvtRender with no buffer succeeded\n");
    ok(Error == ERROR_INSUFFICIENT_BUFFER, "EvtRender error %lu\n", Error);
    if (!Used || !(Buffer = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, Used)))
        return NULL;
    Ret = EvtRender(Context, Event, Flags, Used, Buffer, &Used, Count);
    ok(Ret, "EvtRender failed: %lu\n", GetLastError());
    if (!Ret)
    {
        HeapFree(GetProcessHeap(), 0, Buffer);
        return NULL;
    }
    return Buffer;
}

static void
TestErrors(void)
{
    EVT_HANDLE Handle;

    SetLastError(0xdeadbeef);
    Handle = EvtOpenChannelConfig(NULL, L"NoSuchLogXyz", 0);
    ok(Handle == NULL, "EvtOpenChannelConfig returned %p\n", Handle);
    ok_err(ERROR_EVT_CHANNEL_NOT_FOUND);

    SetLastError(0xdeadbeef);
    Handle = EvtQuery(NULL, L"NoSuchLogXyz", L"*", EvtQueryChannelPath);
    ok(Handle == NULL, "EvtQuery returned %p\n", Handle);
    ok_err(ERROR_EVT_CHANNEL_NOT_FOUND);

    SetLastError(0xdeadbeef);
    Handle = EvtQuery(NULL, L"Application", L"*[foo(", EvtQueryChannelPath);
    ok(Handle == NULL, "EvtQuery returned %p\n", Handle);
    ok_err(ERROR_EVT_INVALID_QUERY);

    SetLastError(0xdeadbeef);
    Handle = EvtOpenPublisherMetadata(NULL, L"NoSuchPublisherXyz", NULL, 0, 0);
    ok(Handle == NULL, "EvtOpenPublisherMetadata returned %p\n", Handle);
    ok_err(ERROR_FILE_NOT_FOUND);
}

static void
TestChannels(void)
{
    EVT_HANDLE Enum, Config;
    EVT_VARIANT Value[4];
    WCHAR Name[512];
    DWORD Used = 0;
    BOOL Ret, Found = FALSE;

    Enum = EvtOpenChannelEnum(NULL, 0);
    ok(Enum != NULL, "EvtOpenChannelEnum failed: %lu\n", GetLastError());
    if (Enum)
    {
        SetLastError(0xdeadbeef);
        Ret = EvtNextChannelPath(Enum, 0, NULL, &Used);
        ok(!Ret, "EvtNextChannelPath with no buffer succeeded\n");
        ok_err(ERROR_INSUFFICIENT_BUFFER);
        ok(Used > 1, "Used %lu\n", Used);
        while (EvtNextChannelPath(Enum, _countof(Name), Name, &Used))
        {
            if (!_wcsicmp(Name, L"Application"))
                Found = TRUE;
        }
        ok_err(ERROR_NO_MORE_ITEMS);
        ok(Found, "Application is not enumerated\n");
        ok(EvtClose(Enum), "EvtClose failed: %lu\n", GetLastError());
    }

    Config = EvtOpenChannelConfig(NULL, L"application", 0);
    ok(Config != NULL, "EvtOpenChannelConfig failed: %lu\n", GetLastError());
    if (!Config)
        return;

    SetLastError(0xdeadbeef);
    Used = 0;
    Ret = EvtGetChannelConfigProperty(Config, EvtChannelConfigType, 0, 0, NULL, &Used);
    ok(!Ret, "EvtGetChannelConfigProperty with no buffer succeeded\n");
    ok_err(ERROR_INSUFFICIENT_BUFFER);
    ok(Used == sizeof(EVT_VARIANT), "Used %lu\n", Used);

    Ret = EvtGetChannelConfigProperty(Config, EvtChannelConfigType, 0, sizeof(Value), Value, &Used);
    ok(Ret, "EvtGetChannelConfigProperty failed: %lu\n", GetLastError());
    ok(Value[0].Type == EvtVarTypeUInt32, "Type %lu\n", Value[0].Type);
    ok(Value[0].UInt32Val == EvtChannelTypeAdmin, "Channel type %u\n", Value[0].UInt32Val);

    Ret = EvtGetChannelConfigProperty(Config, EvtChannelConfigEnabled, 0, sizeof(Value), Value, &Used);
    ok(Ret, "EvtGetChannelConfigProperty failed: %lu\n", GetLastError());
    ok(Value[0].Type == EvtVarTypeBoolean && Value[0].BooleanVal, "Enabled type %lu value %d\n", Value[0].Type,
       Value[0].BooleanVal);

    Ret = EvtGetChannelConfigProperty(Config, EvtChannelConfigClassicEventlog, 0, sizeof(Value), Value, &Used);
    ok(Ret, "EvtGetChannelConfigProperty failed: %lu\n", GetLastError());
    ok(Value[0].Type == EvtVarTypeBoolean && Value[0].BooleanVal, "ClassicEventlog type %lu value %d\n",
       Value[0].Type, Value[0].BooleanVal);

    ok(EvtClose(Config), "EvtClose failed: %lu\n", GetLastError());
}

static void
CheckEvent(EVT_HANDLE Event)
{
    static const WCHAR XmlStart[] = L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                                    L"<System><Provider Name='" TEST_SOURCE L"'/>"
                                    L"<EventID Qualifiers='0'>1234</EventID>";
    EVT_HANDLE System, User;
    PEVT_VARIANT Values;
    EVT_VARIANT Info[8];
    DWORD Count, Used;
    PWSTR Xml;

    System = EvtCreateRenderContext(0, NULL, EvtRenderContextSystem);
    ok(System != NULL, "EvtCreateRenderContext failed: %lu\n", GetLastError());
    Values = Render(System, Event, EvtRenderEventValues, &Count);
    ok(Count == EvtSystemPropertyIdEND, "%lu system values\n", Count);
    if (Values && Count == EvtSystemPropertyIdEND)
    {
        ok(Values[EvtSystemProviderName].Type == EvtVarTypeString &&
           !wcscmp(Values[EvtSystemProviderName].StringVal, TEST_SOURCE), "ProviderName type %lu\n",
           Values[EvtSystemProviderName].Type);
        ok(Values[EvtSystemEventID].Type == EvtVarTypeUInt16 && Values[EvtSystemEventID].UInt16Val == TEST_EVENT_ID,
           "EventID type %lu value %u\n", Values[EvtSystemEventID].Type, Values[EvtSystemEventID].UInt16Val);
        ok(Values[EvtSystemQualifiers].Type == EvtVarTypeUInt16 && Values[EvtSystemQualifiers].UInt16Val == 0,
           "Qualifiers type %lu value %u\n", Values[EvtSystemQualifiers].Type, Values[EvtSystemQualifiers].UInt16Val);
        ok(Values[EvtSystemLevel].Type == EvtVarTypeByte && Values[EvtSystemLevel].ByteVal == 3,
           "Level type %lu value %u\n", Values[EvtSystemLevel].Type, Values[EvtSystemLevel].ByteVal);
        ok(Values[EvtSystemTask].Type == EvtVarTypeUInt16 && Values[EvtSystemTask].UInt16Val == 3,
           "Task type %lu value %u\n", Values[EvtSystemTask].Type, Values[EvtSystemTask].UInt16Val);
        ok(Values[EvtSystemKeywords].Type == EvtVarTypeHexInt64 &&
           Values[EvtSystemKeywords].UInt64Val == 0x80000000000000ULL, "Keywords type %lu value %I64x\n",
           Values[EvtSystemKeywords].Type, Values[EvtSystemKeywords].UInt64Val);
        ok(Values[EvtSystemTimeCreated].Type == EvtVarTypeFileTime && Values[EvtSystemTimeCreated].FileTimeVal != 0,
           "TimeCreated type %lu\n", Values[EvtSystemTimeCreated].Type);
        ok(Values[EvtSystemEventRecordId].Type == EvtVarTypeUInt64 && Values[EvtSystemEventRecordId].UInt64Val != 0,
           "EventRecordId type %lu\n", Values[EvtSystemEventRecordId].Type);
        ok(Values[EvtSystemChannel].Type == EvtVarTypeString &&
           !wcscmp(Values[EvtSystemChannel].StringVal, L"Application"), "Channel type %lu\n",
           Values[EvtSystemChannel].Type);
        ok(Values[EvtSystemComputer].Type == EvtVarTypeString, "Computer type %lu\n", Values[EvtSystemComputer].Type);
    }
    if (Values)
        HeapFree(GetProcessHeap(), 0, Values);
    if (System)
        EvtClose(System);

    User = EvtCreateRenderContext(0, NULL, EvtRenderContextUser);
    ok(User != NULL, "EvtCreateRenderContext failed: %lu\n", GetLastError());
    Values = Render(User, Event, EvtRenderEventValues, &Count);
    ok(Count == 3, "%lu user values\n", Count);
    if (Values && Count == 3)
    {
        ok(Values[0].Type == EvtVarTypeString && !wcscmp(Values[0].StringVal, L"first"), "value 0 type %lu\n",
           Values[0].Type);
        ok(Values[1].Type == EvtVarTypeString && !wcscmp(Values[1].StringVal, L"second"), "value 1 type %lu\n",
           Values[1].Type);
        ok(Values[2].Type == EvtVarTypeBinary && Values[2].Count == 3 && !memcmp(Values[2].BinaryVal, "\x01\x02\x03", 3),
           "value 2 type %lu count %lu\n", Values[2].Type, Values[2].Count);
    }
    if (Values)
        HeapFree(GetProcessHeap(), 0, Values);
    if (User)
        EvtClose(User);

    Xml = (PWSTR)Render(NULL, Event, EvtRenderEventXml, &Count);
    ok(Xml && !wcsncmp(Xml, XmlStart, wcslen(XmlStart)), "XML %ls\n", Xml ? Xml : L"(null)");
    if (Xml)
        HeapFree(GetProcessHeap(), 0, Xml);

    ok(EvtGetEventInfo(Event, EvtEventPath, sizeof(Info), Info, &Used), "EvtGetEventInfo failed: %lu\n", GetLastError());
    ok(Info[0].Type == EvtVarTypeString && !wcscmp(Info[0].StringVal, L"Application"), "EvtEventPath type %lu\n",
       Info[0].Type);
}

static EVT_HANDLE
NextEvent(EVT_HANDLE Query)
{
    EVT_HANDLE Event = NULL;
    DWORD Returned = 0;

    ok(EvtNext(Query, 1, &Event, INFINITE, 0, &Returned), "EvtNext failed: %lu\n", GetLastError());
    ok(Returned == 1, "EvtNext returned %lu events\n", Returned);
    return Returned ? Event : NULL;
}

START_TEST(EvtQuery)
{
    static const BYTE Data[] = { 1, 2, 3 };
    LPCWSTR Strings[] = { L"first", L"second" };
    EVT_HANDLE Query, Event;
    DWORD Returned;
    HANDLE Source;
    BOOL Ret;

    TestErrors();
    TestChannels();

    Source = RegisterEventSourceW(NULL, TEST_SOURCE);
    ok(Source != NULL, "RegisterEventSource failed: %lu\n", GetLastError());
    if (!Source)
        return;
    ok(ReportEventW(Source, EVENTLOG_WARNING_TYPE, 3, TEST_EVENT_ID, NULL, 2, sizeof(Data), Strings, (PVOID)Data),
       "ReportEvent failed: %lu\n", GetLastError());
    DeregisterEventSource(Source);

    Query = EvtQuery(NULL, L"Application",
                     L"*[System[Provider[@Name='" TEST_SOURCE L"'] and (EventID=1234)]]",
                     EvtQueryChannelPath | EvtQueryReverseDirection);
    ok(Query != NULL, "EvtQuery failed: %lu\n", GetLastError());
    if (Query)
    {
        if ((Event = NextEvent(Query)))
        {
            CheckEvent(Event);
            ok(EvtClose(Event), "EvtClose failed: %lu\n", GetLastError());
        }
        EvtClose(Query);
    }

    Query = EvtQuery(NULL, NULL,
                     L"<QueryList><Query Id='0' Path='Application'><Select Path='Application'>"
                     L"*[(System/EventID=1234) and System/Provider/@Name='" TEST_SOURCE L"']"
                     L"</Select></Query></QueryList>",
                     EvtQueryChannelPath | EvtQueryReverseDirection);
    ok(Query != NULL, "EvtQuery with a structured query failed: %lu\n", GetLastError());
    if (Query)
    {
        if ((Event = NextEvent(Query)))
        {
            CheckEvent(Event);
            EvtClose(Event);
        }
        EvtClose(Query);
    }

    Query = EvtQuery(NULL, L"Application", L"*[System/EventID=99999]", EvtQueryChannelPath);
    ok(Query != NULL, "EvtQuery failed: %lu\n", GetLastError());
    if (Query)
    {
        SetLastError(0xdeadbeef);
        Returned = 0xdeadbeef;
        Ret = EvtNext(Query, 1, &Event, INFINITE, 0, &Returned);
        ok(!Ret, "EvtNext succeeded\n");
        ok_err(ERROR_NO_MORE_ITEMS);
        ok(Returned == 0, "EvtNext returned %lu events\n", Returned);
        EvtClose(Query);
    }
}
