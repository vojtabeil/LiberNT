/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Test that a handler cannot turn an exception dispatch into an unwind
 * COPYRIGHT:   Copyright 2026 Vojta Beil <vojtabeil@centrum.cz>
 */

#include "precomp.h"

#include <pseh/pseh2.h>

static ULONG InnerFilterRuns;
static ULONG OuterFilterRuns;
static ULONG OuterFlags;
static ULONG NewFlags;

/* What the CLR does on a rethrow: it copies the record of the exception it
   caught, whose flags say "unwinding" by then, over the new record. */
static
LONG
InnerFilter(
    _In_ PEXCEPTION_POINTERS ExceptionPointers)
{
    InnerFilterRuns++;
    ExceptionPointers->ExceptionRecord->ExceptionFlags = NewFlags;
    return EXCEPTION_CONTINUE_SEARCH;
}

static
LONG
OuterFilter(
    _In_ PEXCEPTION_POINTERS ExceptionPointers)
{
    OuterFilterRuns++;
    OuterFlags = ExceptionPointers->ExceptionRecord->ExceptionFlags;
    return EXCEPTION_EXECUTE_HANDLER;
}

static
DECLSPEC_NOINLINE
VOID
RaiseWithInnerFilter(VOID)
{
    _SEH2_TRY
    {
        RaiseException(0xE0000001, 0, 0, NULL);
    }
    _SEH2_EXCEPT(InnerFilter(_SEH2_GetExceptionInformation()))
    {
        ok(FALSE, "Inner handler ran\n");
    }
    _SEH2_END;
}

static
VOID
TestFlags(
    _In_ ULONG Flags)
{
    BOOLEAN Caught = FALSE;

    InnerFilterRuns = 0;
    OuterFilterRuns = 0;
    OuterFlags = 0xFFFFFFFF;
    NewFlags = Flags;

    _SEH2_TRY
    {
        RaiseWithInnerFilter();
    }
    _SEH2_EXCEPT(OuterFilter(_SEH2_GetExceptionInformation()))
    {
        Caught = TRUE;
    }
    _SEH2_END;

    ok(InnerFilterRuns == 1, "Flags 0x%lx: inner filter ran %lu times\n", Flags, InnerFilterRuns);
    ok(OuterFilterRuns == 1, "Flags 0x%lx: outer filter ran %lu times\n", Flags, OuterFilterRuns);
    ok(Caught, "Flags 0x%lx: outer handler did not run\n", Flags);
    ok((OuterFlags & (EXCEPTION_UNWIND | EXCEPTION_NESTED_CALL)) == 0,
       "Flags 0x%lx: outer filter saw flags 0x%lx\n", Flags, OuterFlags);
}

START_TEST(DispatchFlags)
{
#ifndef _M_AMD64
    /* Windows dispatches with the record's own flags on the other architectures */
    skip("amd64 only\n");
    return;
#endif
    TestFlags(EXCEPTION_UNWINDING);
    TestFlags(EXCEPTION_UNWINDING | EXCEPTION_TARGET_UNWIND);
    TestFlags(EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND);
    TestFlags(EXCEPTION_NESTED_CALL);
}
