/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Test list of the Windows Event Log API tests
 * COPYRIGHT:   Copyright 2026 Vojta Beil <vojtabeil@centrum.cz>
 */

#define STANDALONE
#include <apitest.h>

extern void func_EvtQuery(void);

const struct test winetest_testlist[] =
{
    { "EvtQuery", func_EvtQuery },
    { 0, 0 }
};
