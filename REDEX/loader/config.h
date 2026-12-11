// ---------------------------------------------------------------------------
//  config.h
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  Runtime configuration (target state, run mode) and the
//  numeric-locale guard the Luau lexer needs.
// ---------------------------------------------------------------------------

#pragma once

#include "common.h"

uint64_t selected_l_cfg();
bool     run_requested();

// Luau's lexer turns numeric literals into doubles with the C library's
// strtod(), which obeys the *current* LC_NUMERIC locale.  In a locale whose
// decimal separator is ',' (tr_TR.UTF-8, de_DE, ...) every "3.5" literal fails
// to convert and the whole script is rejected with a confusing
// ":N: Malformed number" -- or, in the wild, no script at all.  Force the
// numeric locale to "C" for the duration of a compile and restore it after.
struct RedexNumericLocaleGuard
{
    std::string saved;
    bool changed = false;

    RedexNumericLocaleGuard()
    {
        const char *cur = setlocale(LC_NUMERIC, nullptr);
        if (cur && strcmp(cur, "C") != 0 && strcmp(cur, "POSIX") != 0)
        {
            saved = cur;
            setlocale(LC_NUMERIC, "C");
            changed = true;
        }
    }

    ~RedexNumericLocaleGuard()
    {
        if (changed)
            setlocale(LC_NUMERIC, saved.c_str());
    }
};
