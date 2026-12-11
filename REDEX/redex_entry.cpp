// ---------------------------------------------------------------------------
//  redex_entry.cpp
//
//  Startup hook for the RedEx bytecode loader.
//
//  This file exists *only* to host the constructor that kicks off redex_load().
//  It MUST be the last object on the link line: .init_array entries are emitted
//  in link order, so being last makes this the final constructor to run, which
//  guarantees that Luau's own FValue / FInt / FFlag dynamic initializers have
//  already executed before redex_load() calls Luau::compile().
//
//  If this hook is instead linked before the Luau static libraries (as the
//  loader object once was), redex_load() runs on a half-initialised Luau
//  runtime and every valid script is rejected with a bogus
//
//      :12: Expected <eof>, got 'local'
//
//  (see the note at the end of bytecode_loader_v2.cpp).  Keeping the hook in a
//  separate, last-linked object is what prevents that.
// ---------------------------------------------------------------------------

extern "C" void redex_load(void);

// Keep this a *static* function.  GCC does not emit an .init_array entry for a
// non-static `extern "C"` function carrying the constructor attribute, so an
// `extern "C" __attribute__((constructor))` hook is silently never invoked.
// The earlier code got away with it only because bytecode_loader_v2.cpp pulled
// the hook into its own translation-unit static-initialisation function, which
// then ran *before* the Luau initialisers -- the very ordering bug this file
// exists to fix.  The startup entry point the injector resolves is redex_load()
// itself (dlsym), so this helper needs no external linkage.
__attribute__((constructor)) static void redex_entry_ctor(void)
{
    redex_load();
}
