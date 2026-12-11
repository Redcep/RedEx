// ---------------------------------------------------------------------------
//  exbeta.h
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  The portable half of exbeta's custom function library: hashing, base64,
//  ECMAScript regex, the frame-rate cap and random bytes.
// ---------------------------------------------------------------------------
#pragma once

#include "common.h"

// ---------------------------------------------------------------------------
//  §20  exbeta-derived native commands.
//
//  These ride the same channel as the file API (§18): the command name and
//  its argument travel in the chunk name, the payload travels in argument 1.
//  Every answer is a single string with a one-byte status prefix:
//
//      '0'  ok, the rest is the payload
//      '1'  error, the rest is the message
//      '2'  no match (regex only)
//
//  so the Lua side can decode every answer with one tiny helper.
//
//  Returns the number of Lua results pushed (1), or -1 when the command is
//  not one of ours (the caller then falls through to its own dispatcher).
// ---------------------------------------------------------------------------
int redex_exbeta_rpc(lua_State *L, const std::string &cmd,
                     const std::string &arg, const char *src, size_t srclen,
                     redex_pushnil_t pushnil, redex_vmload_t vmload);

// The pure computation layer, exposed for the unit test harness.
// std::string out holds "<hex digest>" / "<base64>" / ...
bool redex_exbeta_hash(const std::string &algo, const uint8_t *data,
                       size_t len, std::string &out);
bool redex_exbeta_hmac(const std::string &algo, const uint8_t *key,
                       size_t keylen, const uint8_t *data, size_t len,
                       std::string &out);
bool redex_exbeta_base64_encode(const uint8_t *data, size_t len,
                                std::string &out);
bool redex_exbeta_base64_decode(const char *in, size_t len, std::string &out);
bool redex_exbeta_random_bytes(size_t n, std::string &out);

// AES-256 in CBC mode with PKCS#7 padding (FIPS-197 / NIST SP 800-38A).
bool redex_exbeta_aes_encrypt(const uint8_t *key, size_t keylen,
                               const uint8_t *iv, size_t ivlen,
                               const uint8_t *data, size_t len,
                               std::string &out);
bool redex_exbeta_aes_decrypt(const uint8_t *key, size_t keylen,
                               const uint8_t *iv, size_t ivlen,
                               const uint8_t *data, size_t len,
                               std::string &out);
