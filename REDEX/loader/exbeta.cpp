// ---------------------------------------------------------------------------
//  exbeta.cpp
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  The portable half of exbeta's custom function library.
//
//  exbeta (the Windows executor this project takes its cues from) implements
//  its crypto with the Windows CryptoAPI, which does not exist on Linux.
//  Everything that CryptoAPI was used for is re-implemented here from the
//  published specifications, so the same functions are available in RedEx:
//
//      md5  sha1  sha224  sha256  sha384  sha512
//      sha3-224  sha3-256  sha3-384  sha3-512
//      hmac (any of the block-64/128 digests)
//      base64 encode / decode
//      AES-256-CBC encrypt / decrypt
//      ECMAScript regex (std::regex, exactly what exbeta used)
//      random bytes
//      the frame-rate cap
//
//  The Windows-only parts of exbeta (the CryptoAPI key container,
//  GetCurrentHwProfile, the drawing/GUI libraries, the Reflection/Raknet/
//  Actor bridges) are deliberately not ported: they need either Windows or
//  engine internals that RedEx cannot reach safely.
// ---------------------------------------------------------------------------

#include "exbeta.h"
#include "fileio.h"
#include "log.h"
#include "maps.h"

#include <mutex>
#include <random>
#include <regex>

// ---------------------------------------------------------------------------
//  Small helpers.
// ---------------------------------------------------------------------------
static inline uint32_t rotl32(uint32_t x, int c)
{
    return (x << c) | (x >> (32 - c));
}

static inline uint32_t rotr32(uint32_t x, int n)
{
    return (x >> n) | (x << (32 - n));
}

static inline uint64_t rotr64(uint64_t x, int n)
{
    return (x >> n) | (x << (64 - n));
}

static std::string to_hex(const uint8_t *d, size_t n)
{
    static const char hx[] = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; i++) {
        out.push_back(hx[d[i] >> 4]);
        out.push_back(hx[d[i] & 0xF]);
    }
    return out;
}

// Lowercase and drop the separators, so "SHA-256", "sha_256" and "sha256"
// all name the same algorithm.
static std::string normalize_alg(const std::string &in)
{
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '-' || c == '_' || c == ' ') continue;
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
        out.push_back((char)c);
    }
    return out;
}

// ---------------------------------------------------------------------------
//  MD5 (RFC 1321).
// ---------------------------------------------------------------------------
static void md5_digest(const uint8_t *msg, size_t len, uint8_t out[16])
{
    static const uint32_t K[64] = {
        0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu, 0xf57c0fafu,
        0x4787c62au, 0xa8304613u, 0xfd469501u, 0x698098d8u, 0x8b44f7afu,
        0xffff5bb1u, 0x895cd7beu, 0x6b901122u, 0xfd987193u, 0xa679438eu,
        0x49b40821u, 0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau,
        0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u, 0x21e1cde6u,
        0xc33707d6u, 0xf4d50d87u, 0x455a14edu, 0xa9e3e905u, 0xfcefa3f8u,
        0x676f02d9u, 0x8d2a4c8au, 0xfffa3942u, 0x8771f681u, 0x6d9d6122u,
        0xfde5380cu, 0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
        0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u, 0xd9d4d039u,
        0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u, 0xf4292244u, 0x432aff97u,
        0xab9423a7u, 0xfc93a039u, 0x655b59c3u, 0x8f0ccc92u, 0xffeff47du,
        0x85845dd1u, 0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
        0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u};
    static const int S[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
                              7, 12, 17, 22, 5, 9,  14, 20, 5, 9,  14, 20,
                              5, 9,  14, 20, 5, 9,  14, 20, 4, 11, 16, 23,
                              4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                              6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
                              6, 10, 15, 21};

    uint32_t h[4] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u};

    const size_t rem = len % 64;
    const size_t padlen = (rem < 56) ? (56 - rem) : (120 - rem);
    const size_t total = len + padlen + 8;
    std::vector<uint8_t> m(total, 0);
    if (len) memcpy(m.data(), msg, len);
    m[len] = 0x80;
    const uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) m[total - 8 + i] = (uint8_t)(bits >> (8 * i));

    for (size_t off = 0; off < total; off += 64) {
        uint32_t M[16];
        for (int i = 0; i < 16; i++) {
            M[i] = (uint32_t)m[off + i * 4] |
                   ((uint32_t)m[off + i * 4 + 1] << 8) |
                   ((uint32_t)m[off + i * 4 + 2] << 16) |
                   ((uint32_t)m[off + i * 4 + 3] << 24);
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        for (int i = 0; i < 64; i++) {
            uint32_t f;
            int g;
            if (i < 16) {
                f = (b & c) | (~b & d);
                g = i;
            } else if (i < 32) {
                f = (d & b) | (~d & c);
                g = (5 * i + 1) & 15;
            } else if (i < 48) {
                f = b ^ c ^ d;
                g = (3 * i + 5) & 15;
            } else {
                f = c ^ (b | ~d);
                g = (7 * i) & 15;
            }
            const uint32_t tmp = d;
            d = c;
            c = b;
            b = b + rotl32(a + f + K[i] + M[g], S[i]);
            a = tmp;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
    }
    for (int i = 0; i < 4; i++) {
        out[i * 4 + 0] = (uint8_t)(h[i]);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 3] = (uint8_t)(h[i] >> 24);
    }
}

// ---------------------------------------------------------------------------
//  SHA-1 (FIPS 180-4).
// ---------------------------------------------------------------------------
static void sha1_digest(const uint8_t *msg, size_t len, uint8_t out[20])
{
    uint32_t h[5] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u,
                     0xc3d2e1f0u};

    const size_t rem = len % 64;
    const size_t padlen = (rem < 56) ? (56 - rem) : (120 - rem);
    const size_t total = len + padlen + 8;
    std::vector<uint8_t> m(total, 0);
    if (len) memcpy(m.data(), msg, len);
    m[len] = 0x80;
    const uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) m[total - 1 - i] = (uint8_t)(bits >> (8 * i));

    for (size_t off = 0; off < total; off += 64) {
        uint32_t w[80];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)m[off + i * 4] << 24) |
                   ((uint32_t)m[off + i * 4 + 1] << 16) |
                   ((uint32_t)m[off + i * 4 + 2] << 8) |
                   (uint32_t)m[off + i * 4 + 3];
        }
        for (int i = 16; i < 80; i++)
            w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20) {
                f = (b & c) | (~b & d);
                k = 0x5a827999u;
            } else if (i < 40) {
                f = b ^ c ^ d;
                k = 0x6ed9eba1u;
            } else if (i < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8f1bbcdcu;
            } else {
                f = b ^ c ^ d;
                k = 0xca62c1d6u;
            }
            const uint32_t t = rotl32(a, 5) + f + e + k + w[i];
            e = d;
            d = c;
            c = rotl32(b, 30);
            b = a;
            a = t;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
    }
    for (int i = 0; i < 5; i++) {
        out[i * 4 + 0] = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(h[i]);
    }
}

// ---------------------------------------------------------------------------
//  SHA-224 / SHA-256 (FIPS 180-4).
// ---------------------------------------------------------------------------
static void sha256_digest(const uint8_t *msg, size_t len, bool is224,
                          uint8_t *out)
{
    static const uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
        0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
        0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
        0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
        0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
        0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
        0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
        0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
        0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
        0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

    uint32_t h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                     0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    if (is224) {
        static const uint32_t iv[8] = {0xc1059ed8u, 0x367cd507u, 0x3070dd17u,
                                       0xf70e5939u, 0xffc00b31u, 0x68581511u,
                                       0x64f98fa7u, 0xbefa4fa4u};
        memcpy(h, iv, sizeof(h));
    }

    const size_t rem = len % 64;
    const size_t padlen = (rem < 56) ? (56 - rem) : (120 - rem);
    const size_t total = len + padlen + 8;
    std::vector<uint8_t> m(total, 0);
    if (len) memcpy(m.data(), msg, len);
    m[len] = 0x80;
    const uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) m[total - 1 - i] = (uint8_t)(bits >> (8 * i));

    for (size_t off = 0; off < total; off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)m[off + i * 4] << 24) |
                   ((uint32_t)m[off + i * 4 + 1] << 16) |
                   ((uint32_t)m[off + i * 4 + 2] << 8) |
                   (uint32_t)m[off + i * 4 + 3];
        }
        for (int i = 16; i < 64; i++) {
            const uint32_t s0 =
                rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 =
                rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = s1 + w[i - 7] + s0 + w[i - 16];
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; i++) {
            const uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const uint32_t Ch = (e & f) ^ (~e & g);
            const uint32_t t1 = hh + S1 + Ch + K[i] + w[i];
            const uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const uint32_t Maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = S0 + Maj;
            hh = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }
    const int words = is224 ? 7 : 8;
    for (int i = 0; i < words; i++) {
        out[i * 4 + 0] = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(h[i]);
    }
}

// ---------------------------------------------------------------------------
//  SHA-384 / SHA-512 (FIPS 180-4).
// ---------------------------------------------------------------------------
static void sha512_digest(const uint8_t *msg, size_t len, bool is384,
                          uint8_t *out)
{
    static const uint64_t K[80] = {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL,
        0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
        0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL,
        0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
        0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
        0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL, 0x2de92c6f592b0275ULL,
        0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL,
        0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
        0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL,
        0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
        0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL,
        0x92722c851482353bULL, 0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
        0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
        0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL,
        0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
        0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL,
        0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL,
        0xc67178f2e372532bULL, 0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
        0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL,
        0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
        0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
        0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
        0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL};

    uint64_t h[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
                     0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
                     0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
                     0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};
    if (is384) {
        static const uint64_t iv[8] = {
            0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL,
            0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
            0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
            0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL};
        memcpy(h, iv, sizeof(h));
    }

    const size_t rem = len % 128;
    const size_t padlen = (rem < 112) ? (112 - rem) : (240 - rem);
    const size_t total = len + padlen + 16;
    std::vector<uint8_t> m(total, 0);
    if (len) memcpy(m.data(), msg, len);
    m[len] = 0x80;
    const uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) m[total - 1 - i] = (uint8_t)(bits >> (8 * i));

    for (size_t off = 0; off < total; off += 128) {
        uint64_t w[80];
        for (int i = 0; i < 16; i++) {
            uint64_t v = 0;
            for (int j = 0; j < 8; j++) v = (v << 8) | m[off + i * 8 + j];
            w[i] = v;
        }
        for (int i = 16; i < 80; i++) {
            const uint64_t s0 =
                rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
            const uint64_t s1 =
                rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
            w[i] = s1 + w[i - 7] + s0 + w[i - 16];
        }
        uint64_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint64_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 80; i++) {
            const uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
            const uint64_t Ch = (e & f) ^ (~e & g);
            const uint64_t t1 = hh + S1 + Ch + K[i] + w[i];
            const uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
            const uint64_t Maj = (a & b) ^ (a & c) ^ (b & c);
            const uint64_t t2 = S0 + Maj;
            hh = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }
    const int words = is384 ? 6 : 8;
    for (int i = 0; i < words; i++) {
        for (int j = 0; j < 8; j++)
            out[i * 8 + j] = (uint8_t)(h[i] >> (56 - j * 8));
    }
}

// ---------------------------------------------------------------------------
//  SHA-3 / Keccak (FIPS 202).
//
//  Ported verbatim from exbeta's sha3_impl namespace (Crypt.hpp): the same
//  round constants, the same rho/pi schedule and the same 0x06 domain
//  separator, so the digests match exbeta's byte for byte.
// ---------------------------------------------------------------------------
namespace sha3_impl {

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

static inline uint64_t rol64(uint64_t x, int n)
{
    return (x << n) | (x >> (64 - n));
}

static void keccakf(uint64_t s[25])
{
    static const int pi[24] = {10, 7,  11, 17, 18, 3,  5,  16, 8,  21,
                               24, 4,  15, 23, 19, 13, 12, 2,  20, 14,
                               22, 9,  6,  1};
    static const int ro[24] = {1,  3,  6,  10, 15, 21, 28, 36, 45, 55,
                               2,  14, 27, 41, 56, 8,  25, 43, 62, 18,
                               39, 61, 20, 44};
    for (int r = 0; r < 24; r++) {
        uint64_t bc[5], t, tmp;
        for (int i = 0; i < 5; i++)
            bc[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
        for (int i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ rol64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) s[j + i] ^= t;
        }
        t = s[1];
        for (int i = 0; i < 24; i++) {
            tmp = s[pi[i]];
            s[pi[i]] = rol64(t, ro[i]);
            t = tmp;
        }
        for (int j = 0; j < 25; j += 5) {
            const uint64_t t0 = s[j], t1 = s[j + 1], t2 = s[j + 2],
                           t3 = s[j + 3], t4 = s[j + 4];
            s[j] = t0 ^ (~t1 & t2);
            s[j + 1] = t1 ^ (~t2 & t3);
            s[j + 2] = t2 ^ (~t3 & t4);
            s[j + 3] = t3 ^ (~t4 & t0);
            s[j + 4] = t4 ^ (~t0 & t1);
        }
        s[0] ^= RC[r];
    }
}

static void sha3(int bits, const uint8_t *data, size_t len, uint8_t *out)
{
    const size_t rate = (size_t)((1600 - bits * 2) / 8);
    uint64_t st[25] = {};
    uint8_t *sb = reinterpret_cast<uint8_t *>(st);
    size_t off = 0;
    while (off < len) {
        const size_t blk = (len - off < rate) ? (len - off) : rate;
        for (size_t i = 0; i < blk; i++) sb[i] ^= data[off + i];
        off += blk;
        if (blk == rate) keccakf(st);
    }
    sb[off % rate] ^= 0x06;
    sb[rate - 1] ^= 0x80;
    keccakf(st);
    const size_t outb = (size_t)(bits / 8);
    memcpy(out, sb, outb);
}

}  // namespace sha3_impl

// ---------------------------------------------------------------------------
//  Algorithm table.
// ---------------------------------------------------------------------------
enum {
    ALG_MD5 = 0,
    ALG_SHA1,
    ALG_SHA224,
    ALG_SHA256,
    ALG_SHA384,
    ALG_SHA512,
    ALG_SHA3_224,
    ALG_SHA3_256,
    ALG_SHA3_384,
    ALG_SHA3_512
};

struct AlgDef {
    const char *name;
    int kind;
    int outlen;   // digest length in bytes
    int block;    // HMAC block size in bytes
};

static const AlgDef g_algs[] = {
    {"md5",      ALG_MD5,      16, 64},
    {"sha1",     ALG_SHA1,     20, 64},
    {"sha224",   ALG_SHA224,   28, 64},
    {"sha256",   ALG_SHA256,   32, 64},
    {"sha384",   ALG_SHA384,   48, 128},
    {"sha512",   ALG_SHA512,   64, 128},
    {"sha3224",  ALG_SHA3_224, 28, 144},
    {"sha3256",  ALG_SHA3_256, 32, 136},
    {"sha3384",  ALG_SHA3_384, 48, 104},
    {"sha3512",  ALG_SHA3_512, 64, 72},
};

static const AlgDef *find_alg(const std::string &name)
{
    const std::string n = normalize_alg(name);
    for (size_t i = 0; i < sizeof(g_algs) / sizeof(g_algs[0]); i++)
        if (n == g_algs[i].name) return &g_algs[i];
    return nullptr;
}

static bool digest_bytes(int kind, const uint8_t *data, size_t len,
                         uint8_t *out)
{
    switch (kind) {
        case ALG_MD5:      md5_digest(data, len, out); return true;
        case ALG_SHA1:     sha1_digest(data, len, out); return true;
        case ALG_SHA224:   sha256_digest(data, len, true, out); return true;
        case ALG_SHA256:   sha256_digest(data, len, false, out); return true;
        case ALG_SHA384:   sha512_digest(data, len, true, out); return true;
        case ALG_SHA512:   sha512_digest(data, len, false, out); return true;
        case ALG_SHA3_224: sha3_impl::sha3(224, data, len, out); return true;
        case ALG_SHA3_256: sha3_impl::sha3(256, data, len, out); return true;
        case ALG_SHA3_384: sha3_impl::sha3(384, data, len, out); return true;
        case ALG_SHA3_512: sha3_impl::sha3(512, data, len, out); return true;
        default: return false;
    }
}

bool redex_exbeta_hash(const std::string &algo, const uint8_t *data,
                       size_t len, std::string &out)
{
    const AlgDef *a = find_alg(algo);
    if (!a) return false;
    std::vector<uint8_t> d((size_t)a->outlen, 0);
    if (!digest_bytes(a->kind, data, len, d.data())) return false;
    out = to_hex(d.data(), d.size());
    return true;
}

// ---------------------------------------------------------------------------
//  HMAC (RFC 2104) over any of the digests above.
// ---------------------------------------------------------------------------
static bool hmac_bytes(const AlgDef *a, const uint8_t *key, size_t keylen,
                       const uint8_t *data, size_t len, uint8_t *out)
{
    const size_t bs = (size_t)a->block;
    std::vector<uint8_t> k(bs, 0);
    if (keylen > bs) {
        // Keys longer than the block size are replaced by their digest.
        std::vector<uint8_t> h((size_t)a->outlen, 0);
        if (!digest_bytes(a->kind, key, keylen, h.data())) return false;
        memcpy(k.data(), h.data(), h.size());
    } else if (keylen) {
        memcpy(k.data(), key, keylen);
    }

    std::vector<uint8_t> ipad(bs), opad(bs);
    for (size_t i = 0; i < bs; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36);
        opad[i] = (uint8_t)(k[i] ^ 0x5c);
    }

    // inner = H(ipad || data)
    std::vector<uint8_t> inner(bs + len);
    memcpy(inner.data(), ipad.data(), bs);
    if (len) memcpy(inner.data() + bs, data, len);
    std::vector<uint8_t> ih((size_t)a->outlen, 0);
    if (!digest_bytes(a->kind, inner.data(), inner.size(), ih.data()))
        return false;

    // outer = H(opad || ih)
    std::vector<uint8_t> outer(bs + ih.size());
    memcpy(outer.data(), opad.data(), bs);
    memcpy(outer.data() + bs, ih.data(), ih.size());
    return digest_bytes(a->kind, outer.data(), outer.size(), out);
}

bool redex_exbeta_hmac(const std::string &algo, const uint8_t *key,
                       size_t keylen, const uint8_t *data, size_t len,
                       std::string &out)
{
    const AlgDef *a = find_alg(algo);
    if (!a) return false;
    std::vector<uint8_t> d((size_t)a->outlen, 0);
    if (!hmac_bytes(a, key, keylen, data, len, d.data())) return false;
    // exbeta returned the HMAC base64-encoded; keep that.
    return redex_exbeta_base64_encode(d.data(), d.size(), out);
}

// ---------------------------------------------------------------------------
//  Base64 (RFC 4648).
// ---------------------------------------------------------------------------
bool redex_exbeta_base64_encode(const uint8_t *data, size_t len,
                                std::string &out)
{
    static const char *alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    out.clear();
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t triple = 0;
        int n = 0;
        triple |= (uint32_t)data[i] << 16;
        n = 1;
        if (i + 1 < len) {
            triple |= (uint32_t)data[i + 1] << 8;
            n = 2;
        }
        if (i + 2 < len) {
            triple |= (uint32_t)data[i + 2];
            n = 3;
        }
        out.push_back(alphabet[(triple >> 18) & 0x3F]);
        out.push_back(alphabet[(triple >> 12) & 0x3F]);
        out.push_back(n >= 2 ? alphabet[(triple >> 6) & 0x3F] : '=');
        out.push_back(n >= 3 ? alphabet[triple & 0x3F] : '=');
    }
    return true;
}

static inline bool b64_char(uint8_t &out, char c)
{
    if (c >= 'A' && c <= 'Z') {
        out = (uint8_t)(c - 'A');
        return true;
    }
    if (c >= 'a' && c <= 'z') {
        out = (uint8_t)(c - 'a' + 26);
        return true;
    }
    if (c >= '0' && c <= '9') {
        out = (uint8_t)(c - '0' + 52);
        return true;
    }
    if (c == '+') {
        out = 62;
        return true;
    }
    if (c == '/') {
        out = 63;
        return true;
    }
    return false;
}

bool redex_exbeta_base64_decode(const char *in, size_t len, std::string &out)
{
    out.clear();
    if (!in) return true;

    // Whitespace is ignored (exbeta's own decoder rejected it, but MIME
    // style base64 with line breaks is common in the wild).
    std::string s;
    s.reserve(len);
    for (size_t i = 0; i < len; i++) {
        const char c = in[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        s.push_back(c);
    }
    if (s.empty()) return true;

    // Padding is optional: accept both "YQ==" and "YQ".
    size_t npad = 0;
    while (npad < 2 && s.size() > npad && s[s.size() - 1 - npad] == '=')
        npad++;
    s.resize(s.size() - npad);
    if (s.size() % 4 == 1) return false;

    out.reserve((s.size() / 4) * 3 + 2);
    for (size_t i = 0; i < s.size(); i += 4) {
        uint8_t v[4] = {0, 0, 0, 0};
        const size_t n = std::min<size_t>(4, s.size() - i);
        for (size_t k = 0; k < n; k++) {
            if (!b64_char(v[k], s[i + k])) return false;
        }
        const uint32_t triple = ((uint32_t)v[0] << 18) | ((uint32_t)v[1] << 12) |
                               ((uint32_t)v[2] << 6) | (uint32_t)v[3];
        out.push_back((char)((triple >> 16) & 0xFF));
        if (n >= 3) out.push_back((char)((triple >> 8) & 0xFF));
        if (n >= 4) out.push_back((char)(triple & 0xFF));
    }
    return true;
}

// ---------------------------------------------------------------------------
//  AES-256 in CBC mode (FIPS-197 / NIST SP 800-38A).
//
//  exbeta's crypt.encrypt()/crypt.decrypt() handed the data to the Windows
//  CryptoAPI: a 256-bit key, CBC mode and PKCS#7 padding.  The mode is
//  re-implemented here so the same two functions work on Linux.  The tables
//  are derived at run time from the field arithmetic instead of being typed
//  in, which removes a whole class of transcription bugs; the FIPS-197 and
//  SP 800-38A test vectors in the unit harness pin the result.
// ---------------------------------------------------------------------------
static uint8_t g_aes_sbox[256];
static uint8_t g_aes_inv_sbox[256];
static bool g_aes_tables_ready = false;

static inline uint8_t aes_rotl8(uint8_t x, int n)
{
    return (uint8_t)((x << n) | (x >> (8 - n)));
}

static inline uint8_t aes_xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00));
}

static void aes_build_tables()
{
    if (g_aes_tables_ready) return;
    // p walks the powers of 3, q the powers of 3^-1; the affine transform of
    // q is the S-box value of p.
    uint8_t p = 1, q = 1;
    do {
        p = (uint8_t)(p ^ (uint8_t)(p << 1) ^ ((p & 0x80) ? 0x1b : 0x00));
        q ^= (uint8_t)(q << 1);
        q ^= (uint8_t)(q << 2);
        q ^= (uint8_t)(q << 4);
        if (q & 0x80) q ^= 0x09;
        uint8_t x = (uint8_t)(q ^ aes_rotl8(q, 1) ^ aes_rotl8(q, 2) ^
                              aes_rotl8(q, 3) ^ aes_rotl8(q, 4) ^ 0x63);
        g_aes_sbox[p] = x;
        g_aes_inv_sbox[x] = p;
    } while (p != 1);
    g_aes_sbox[0] = 0x63;
    g_aes_inv_sbox[0x63] = 0;
    g_aes_tables_ready = true;
}

static inline uint8_t aes_gmul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    while (b) {
        if (b & 1) r ^= a;
        a = aes_xtime(a);
        b >>= 1;
    }
    return r;
}

// Round keys for AES-256: 15 round keys of 16 bytes.
static void aes256_expand(const uint8_t key[32], uint8_t rk[15][16])
{
    aes_build_tables();
    uint8_t w[60][4];
    memcpy(w, key, 32);
    uint8_t rcon = 1;
    for (int i = 8; i < 60; i++) {
        uint8_t t[4];
        memcpy(t, w[i - 1], 4);
        if ((i % 8) == 0) {
            uint8_t tmp = t[0];
            t[0] = t[1];
            t[1] = t[2];
            t[2] = t[3];
            t[3] = tmp;
            for (int j = 0; j < 4; j++) t[j] = g_aes_sbox[t[j]];
            t[0] ^= rcon;
            rcon = aes_xtime(rcon);
        } else if ((i % 8) == 4) {
            for (int j = 0; j < 4; j++) t[j] = g_aes_sbox[t[j]];
        }
        for (int j = 0; j < 4; j++) w[i][j] = (uint8_t)(w[i - 8][j] ^ t[j]);
    }
    for (int r = 0; r < 15; r++)
        for (int c = 0; c < 4; c++) memcpy(rk[r] + 4 * c, w[4 * r + c], 4);
}

static void aes256_encrypt_block(const uint8_t rk[15][16], const uint8_t in[16],
                                 uint8_t out[16])
{
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = (uint8_t)(in[i] ^ rk[0][i]);
    for (int round = 1; round <= 14; round++) {
        for (int i = 0; i < 16; i++) s[i] = g_aes_sbox[s[i]];
        // ShiftRows (the state is kept column-major: s[4 * c + r])
        uint8_t t = s[1];
        s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2];  s[2] = s[10]; s[10] = t;
        t = s[6];  s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
        if (round != 14) {
            for (int c = 0; c < 4; c++) {
                uint8_t *p = s + 4 * c;
                uint8_t a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
                p[0] = (uint8_t)(aes_gmul(a0, 2) ^ aes_gmul(a1, 3) ^ a2 ^ a3);
                p[1] = (uint8_t)(a0 ^ aes_gmul(a1, 2) ^ aes_gmul(a2, 3) ^ a3);
                p[2] = (uint8_t)(a0 ^ a1 ^ aes_gmul(a2, 2) ^ aes_gmul(a3, 3));
                p[3] = (uint8_t)(aes_gmul(a0, 3) ^ a1 ^ a2 ^ aes_gmul(a3, 2));
            }
        }
        for (int i = 0; i < 16; i++) s[i] ^= rk[round][i];
    }
    memcpy(out, s, 16);
}

static void aes256_decrypt_block(const uint8_t rk[15][16], const uint8_t in[16],
                                 uint8_t out[16])
{
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = (uint8_t)(in[i] ^ rk[14][i]);
    for (int round = 13; round >= 0; round--) {
        // InvShiftRows
        uint8_t t = s[13];
        s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
        t = s[2];  s[2] = s[10]; s[10] = t;
        t = s[6];  s[6] = s[14]; s[14] = t;
        t = s[3];  s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
        for (int i = 0; i < 16; i++) s[i] = g_aes_inv_sbox[s[i]];
        for (int i = 0; i < 16; i++) s[i] ^= rk[round][i];
        if (round != 0) {
            for (int c = 0; c < 4; c++) {
                uint8_t *p = s + 4 * c;
                uint8_t a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
                p[0] = (uint8_t)(aes_gmul(a0, 14) ^ aes_gmul(a1, 11) ^
                                 aes_gmul(a2, 13) ^ aes_gmul(a3, 9));
                p[1] = (uint8_t)(aes_gmul(a0, 9) ^ aes_gmul(a1, 14) ^
                                 aes_gmul(a2, 11) ^ aes_gmul(a3, 13));
                p[2] = (uint8_t)(aes_gmul(a0, 13) ^ aes_gmul(a1, 9) ^
                                 aes_gmul(a2, 14) ^ aes_gmul(a3, 11));
                p[3] = (uint8_t)(aes_gmul(a0, 11) ^ aes_gmul(a1, 13) ^
                                 aes_gmul(a2, 9) ^ aes_gmul(a3, 14));
            }
        }
    }
    memcpy(out, s, 16);
}

// CBC with PKCS#7 padding, exactly what CryptEncrypt()/CryptDecrypt() did.
bool redex_exbeta_aes_encrypt(const uint8_t *key, size_t keylen,
                               const uint8_t *iv, size_t ivlen,
                               const uint8_t *data, size_t len,
                               std::string &out)
{
    if (keylen != 32 || ivlen != 16) return false;
    uint8_t rk[15][16];
    aes256_expand(key, rk);

    const size_t pad = 16 - (len % 16);
    const size_t total = len + pad;
    out.assign(total, '\0');
    uint8_t prev[16];
    memcpy(prev, iv, 16);
    for (size_t off = 0; off < total; off += 16) {
        uint8_t blk[16];
        for (size_t i = 0; i < 16; i++) {
            uint8_t b = (off + i < len) ? data[off + i] : (uint8_t)pad;
            blk[i] = (uint8_t)(b ^ prev[i]);
        }
        aes256_encrypt_block(rk, blk, prev);
        memcpy(&out[off], prev, 16);
    }
    return true;
}

bool redex_exbeta_aes_decrypt(const uint8_t *key, size_t keylen,
                               const uint8_t *iv, size_t ivlen,
                               const uint8_t *data, size_t len,
                               std::string &out)
{
    if (keylen != 32 || ivlen != 16) return false;
    if (len == 0 || (len % 16) != 0) return false;
    uint8_t rk[15][16];
    aes256_expand(key, rk);

    out.assign(len, '\0');
    uint8_t prev[16];
    memcpy(prev, iv, 16);
    for (size_t off = 0; off < len; off += 16) {
        uint8_t cipher[16];
        memcpy(cipher, data + off, 16);
        uint8_t blk[16];
        aes256_decrypt_block(rk, cipher, blk);
        for (size_t i = 0; i < 16; i++) out[off + i] = (uint8_t)(blk[i] ^ prev[i]);
        memcpy(prev, cipher, 16);
    }
    // Strip and validate the PKCS#7 padding.
    const uint8_t pad = (uint8_t)out[out.size() - 1];
    if (pad == 0 || pad > 16 || pad > out.size()) return false;
    for (size_t i = out.size() - pad; i < out.size(); i++)
        if ((uint8_t)out[i] != pad) return false;
    out.resize(out.size() - pad);
    return true;
}

// ---------------------------------------------------------------------------
//  Random bytes.
// ---------------------------------------------------------------------------
bool redex_exbeta_random_bytes(size_t n, std::string &out)
{
    out.assign(n, '\0');
    if (!n) return true;
    int fd = ::open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t got = 0;
        while (got < n) {
            const ssize_t r = ::read(fd, &out[got], n - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        ::close(fd);
        if (got == n) return true;
    }
    // Fallback (only if /dev/urandom is unavailable).
    std::random_device rd;
    for (size_t i = 0; i < n; i++) out[i] = (char)(rd() & 0xFF);
    return true;
}

// ---------------------------------------------------------------------------
//  ECMAScript regex objects.
//
//  exbeta exposed Regex as a userdata holding a std::regex compiled with
//  std::regex::ECMAScript.  The compiled patterns live here; Lua gets an
//  integer handle back and the preamble turns it into the usual
//  regex:Match(...) / regex:MatchMany(...) / regex:Replace(...) methods.
// ---------------------------------------------------------------------------
static std::vector<std::regex> g_regexes;
static std::mutex g_regex_mu;

static int regex_add(const std::string &pattern, std::string &err)
{
    std::regex re;
    try {
        // ECMAScript, exactly what exbeta used.
        re = std::regex(pattern, std::regex::ECMAScript);
    } catch (const std::regex_error &e) {
        err = e.what();
        return -1;
    } catch (const std::exception &e) {
        err = e.what();
        return -1;
    } catch (...) {
        err = "invalid pattern";
        return -1;
    }
    std::lock_guard<std::mutex> lk(g_regex_mu);
    g_regexes.push_back(re);
    return (int)(g_regexes.size() - 1);
}

static bool regex_get(int id, std::regex &out)
{
    std::lock_guard<std::mutex> lk(g_regex_mu);
    if (id < 0 || (size_t)id >= g_regexes.size()) return false;
    out = g_regexes[(size_t)id];
    return true;
}

// ---------------------------------------------------------------------------
//  Frame-rate cap.
//
//  exbeta's setfpscap wrote the frame *delay* into the TaskScheduler and read
//  the *target fps* out of the client's TaskSchedulerTargetFps float.  RedEx
//  writes both so that getfpscap() reports what was set.
//
//  Both addresses are build specific and are only touched after they have
//  been sanity checked against the live client:
//    * the target-fps float must hold a plausible frame rate (the engine
//      initialises it to 60), otherwise the offset is wrong for this build
//      and we refuse to write;
//    * both addresses must sit in a writable region of our own process;
//    * the TaskScheduler singleton must exist.
//  /tmp/redex_nofpscap.txt disables the whole feature.
// ---------------------------------------------------------------------------
#define FPSCAP_TARGET_FPS 0x7965458   // float: the client's frame-rate target
#define FPSCAP_TS_PTR      0x238feba  // uintptr_t -> TaskScheduler
#define FPSCAP_TS_FPS      0xb0       // double: the current frame delay

static bool fpscap_writable(uint64_t a)
{
    const Region *r = find_region(a);
    return r && r->w;
}

static bool fpscap_read(double &out)
{
    if (!g_base) return false;
    const uint64_t a = g_base + FPSCAP_TARGET_FPS;
    if (!fpscap_writable(a)) return false;
    const float v = *(volatile float *)a;
    // A plausible frame rate: the engine starts at 60.  NaN fails this test
    // as well, which is exactly what we want.
    if (!(v > 0.5f && v < 2000.0f)) return false;
    out = (double)v;
    return true;
}

static bool fpscap_write(double fps, std::string &err)
{
    if (file_exists("/tmp/redex_nofpscap.txt")) {
        err = "the frame-rate cap is disabled by /tmp/redex_nofpscap.txt";
        return false;
    }
    double cur = 0.0;
    if (!fpscap_read(cur)) {
        err = "cannot read the client's frame-rate target "
              "(the engine layout does not match this build)";
        return false;
    }
    if (!(fps >= 0.0 && fps <= 1000.0)) {
        err = "frame rate out of range (0 - 1000)";
        return false;
    }
    const uint64_t pa = g_base + FPSCAP_TS_PTR;
    if (!fpscap_writable(pa)) {
        err = "the TaskScheduler pointer is not writable on this build";
        return false;
    }
    const uintptr_t ts = *(volatile uintptr_t *)pa;
    if (!ts) {
        err = "the TaskScheduler has not been created yet";
        return false;
    }
    const uint64_t fa = (uint64_t)ts + FPSCAP_TS_FPS;
    if (!fpscap_writable(fa)) {
        err = "the TaskScheduler frame delay is not writable on this build";
        return false;
    }
    *(volatile float *)(g_base + FPSCAP_TARGET_FPS) = (float)fps;
    *(volatile double *)fa = (fps > 0.0) ? (1.0 / fps) : 0.0;
    return true;
}

// ---------------------------------------------------------------------------
//  The command dispatcher.
//
//  Answer format: one byte of status followed by the payload.
//      '0'  ok
//      '1'  error (payload = message)
//      '2'  no match (regex only)
// ---------------------------------------------------------------------------
static void exbeta_push(lua_State *L, redex_vmload_t vmload, char status,
                        const std::string &payload)
{
    std::string s;
    s.push_back(status);
    s.append(payload);
    redex_push_via_load(L, vmload, s);
}

int redex_exbeta_rpc(lua_State *L, const std::string &cmd,
                     const std::string &arg, const char *src, size_t srclen,
                     redex_pushnil_t pushnil, redex_vmload_t vmload)
{
    (void)pushnil;

    std::string data;
    const bool have_data = (src != nullptr);
    if (have_data) data.assign(src, srclen);

    // ---- base64 ---------------------------------------------------------
    if (cmd == "exbeta_base64_encode") {
        if (!have_data) {
            exbeta_push(L, vmload, '1', "string expected");
            return 1;
        }
        std::string out;
        redex_exbeta_base64_encode((const uint8_t *)data.data(), data.size(),
                                   out);
        exbeta_push(L, vmload, '0', out);
        return 1;
    }
    if (cmd == "exbeta_base64_decode") {
        if (!have_data) {
            exbeta_push(L, vmload, '1', "string expected");
            return 1;
        }
        std::string out;
        if (!redex_exbeta_base64_decode(data.data(), data.size(), out)) {
            exbeta_push(L, vmload, '1', "invalid base64 data");
            return 1;
        }
        exbeta_push(L, vmload, '0', out);
        return 1;
    }

    // ---- hashing --------------------------------------------------------
    if (cmd == "exbeta_hash") {
        if (!have_data) {
            exbeta_push(L, vmload, '1', "string expected");
            return 1;
        }
        std::string out;
        if (!redex_exbeta_hash(arg, (const uint8_t *)data.data(), data.size(),
                               out)) {
            exbeta_push(L, vmload, '1',
                        "unsupported hash algorithm: " + arg);
            return 1;
        }
        exbeta_push(L, vmload, '0', out);
        return 1;
    }
    if (cmd == "exbeta_hmac") {
        // The key travels in the payload, not in the chunk name: a chunk name
        // is a C string and cannot carry a NUL, while an HMAC key is
        // arbitrary binary.  Layout: <4-byte little-endian key length>
        // <key bytes> <message bytes>.
        if (data.size() < 4) {
            exbeta_push(L, vmload, '1', "truncated hmac request");
            return 1;
        }
        uint32_t keylen = 0;
        memcpy(&keylen, data.data(), 4);
        if ((size_t)keylen + 4 > data.size()) {
            exbeta_push(L, vmload, '1', "truncated hmac key");
            return 1;
        }
        const uint8_t *key = (const uint8_t *)data.data() + 4;
        const uint8_t *msg = key + keylen;
        const size_t msglen = data.size() - 4 - keylen;
        std::string out;
        if (!redex_exbeta_hmac(arg, key, keylen, msg, msglen, out)) {
            exbeta_push(L, vmload, '1',
                        "unsupported hmac algorithm: " + arg);
            return 1;
        }
        exbeta_push(L, vmload, '0', out);
        return 1;
    }

    // ---- AES-256-CBC ----------------------------------------------------
    if (cmd == "exbeta_aes_encrypt" || cmd == "exbeta_aes_decrypt") {
        // arg = "<base64 key>\1<base64 iv>"
        const size_t sep = arg.find('\x01');
        if (sep == std::string::npos) {
            exbeta_push(L, vmload, '1', "missing key");
            return 1;
        }
        std::string keyb64 = arg.substr(0, sep);
        std::string ivb64 = arg.substr(sep + 1);
        std::string key, iv;
        if (!redex_exbeta_base64_decode(keyb64.data(), keyb64.size(), key) ||
            key.size() != 32) {
            exbeta_push(L, vmload, '1',
                        "key must be a base64 encoded 256-bit key");
            return 1;
        }
        if (cmd == "exbeta_aes_encrypt" && ivb64.empty()) {
            if (!redex_exbeta_random_bytes(16, iv)) {
                exbeta_push(L, vmload, '1', "failed to generate an IV");
                return 1;
            }
        } else {
            if (!redex_exbeta_base64_decode(ivb64.data(), ivb64.size(), iv) ||
                iv.size() < 16) {
                exbeta_push(L, vmload, '1',
                            "IV must contain at least 16 decoded bytes");
                return 1;
            }
            iv.resize(16);
        }
        std::string out;
        if (cmd == "exbeta_aes_encrypt") {
            if (!redex_exbeta_aes_encrypt((const uint8_t *)key.data(),
                                          key.size(), (const uint8_t *)iv.data(),
                                          iv.size(),
                                          (const uint8_t *)data.data(),
                                          data.size(), out)) {
                exbeta_push(L, vmload, '1', "AES-CBC encryption failed");
                return 1;
            }
            std::string ct, ivb;
            redex_exbeta_base64_encode((const uint8_t *)out.data(), out.size(),
                                       ct);
            redex_exbeta_base64_encode((const uint8_t *)iv.data(), iv.size(),
                                       ivb);
            exbeta_push(L, vmload, '0', ct + "\x01" + ivb);
            return 1;
        }
        if (!redex_exbeta_aes_decrypt((const uint8_t *)key.data(), key.size(),
                                      (const uint8_t *)iv.data(), iv.size(),
                                      (const uint8_t *)data.data(),
                                      data.size(), out)) {
            exbeta_push(L, vmload, '1', "AES-CBC decryption failed");
            return 1;
        }
        exbeta_push(L, vmload, '0', out);
        return 1;
    }

    // ---- random bytes ---------------------------------------------------
    if (cmd == "exbeta_randbytes") {
        const long n = strtol(arg.c_str(), nullptr, 10);
        if (n < 0 || n > (1 << 20)) {
            exbeta_push(L, vmload, '1', "byte count out of range (0 - 1048576)");
            return 1;
        }
        std::string out;
        redex_exbeta_random_bytes((size_t)n, out);
        exbeta_push(L, vmload, '0', out);
        return 1;
    }

    // ---- frame-rate cap -------------------------------------------------
    if (cmd == "exbeta_fpscap_get") {
        double v = 0.0;
        if (!fpscap_read(v)) {
            exbeta_push(L, vmload, '1',
                        "cannot read the client's frame-rate target");
            return 1;
        }
        char buf[32];
        snprintf(buf, sizeof(buf), "%.6f", v);
        exbeta_push(L, vmload, '0', buf);
        return 1;
    }
    if (cmd == "exbeta_fpscap_set") {
        const double fps = strtod(arg.c_str(), nullptr);
        std::string err;
        if (!fpscap_write(fps, err)) {
            log_msg("[i] exbeta setfpscap(%g) refused: %s\n", fps,
                    err.c_str());
            exbeta_push(L, vmload, '1', err);
            return 1;
        }
        log_msg("[i] exbeta setfpscap(%g) -> ok\n", fps);
        exbeta_push(L, vmload, '0', "1");
        return 1;
    }

    // ---- regex ----------------------------------------------------------
    if (cmd == "exbeta_regex_new") {
        std::string err;
        const int id = regex_add(arg, err);
        if (id < 0) {
            exbeta_push(L, vmload, '1', "invalid pattern: " + err);
            return 1;
        }
        exbeta_push(L, vmload, '0', std::to_string(id));
        return 1;
    }
    if (cmd == "exbeta_regex_match" || cmd == "exbeta_regex_matchmany" ||
        cmd == "exbeta_regex_replace") {
        std::string idpart = arg;
        std::string replacement;
        if (cmd == "exbeta_regex_replace") {
            const size_t sep = arg.find('\x01');
            if (sep == std::string::npos) {
                exbeta_push(L, vmload, '1', "missing replacement");
                return 1;
            }
            idpart = arg.substr(0, sep);
            replacement = arg.substr(sep + 1);
        }
        const int id = (int)strtol(idpart.c_str(), nullptr, 10);
        std::regex re;
        if (!regex_get(id, re)) {
            exbeta_push(L, vmload, '1', "unknown regex handle");
            return 1;
        }
        if (!have_data) data.clear();
        try {
            if (cmd == "exbeta_regex_match") {
                std::smatch m;
                if (!std::regex_search(data, m, re)) {
                    exbeta_push(L, vmload, '2', "");
                    return 1;
                }
                exbeta_push(L, vmload, '0', m[0].str());
                return 1;
            }
            if (cmd == "exbeta_regex_matchmany") {
                std::string out;
                auto it = std::sregex_iterator(data.begin(), data.end(), re);
                auto end = std::sregex_iterator();
                for (; it != end; ++it) {
                    const std::string s = (*it)[0].str();
                    out += std::to_string(s.size());
                    out += ":";
                    out += s;
                    out += ";";
                }
                exbeta_push(L, vmload, '0', out);
                return 1;
            }
            const std::string res = std::regex_replace(
                data, re, replacement, std::regex_constants::format_first_only);
            exbeta_push(L, vmload, '0', res);
            return 1;
        } catch (const std::exception &e) {
            exbeta_push(L, vmload, '1', std::string("regex error: ") + e.what());
            return 1;
        }
    }
    if (cmd == "exbeta_regex_escape") {
        std::string out;
        for (size_t i = 0; i < arg.size(); i++) {
            const char c = arg[i];
            if (c && strchr("\\.^$|?*+()[]{}", c)) out.push_back('\\');
            out.push_back(c);
        }
        exbeta_push(L, vmload, '0', out);
        return 1;
    }

    return -1;   // not one of ours
}
