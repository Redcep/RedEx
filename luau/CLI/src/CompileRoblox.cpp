#include "lua.h"
#include "luacode.h"

#include "Luau/BytecodeBuilder.h"
#include "Luau/Compiler.h"
#include "Luau/RobloxBytecodeEncoder.h"
#include "Luau/FileUtils.h"

#include <optional>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>
#include <fstream>

static uint64_t parseOffset(const char* str)
{
    if (strncmp(str, "0x", 2) == 0 || strncmp(str, "0X", 2) == 0)
    {
        uint64_t result = 0;
        const char* p = str + 2;
        while (*p)
        {
            char c = *p;
            result *= 16;
            if (c >= '0' && c <= '9') result += c - '0';
            else if (c >= 'a' && c <= 'f') result += c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') result += c - 'A' + 10;
            else break;
            p++;
        }
        return result;
    }
    uint64_t result = 0;
    const char* p = str;
    while (*p)
    {
        if (*p >= '0' && *p <= '9') { result = result * 10 + (*p - '0'); p++; }
        else break;
    }
    return result;
}

static bool writeFileSimple(const std::string& path, const std::string& data)
{
    std::ofstream f(path, std::ios::binary);
    if (!f.is_open()) return false;
    f.write(data.data(), (std::streamsize)data.size());
    return f.good();
}

int main(int argc, char** argv)
{
    std::string output = "out.luau.bc";
    std::string input;
    std::string tableFile;
    uint64_t tableOffset = 0xcd79ac;
    bool readProcess = true;
    int optLevel = 1;
    int debugLevel = 1;

    for (int i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0)
        {
            printf("Usage: luau-roblox [options] <file>\n");
            return 0;
        }
        else if (strncmp(argv[i], "-o", 2) == 0)
        {
            if (argv[i][2]) output = argv[i] + 2;
            else if (i + 1 < argc) output = argv[++i];
        }
        else if (strncmp(argv[i], "-O", 2) == 0)
        {
            optLevel = atoi(argv[i] + 2);
            if (optLevel < 0) optLevel = 0;
            if (optLevel > 2) optLevel = 2;
        }
        else if (strncmp(argv[i], "-g", 2) == 0)
        {
            debugLevel = atoi(argv[i] + 2);
            if (debugLevel < 0) debugLevel = 0;
            if (debugLevel > 2) debugLevel = 2;
        }
        else if (strncmp(argv[i], "--table-file=", 12) == 0)
        {
            tableFile = argv[i] + 12;
            readProcess = false;
        }
        else if (strncmp(argv[i], "--table-offset=", 15) == 0)
            tableOffset = parseOffset(argv[i] + 15);
        else if (strcmp(argv[i], "--read-process") == 0)
            readProcess = true;
        else if (argv[i][0] != '-')
        {
            if (input.empty()) input = argv[i];
        }
    }

    if (input.empty()) return 1;
    std::optional<std::string> source = ::readFile(input);
    if (!source) return 1;

    std::vector<uint8_t> lookupTable;
    if (!tableFile.empty())
    {
        if (!Luau::RobloxBytecodeEncoder::loadFromFile(lookupTable, tableFile)) return 1;
    }
    else if (readProcess)
    {
        if (!Luau::RobloxBytecodeEncoder::loadFromProcess(lookupTable, tableOffset))
        {
            lookupTable.assign(256, 0);
            for (int i = 0; i < 256; i++) lookupTable[i] = (uint8_t)i;
        }
    }
    else
    {
        lookupTable.assign(256, 0);
        for (int i = 0; i < 256; i++) lookupTable[i] = (uint8_t)i;
    }

    lua_CompileOptions options = {};
    options.optimizationLevel = optLevel;
    options.debugLevel = debugLevel;
    options.typeInfoLevel = 0;

    size_t bytecodeSize = 0;
    char* bytecode = luau_compile_roblox(source->c_str(), source->size(), &options, &bytecodeSize, lookupTable.data(), lookupTable.size());
    if (!bytecode) return 1;

    std::string bs(bytecode, bytecodeSize);
    if (!writeFileSimple(output, bs)) { free(bytecode); return 1; }
    free(bytecode);
    return 0;
}
