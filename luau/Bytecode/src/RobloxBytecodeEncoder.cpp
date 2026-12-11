// This file is part of the Luau programming language and is licensed under MIT License; see LICENSE.txt for details
#include "Luau/RobloxBytecodeEncoder.h"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <vector>

#ifdef _WIN32
// Windows not needed for Linux environment, but add stubs if needed
#else
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#endif

namespace Luau
{

RobloxBytecodeEncoder::RobloxBytecodeEncoder()
{
    lookupTable.assign(256, 0);
}

RobloxBytecodeEncoder::RobloxBytecodeEncoder(const std::vector<uint8_t>& lookupTable)
{
    setLookupTable(lookupTable);
}

RobloxBytecodeEncoder::RobloxBytecodeEncoder(const uint8_t* lookupTable, size_t size)
{
    setLookupTable(lookupTable, size);
}

void RobloxBytecodeEncoder::setLookupTable(const std::vector<uint8_t>& table)
{
    lookupTable = table;
    if (lookupTable.size() < 256)
        lookupTable.resize(256, 0);
}

void RobloxBytecodeEncoder::setLookupTable(const uint8_t* table, size_t size)
{
    lookupTable.assign(table, table + std::min(size, size_t(256)));
    if (lookupTable.size() < 256)
        lookupTable.resize(256, 0);
}

void RobloxBytecodeEncoder::encode(uint32_t* data, size_t count)
{
    if (count == 0 || data == nullptr)
        return;

    for (size_t i = 0; i < count; ++i)
    {
        uint8_t* bytes = reinterpret_cast<uint8_t*>(&data[i]);

        for (int j = 0; j < 4; ++j)
        {
            uint8_t val = bytes[j];
            if (val < lookupTable.size())
                bytes[j] = (val ^ lookupTable[val]) & 0xFF;
        }
    }
}

#ifndef _WIN32
bool RobloxBytecodeEncoder::loadFromProcess(std::vector<uint8_t>& outTable, uint64_t offset)
{
    DIR* dir = opendir("/proc");
    if (dir == nullptr)
        return false;

    struct dirent* entry;
    while ((entry = readdir(dir)) != nullptr)
    {
        const char* pidStr = entry->d_name;
        if (pidStr[0] == '\0')
            continue;

        // Check if all chars are digits
        bool isDigit = true;
        for (const char* p = pidStr; *p != '\0'; ++p)
        {
            if (*p < '0' || *p > '9')
            {
                isDigit = false;
                break;
            }
        }
        if (!isDigit)
            continue;

        std::string mapsPath = std::string("/proc/") + pidStr + "/maps";
        std::ifstream maps(mapsPath);
        if (!maps.is_open())
            continue;

        std::string line;
        while (std::getline(maps, line))
        {
            if (line.find("libroblox.so") != std::string::npos)
            {
                // Parse base address
                size_t dashPos = line.find('-');
                if (dashPos == std::string::npos)
                    continue;

                std::string baseStr = line.substr(0, dashPos);
                uint64_t baseAddress = 0;
                // Parse hex
                for (char c : baseStr)
                {
                    if (c >= '0' && c <= '9')
                        baseAddress = baseAddress * 16 + (c - '0');
                    else if (c >= 'a' && c <= 'f')
                        baseAddress = baseAddress * 16 + (c - 'a' + 10);
                    else if (c >= 'A' && c <= 'F')
                        baseAddress = baseAddress * 16 + (c - 'A' + 10);
                    else
                        break;
                }

                uint64_t tableAddr = baseAddress + offset;
                std::string memPath = std::string("/proc/") + pidStr + "/mem";
                int memFd = open(memPath.c_str(), O_RDONLY);
                if (memFd < 0)
                    continue;

                outTable.resize(256);
                ssize_t bytesRead = pread(memFd, outTable.data(), 256, tableAddr);
                close(memFd);

                if (bytesRead == 256)
                {
                    closedir(dir);
                    return true;
                }
            }
        }
    }

    closedir(dir);
    return false;
}
#else
bool RobloxBytecodeEncoder::loadFromProcess(std::vector<uint8_t>& outTable, uint64_t offset)
{
    return false;
}
#endif

bool RobloxBytecodeEncoder::loadFromFile(std::vector<uint8_t>& outTable, const std::string& path)
{
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open())
        return false;

    outTable.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
    if (outTable.size() < 256)
        outTable.resize(256, 0);
    else if (outTable.size() > 256)
        outTable.resize(256);

    return true;
}

} // namespace Luau
