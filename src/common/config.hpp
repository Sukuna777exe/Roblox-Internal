// file: src/common/config.hpp — executor.ini model and path helpers
#pragma once

#include <cstdint>
#include <map>
#include <string>

namespace rbx::cfg {

struct Config {
    // [target]
    std::wstring module = L"RobloxStudioBeta.exe";

    // [functions] name -> "rva:0x1234" | "abs:0x..." | "pattern:48 8B ??" | bare hex | raw pattern
    std::map<std::string, std::string> functions;

    // [identity]
    int identity = 8;
    int64_t identity_offset = 0;      // byte offset into lua_State, 0 = not configured
    int64_t capabilities_offset = 0;  // byte offset into lua_State, 0 = not configured
    uint64_t capabilities = ~0ull;

    // [api]
    int64_t callbacks_postresume_offset = -1;  // -1 = use struct layout
    int globals_index = -10002;                // LUA_GLOBALSINDEX
    int registry_index = -10000;               // LUA_REGISTRYINDEX

    // [runtime]
    bool console = false;
    bool pipe = true;
    std::wstring pipe_name = L"rbxexec";
    int autoexec_delay_ms = 1500;
    int fallback_ms = 1500;
    std::wstring autoexec_dir;
    std::wstring workspace_dir;
};

Config load(const std::wstring& path);

std::wstring exe_dir();
std::wstring data_dir();
std::wstring default_ini();
std::wstring log_path();
void ensure_dirs();

}  // namespace rbx::cfg
