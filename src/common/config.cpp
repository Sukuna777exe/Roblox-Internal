// file: src/common/config.cpp — INI parser + path layout (%LOCALAPPDATA%\rbxexec)
#include "common/config.hpp"

#include "common/log.hpp"

#include <windows.h>

#include <cctype>
#include <cstdlib>
#include <fstream>
#include <string_view>

namespace rbx::cfg {
namespace {

std::string trim(std::string s) {
    size_t a = 0;
    while (a < s.size() && std::isspace((unsigned char)s[a])) ++a;
    size_t b = s.size();
    while (b > a && std::isspace((unsigned char)s[b - 1])) --b;
    return s.substr(a, b - a);
}

std::string lower(std::string s) {
    for (auto& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

int64_t to_i64(const std::string& v, int64_t fallback) {
    if (v.empty()) return fallback;
    errno = 0;
    char* end = nullptr;
    long long r = std::strtoll(v.c_str(), &end, 0);
    if (errno != 0 || end == v.c_str()) return fallback;
    return (int64_t)r;
}

uint64_t to_u64(const std::string& v, uint64_t fallback) {
    if (v.empty()) return fallback;
    errno = 0;
    char* end = nullptr;
    unsigned long long r = std::strtoull(v.c_str(), &end, 0);
    if (errno != 0 || end == v.c_str()) return fallback;
    return (uint64_t)r;
}

bool to_bool(const std::string& v, bool fallback) {
    std::string l = lower(trim(v));
    if (l == "1" || l == "true" || l == "yes" || l == "on") return true;
    if (l == "0" || l == "false" || l == "no" || l == "off") return false;
    return fallback;
}

std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring out((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), out.data(), n);
    return out;
}

}  // namespace

std::wstring exe_dir() {
    HMODULE mod = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       reinterpret_cast<LPCWSTR>(&exe_dir), &mod);

    wchar_t path[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(mod, path, MAX_PATH);
    if (!n) return L".";
    std::wstring s(path, n);
    auto slash = s.find_last_of(L"\\/");
    return slash == std::wstring::npos ? s : s.substr(0, slash);
}

std::wstring data_dir() {
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH);
    std::wstring base = n ? std::wstring(buf, n) : exe_dir();
    return base + L"\\rbxexec";
}

std::wstring default_ini() {
    // Under a manual map the host image is the game itself, so the INI lives
    // beside the data directory, not next to the DLL.
    std::wstring in_data = data_dir() + L"\\executor.ini";
    if (GetFileAttributesW(in_data.c_str()) != INVALID_FILE_ATTRIBUTES) return in_data;
    return exe_dir() + L"\\executor.ini";
}
std::wstring log_path() { return data_dir() + L"\\rbxexec.log"; }

void ensure_dirs() {
    CreateDirectoryW(data_dir().c_str(), nullptr);
    CreateDirectoryW((data_dir() + L"\\autoexec").c_str(), nullptr);
    CreateDirectoryW((data_dir() + L"\\workspace").c_str(), nullptr);
}

Config load(const std::wstring& path) {
    Config c;
    c.autoexec_dir = data_dir() + L"\\autoexec";
    c.workspace_dir = data_dir() + L"\\workspace";

    std::ifstream f(path.c_str());
    if (!f) {
        log::write("config: %ls not found, using defaults", path.c_str());
        return c;
    }

    std::string line;
    std::string section;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::string t = trim(line);
        if (t.empty() || t[0] == ';' || t[0] == '#') continue;
        if (t.front() == '[' && t.back() == ']') {
            section = lower(trim(t.substr(1, t.size() - 2)));
            continue;
        }
        auto eq = t.find('=');
        if (eq == std::string::npos) continue;
        std::string key = lower(trim(t.substr(0, eq)));
        std::string val = trim(t.substr(eq + 1));
        if (val.empty()) continue;

        if (section == "target" && key == "module") {
            c.module = widen(val);
        } else if (section == "functions") {
            c.functions[key] = val;
        } else if (section == "identity") {
            if (key == "level") c.identity = (int)to_i64(val, c.identity);
            else if (key == "state_offset") c.identity_offset = to_i64(val, 0);
            else if (key == "capabilities_offset") c.capabilities_offset = to_i64(val, 0);
            else if (key == "capabilities") c.capabilities = to_u64(val, c.capabilities);
        } else if (section == "api") {
            if (key == "callbacks_postresume_offset")
                c.callbacks_postresume_offset = to_i64(val, -1);
            else if (key == "globals_index") c.globals_index = (int)to_i64(val, c.globals_index);
            else if (key == "registry_index") c.registry_index = (int)to_i64(val, c.registry_index);
        } else if (section == "runtime") {
            if (key == "console") c.console = to_bool(val, c.console);
            else if (key == "pipe") c.pipe = to_bool(val, c.pipe);
            else if (key == "pipe_name") c.pipe_name = widen(val);
            else if (key == "autoexec_delay_ms") c.autoexec_delay_ms = (int)to_i64(val, c.autoexec_delay_ms);
            else if (key == "fallback_ms") c.fallback_ms = (int)to_i64(val, c.fallback_ms);
            else if (key == "autoexec_dir") c.autoexec_dir = widen(val);
            else if (key == "workspace_dir") c.workspace_dir = widen(val);
            else if (key == "workspace") c.workspace_dir = widen(val);
        }
    }

    log::write("config: loaded %ls (module=%ls, identity=%d, functions=%zu)", path.c_str(),
               c.module.c_str(), c.identity, c.functions.size());
    return c;
}

}  // namespace rbx::cfg
