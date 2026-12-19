// file: src/common/scan.hpp — module enumeration, export walking, IDA-style pattern scan
#pragma once

#include <windows.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace rbx::scan {

struct Module {
    HMODULE base = nullptr;
    size_t size = 0;
    std::wstring path;
    std::wstring leaf;
};

// One Toolhelp snapshot, taken on first use and reused afterwards. A snapshot is
// a kernel round-trip that walks the loader's module list; calling it per symbol
// (the old bind path did, ~40 times) is what froze the client's UI thread.
std::vector<Module> modules();

// Drop both caches and take a fresh snapshot. Call once per boot, after the
// client has finished loading the modules we want to bind against.
void refresh_modules();

std::optional<Module> find(std::wstring_view name);

// The process image itself (never in the module snapshot's exported list).
std::optional<Module> host();

// Find a loaded module by leaf name. Extension optional; comparison is
// case-insensitive. scan.cpp defines it and every caller expects it here.
std::optional<Module> find(std::wstring_view name);

// First export whose (possibly mangled) name contains `needle` on an identifier boundary.
// Exact matches win over substring matches. Forwarded exports are skipped.
// The module's export directory is parsed once and cached, so N lookups cost one
// parse rather than N.
std::optional<uintptr_t> export_contains(const Module& m, std::string_view needle);

// IDA-style pattern: "48 8B ?? E8 ? ? ? ?" — first match inside committed, readable pages.
std::optional<uintptr_t> pattern(const Module& m, std::string_view sig);

bool readable(uintptr_t address, size_t size);

}  // namespace rbx::scan
