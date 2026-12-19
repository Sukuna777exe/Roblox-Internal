// language: C++, file: src/core/content_publish.cpp, target: Windows (MSVC, C++20)
// *QueryFullProcessImageNameW needs PROCESS_QUERY_LIMITED_INFORMATION; plain
//  PROCESS_QUERY_INFORMATION fails on the protected/elevated Roblox client.*
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <cwchar>

#include "content_publish.hpp"

namespace rbx::content {
namespace {

constexpr wchar_t kPlayerExe[] = L"RobloxPlayerBeta.exe";
constexpr wchar_t kVersionPrefix[] = L"version-";

std::wstring join_path(const std::wstring& dir, std::wstring_view leaf) {
    if (dir.empty()) {
        return std::wstring(leaf);
    }
    const wchar_t last = dir.back();
    if (last == L'\\' || last == L'/') {
        return dir + std::wstring(leaf);
    }
    return dir + L"\\" + std::wstring(leaf);
}

std::wstring base_name(std::wstring_view path) {
    const size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring_view::npos) {
        return std::wstring(path);
    }
    return std::wstring(path.substr(pos + 1));
}

std::wstring directory_of(const std::wstring& path) {
    const size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) {
        return {};
    }
    if (pos == 2 && path.size() >= 3 && path[1] == L':') {
        return path.substr(0, 3);
    }
    return path.substr(0, pos);
}

std::wstring env_value(const wchar_t* name) {
    for (int attempt = 0; attempt < 4; ++attempt) {
        const DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
        if (needed == 0) {
            return {};
        }
        std::wstring buffer(needed, L'\0');
        const DWORD got = GetEnvironmentVariableW(name, buffer.data(), needed);
        if (got == 0) {
            return {};
        }
        if (got < needed) {
            buffer.resize(got);
            return buffer;
        }
        // The value grew between the size probe and the read; probe again.
    }
    return {};
}

std::string wide_to_utf8(std::wstring_view text) {
    if (text.empty()) {
        return {};
    }
    const int input_len = static_cast<int>(text.size());
    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, text.data(), input_len, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(needed), '\0');
    const int written = WideCharToMultiByte(
        CP_UTF8, 0, text.data(), input_len, out.data(), needed, nullptr, nullptr);
    if (written <= 0) {
        return {};
    }
    out.resize(static_cast<size_t>(written));
    return out;
}

std::wstring system_error_text(DWORD code) {
    LPWSTR buffer = nullptr;
    const DWORD count = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
            FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    if (count == 0 || buffer == nullptr) {
        return L"Windows error " + std::to_wstring(code);
    }
    size_t len = count;
    while (len > 0 &&
           (buffer[len - 1] == L'\r' || buffer[len - 1] == L'\n' ||
            buffer[len - 1] == L' ' || buffer[len - 1] == L'\t')) {
        --len;
    }
    std::wstring text(buffer, len);
    LocalFree(buffer);
    if (text.empty()) {
        return L"Windows error " + std::to_wstring(code);
    }
    return text;
}

void set_win_error(std::string& err, const std::wstring& context, DWORD code) {
    const std::wstring message = context + L": " + system_error_text(code) +
                                 L" (error " + std::to_wstring(code) + L")";
    err = wide_to_utf8(message);
}

void set_error(std::string& err, std::wstring_view message) {
    err = wide_to_utf8(message);
}

std::wstring running_roblox_version_dir() {
    const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return {};
    }

    std::wstring result;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, kPlayerExe) != 0) {
                continue;
            }

            const HANDLE process = OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID);
            if (process == nullptr) {
                continue;
            }

            wchar_t image_path[32768];
            DWORD length = static_cast<DWORD>(
                sizeof(image_path) / sizeof(image_path[0]));
            const BOOL ok =
                QueryFullProcessImageNameW(process, 0, image_path, &length);
            CloseHandle(process);
            if (!ok || length == 0) {
                // 32768 wide chars covers the Win32 path ceiling; access-denied
                // processes fall through to the next candidate or the disk scan.
                continue;
            }

            std::wstring dir = directory_of(std::wstring(image_path, length));
            if (dir.empty()) {
                continue;
            }
            const DWORD attrs = GetFileAttributesW(dir.c_str());
            if (attrs == INVALID_FILE_ATTRIBUTES ||
                !(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
                continue;
            }
            result = std::move(dir);
            break;
        } while (Process32NextW(snapshot, &entry));
    }

    CloseHandle(snapshot);
    return result;
}

bool is_version_dir_name(const wchar_t* name) {
    return _wcsnicmp(name, kVersionPrefix,
                     sizeof(kVersionPrefix) / sizeof(kVersionPrefix[0]) - 1) == 0;
}

std::wstring newest_installed_version_dir() {
    const std::wstring local_app_data = env_value(L"LOCALAPPDATA");
    if (local_app_data.empty()) {
        return {};
    }

    const std::wstring versions_dir =
        join_path(join_path(local_app_data, L"Roblox"), L"Versions");
    const std::wstring pattern = join_path(versions_dir, L"version-*");

    WIN32_FIND_DATAW dir_data{};
    const HANDLE find = FindFirstFileW(pattern.c_str(), &dir_data);
    if (find == INVALID_HANDLE_VALUE) {
        return {};
    }

    std::wstring best_dir;
    std::uint64_t best_write_time = 0;
    bool have_best = false;

    do {
        if (!(dir_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            continue;
        }
        if (!is_version_dir_name(dir_data.cFileName)) {
            continue;
        }

        const std::wstring candidate =
            join_path(versions_dir, dir_data.cFileName);
        const std::wstring exe_path = join_path(candidate, kPlayerExe);

        WIN32_FIND_DATAW exe_data{};
        const HANDLE exe_find = FindFirstFileW(exe_path.c_str(), &exe_data);
        if (exe_find == INVALID_HANDLE_VALUE) {
            continue;
        }
        const bool is_file =
            !(exe_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
        const std::uint64_t write_time =
            (static_cast<std::uint64_t>(exe_data.ftLastWriteTime.dwHighDateTime)
             << 32) |
            static_cast<std::uint64_t>(exe_data.ftLastWriteTime.dwLowDateTime);
        FindClose(exe_find);
        if (!is_file) {
            continue;
        }

        if (!have_best || write_time > best_write_time) {
            best_dir = candidate;
            best_write_time = write_time;
            have_best = true;
        }
    } while (FindNextFileW(find, &dir_data));

    FindClose(find);
    return best_dir;
}

bool ensure_directory(const std::wstring& path, std::string& err) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        if (attrs & FILE_ATTRIBUTE_DIRECTORY) {
            return true;
        }
        set_error(err, L"content directory path exists but is not a directory: " +
                           path);
        return false;
    }

    const DWORD attr_error = GetLastError();
    if (attr_error != ERROR_FILE_NOT_FOUND && attr_error != ERROR_PATH_NOT_FOUND) {
        set_win_error(err, L"cannot inspect content directory: " + path,
                      attr_error);
        return false;
    }

    if (CreateDirectoryW(path.c_str(), nullptr)) {
        return true;
    }

    const DWORD create_error = GetLastError();
    if (create_error == ERROR_ALREADY_EXISTS) {
        const DWORD now_attrs = GetFileAttributesW(path.c_str());
        if (now_attrs != INVALID_FILE_ATTRIBUTES &&
            (now_attrs & FILE_ATTRIBUTE_DIRECTORY)) {
            return true;
        }
    }
    set_win_error(err, L"cannot create content directory: " + path,
                  create_error);
    return false;
}

} // namespace

std::wstring newest_version_dir() {
    // A live client only serves rbxasset:// from its own version content folder,
    // so the running image outranks any newer install on disk.
    std::wstring live = running_roblox_version_dir();
    if (!live.empty()) {
        return live;
    }
    return newest_installed_version_dir();
}

bool publish(const std::wstring& src, std::wstring& out_url, std::string& err) {
    out_url.clear();
    err.clear();

    if (src.empty()) {
        err = "publish: source path is empty";
        return false;
    }
    if (src.find(L'\0') != std::wstring::npos) {
        err = "publish: source path contains an embedded NUL";
        return false;
    }

    const std::wstring name = base_name(src);
    if (name.empty() || name == L"." || name == L"..") {
        err = "publish: source path has no file name";
        return false;
    }

    const DWORD src_attrs = GetFileAttributesW(src.c_str());
    if (src_attrs == INVALID_FILE_ATTRIBUTES) {
        set_win_error(err, L"publish: source not found: " + src, GetLastError());
        return false;
    }
    if (src_attrs & FILE_ATTRIBUTE_DIRECTORY) {
        set_error(err, L"publish: source is a directory: " + src);
        return false;
    }

    const std::wstring version_dir = newest_version_dir();
    if (version_dir.empty()) {
        err = "publish: no Roblox version directory found";
        return false;
    }

    const std::wstring content_dir = join_path(version_dir, L"content");
    if (!ensure_directory(content_dir, err)) {
        return false;
    }

    const std::wstring dst = join_path(content_dir, name);
    if (!CopyFileW(src.c_str(), dst.c_str(), FALSE)) {
        const DWORD copy_error = GetLastError();
        set_win_error(err, L"publish: copy failed from " + src + L" to " + dst,
                      copy_error);
        return false;
    }

    out_url = L"rbxasset://" + name;
    return true;
}

} // namespace rbx::content
