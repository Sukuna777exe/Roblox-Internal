// file: src/core/fs_bridge.cpp ??? filesystem sandbox behind the rbxexec Luau file API
// target: Windows 10/11, C++20, MSVC /MT. Every entry point returns false + err; no
// exception escapes. Root is the executor workspace; all public paths are UTF-8 and
// relative to it.
//
// *The reparse-point check is per-component on every resolve, so a junction that lands
//  inside the workspace after resolve() is a TOCTOU window this module leaves open ???
//  closing it needs handle-relative opens (NtCreateFile with a root handle), and the
//  workspace is operator-owned. Symlinks/junctions that already exist are rejected.*

#include "fs_bridge.hpp"

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <limits>
#include <new>
#include <string_view>
#include <system_error>

namespace rbx::fsbridge {
namespace {

// Normalized absolute path, no trailing separator unless "X:\".
// CRT-free construction: a manually mapped image never runs namespace-scope
// dynamic initializers (src/common/scan.cpp documents the rule), so the string
// lives in raw storage built on first use behind an atomic gate.
alignas(std::wstring) unsigned char g_root_storage[sizeof(std::wstring)];
std::atomic<int> g_root_state{0};

std::wstring& root_ref() {
  int s = g_root_state.load(std::memory_order_acquire);
  if (s != 2) {
    int expected = 0;
    if (g_root_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
      new (g_root_storage) std::wstring();
      g_root_state.store(2, std::memory_order_release);
    } else {
      while (g_root_state.load(std::memory_order_acquire) != 2) YieldProcessor();
    }
  }
  return *reinterpret_cast<std::wstring*>(g_root_storage);
}

// Blocked on file creation, matched case-insensitively on the final component.
// Mirrors the sUNC filesystem test: kawaii-SUNC src/program.lua lines 2468-2724.
// The extension loop is at 2597-2644 ??? it writes "ok" + extension:upper() and
// reports a failure if the write succeeds, so matching must be case-insensitive.
// Enforced by write_file and append_file (both create bytes on disk). read_file,
// delete_file, list_dir and make_folder do not enforce it: the test only requires
// that creation is refused, and refusing to read or delete a file that already
// exists would make cleanup impossible.
constexpr std::wstring_view kBlockedExtensions[] = {
    L".exe", L".com",  L".scr", L".pif", L".cpl", L".msc", L".bat", L".cmd",
    L".ps1", L".psd1", L".vbs", L".vbe", L".js",  L".jse", L".wsf", L".wsh",
    L".hta", L".scf",  L".lnk", L".zip", L".rar", L".7z",  L".cab", L".iso",
    L".img", L".xml",  L".msi", L".msp", L".reg", L".inf", L".url",
};
static_assert(std::size(kBlockedExtensions) == 31);

// Win32 device names resolve to devices even with an extension ("NUL.txt"): the
// write reports success and stores nothing, and reading CON blocks on the console.
constexpr std::wstring_view kDeviceNames[] = {
    L"con", L"prn",  L"aux",   L"nul",   L"conin$", L"conout$",
    L"com1", L"com2", L"com3", L"com4", L"com5",  L"com6", L"com7", L"com8", L"com9",
    L"lpt1", L"lpt2", L"lpt3", L"lpt4", L"lpt5",  L"lpt6", L"lpt7", L"lpt8", L"lpt9",
};

wchar_t ascii_lower(wchar_t c) {
  return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c - L'A' + L'a') : c;
}

bool iequals_ascii(std::wstring_view a, std::wstring_view b) {
  if (a.size() != b.size()) return false;
  for (size_t i = 0; i < a.size(); ++i) {
    if (ascii_lower(a[i]) != ascii_lower(b[i])) return false;
  }
  return true;
}

std::string narrow_ascii(std::wstring_view in) {
  std::string s;
  s.reserve(in.size());
  for (wchar_t c : in) s.push_back(c < 0x80 ? static_cast<char>(c) : '?');
  return s;
}

bool utf8_to_wide(std::string_view in, std::wstring& out) {
  out.clear();
  if (in.empty()) return true;
  if (in.size() > static_cast<size_t>((std::numeric_limits<int>::max)())) return false;
  const int len = static_cast<int>(in.size());
  const int need = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, in.data(), len, nullptr, 0);
  if (need <= 0) return false;
  out.resize(static_cast<size_t>(need));
  const int got = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, in.data(), len, out.data(), need);
  if (got != need) {
    out.clear();
    return false;
  }
  return true;
}

bool wide_to_utf8(std::wstring_view in, std::string& out) {
  out.clear();
  if (in.empty()) return true;
  if (in.size() > static_cast<size_t>((std::numeric_limits<int>::max)())) return false;
  const int len = static_cast<int>(in.size());
  const int need = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, in.data(), len, nullptr, 0, nullptr, nullptr);
  if (need <= 0) return false;
  out.resize(static_cast<size_t>(need));
  const int got = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, in.data(), len, out.data(), need, nullptr, nullptr);
  if (got != need) {
    out.clear();
    return false;
  }
  return true;
}

std::string sys_err(const char* what, const std::error_code& ec) {
  std::string s(what);
  s += ": ";
  s += ec.message();
  return s;
}

// Windows compares path components case-insensitively; CompareStringOrdinal does it
// without the process locale.
bool same_component(const std::filesystem::path& a, const std::filesystem::path& b) {
  return ::CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
}

bool within_root(const std::filesystem::path& p) {
  const std::filesystem::path r(root_ref());
  auto ri = r.begin();
  auto pi = p.begin();
  for (; ri != r.end(); ++ri, ++pi) {
    if (pi == p.end()) return false;
    if (!same_component(*ri, *pi)) return false;
  }
  return true;
}

// Walks every component below the root and rejects FILE_ATTRIBUTE_REPARSE_POINT.
// A missing component ends the walk: nothing below it can exist yet. Other stat
// failures are left to the operation, which reports the real error.
bool has_reparse_component(const std::filesystem::path& full, std::string& err) {
  const std::filesystem::path rootp(root_ref());
  std::filesystem::path cur = rootp;
  auto it = full.begin();
  size_t skip = 0;
  for (auto rit = rootp.begin(); rit != rootp.end(); ++rit) ++skip;
  for (size_t i = 0; i < skip && it != full.end(); ++i) ++it;
  for (; it != full.end(); ++it) {
    cur /= *it;
    const DWORD attr = ::GetFileAttributesW(cur.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) {
      const DWORD e = ::GetLastError();
      if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return false;
      return false;
    }
    if ((attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      err = "path crosses a reparse point";
      return true;
    }
  }
  return false;
}

// Splits, lexically normalizes, and validates a public relative path. Emits both the
// native (backslash) form and the canonical UTF-8 (slash) form. Rejects embedded NUL,
// absolute/drive/UNC forms, ':' anywhere (alternate data streams), any residual ".."
// after normalization, and Win32 device names.
bool normalize_rel(const std::string& rel, bool allow_empty, std::wstring& native_out,
                   std::string& utf8_out, std::string& err) {
  native_out.clear();
  utf8_out.clear();

  if (rel.empty()) {
    if (!allow_empty) {
      err = "path is empty";
      return false;
    }
    return true;
  }
  if (rel.find('\0') != std::string::npos) {
    err = "path contains a NUL byte";
    return false;
  }
  if (rel[0] == '/' || rel[0] == '\\') {
    err = "absolute path is not allowed";
    return false;
  }
  const unsigned char first = static_cast<unsigned char>(rel[0]);
  if (rel.size() >= 2 && rel[1] == ':' && std::isalpha(first) != 0) {
    err = "drive-qualified path is not allowed";
    return false;
  }
  if (rel.find(':') != std::string::npos) {
    err = "path contains ':'";
    return false;
  }

  std::wstring wide;
  if (!utf8_to_wide(rel, wide)) {
    err = "path is not valid UTF-8";
    return false;
  }

  std::vector<std::wstring> parts;
  std::wstring cur;
  for (wchar_t c : wide) {
    if (c == L'/' || c == L'\\') {
      if (!cur.empty()) {
        parts.push_back(cur);
        cur.clear();
      }
    } else {
      cur.push_back(c);
    }
  }
  if (!cur.empty()) parts.push_back(cur);

  std::vector<std::wstring> stack;
  for (const std::wstring& part : parts) {
    if (part == L".") continue;
    if (part == L"..") {
      if (stack.empty()) {
        err = "path escapes the sandbox root";
        return false;
      }
      stack.pop_back();
      continue;
    }
    std::wstring base = part;
    while (!base.empty() && (base.back() == L'.' || base.back() == L' ')) base.pop_back();
    const std::wstring stem = base.substr(0, base.find(L'.'));
    for (std::wstring_view dev : kDeviceNames) {
      if (iequals_ascii(stem, dev)) {
        err = "reserved device name: " + narrow_ascii(stem);
        return false;
      }
    }
    stack.push_back(part);
  }

  if (stack.empty()) {
    if (!allow_empty) {
      err = "path resolves to the sandbox root";
      return false;
    }
    return true;
  }

  for (size_t i = 0; i < stack.size(); ++i) {
    if (i != 0) {
      native_out.push_back(L'\\');
      utf8_out.push_back('/');
    }
    native_out += stack[i];
    std::string part8;
    if (!wide_to_utf8(stack[i], part8)) {
      native_out.clear();
      utf8_out.clear();
      err = "path is not representable as UTF-8";
      return false;
    }
    utf8_out += part8;
  }
  return true;
}

// Trailing dots and spaces are stripped by Win32 on create, so "ok.exe." lands as
// "ok.exe"; trim them before reading the extension or the block is bypassed.
bool blocked_extension(const std::wstring& leaf, std::string& err) {
  std::wstring name = leaf;
  while (!name.empty() && (name.back() == L'.' || name.back() == L' ')) name.pop_back();
  const size_t dot = name.rfind(L'.');
  if (dot == std::wstring::npos) return false;
  const std::wstring_view ext(name.data() + dot, name.size() - dot);
  for (std::wstring_view blocked : kBlockedExtensions) {
    if (iequals_ascii(ext, blocked)) {
      err = "blocked extension: " + narrow_ascii(ext);
      return true;
    }
  }
  return false;
}

bool resolve_impl(const std::string& rel, bool allow_empty, std::filesystem::path& out,
                  std::string& err) {
  err.clear();
  out.clear();
  if (root_ref().empty()) {
    err = "sandbox root is not set";
    return false;
  }
  std::wstring native;
  std::string utf8;
  if (!normalize_rel(rel, allow_empty, native, utf8, err)) return false;

  std::filesystem::path p(root_ref());
  if (!native.empty()) p /= std::filesystem::path(native);
  if (!within_root(p)) {
    err = "path escapes the sandbox root";
    return false;
  }
  if (has_reparse_component(p, err)) return false;
  out = std::move(p);
  return true;
}

bool is_not_found(const std::error_code& ec) {
  return ec == std::errc::no_such_file_or_directory || ec == std::errc::not_a_directory;
}

}  // namespace

void set_root(const std::wstring& root) {
  if (root.empty()) {
    root_ref().clear();
    return;
  }
  std::error_code ec;
  std::filesystem::path p = std::filesystem::absolute(std::filesystem::path(root), ec);
  if (ec) {
    ec.clear();
    p = std::filesystem::path(root);
  }
  p = p.lexically_normal();

  std::error_code cec;
  std::filesystem::create_directories(p, cec);

  // Resolve any symlink/junction/short name in the root itself; the sandbox boundary
  // is whatever this normalizes to. A failed canonicalization keeps the lexical path.
  std::error_code wec;
  const std::filesystem::path canon = std::filesystem::weakly_canonical(p, wec);
  if (!wec) p = canon;

  std::wstring s = p.wstring();
  while (s.size() > 3 && (s.back() == L'\\' || s.back() == L'/')) s.pop_back();
  if (s.size() == 2 && s[1] == L':') s.push_back(L'\\');
  root_ref() = std::move(s);
}

const std::wstring& root() { return root_ref(); }

bool resolve(const std::string& rel, std::filesystem::path& out, std::string& err) {
  return resolve_impl(rel, /*allow_empty=*/true, out, err);
}

bool write_file(const std::string& rel, const std::string& data, std::string& err) {
  err.clear();
  std::filesystem::path p;
  if (!resolve_impl(rel, /*allow_empty=*/false, p, err)) return false;
  if (blocked_extension(p.filename().wstring(), err)) return false;

  const std::filesystem::path parent = p.parent_path();
  if (!parent.empty()) {
    std::error_code ec;
    std::filesystem::create_directories(parent, ec);
    if (ec) {
      err = sys_err("cannot create parent directory", ec);
      return false;
    }
  }

  std::ofstream f(p, std::ios::binary | std::ios::trunc);
  if (!f.is_open()) {
    err = "cannot open for writing: " + rel;
    return false;
  }
  if (!data.empty()) f.write(data.data(), static_cast<std::streamsize>(data.size()));
  f.flush();
  if (!f) {
    err = "write failed: " + rel;
    return false;
  }
  f.close();
  if (!f) {
    err = "close failed: " + rel;
    return false;
  }
  return true;
}

bool append_file(const std::string& rel, const std::string& data, std::string& err) {
  err.clear();
  std::filesystem::path p;
  if (!resolve_impl(rel, /*allow_empty=*/false, p, err)) return false;
  if (blocked_extension(p.filename().wstring(), err)) return false;

  const std::filesystem::path parent = p.parent_path();
  if (!parent.empty()) {
    std::error_code ec;
    std::filesystem::create_directories(parent, ec);
    if (ec) {
      err = sys_err("cannot create parent directory", ec);
      return false;
    }
  }

  // ios::app seeks to end on every write and creates the file when missing.
  std::ofstream f(p, std::ios::binary | std::ios::app);
  if (!f.is_open()) {
    err = "cannot open for appending: " + rel;
    return false;
  }
  if (!data.empty()) f.write(data.data(), static_cast<std::streamsize>(data.size()));
  f.flush();
  if (!f) {
    err = "append failed: " + rel;
    return false;
  }
  f.close();
  if (!f) {
    err = "close failed: " + rel;
    return false;
  }
  return true;
}

bool read_file(const std::string& rel, std::string& out, std::string& err) {
  err.clear();
  out.clear();
  std::filesystem::path p;
  if (!resolve_impl(rel, /*allow_empty=*/false, p, err)) return false;

  std::error_code ec;
  const std::filesystem::file_status st = std::filesystem::status(p, ec);
  if (ec) {
    if (is_not_found(ec)) {
      err = "file not found: " + rel;
      return false;
    }
    err = sys_err("cannot stat", ec);
    return false;
  }
  if (!std::filesystem::exists(st)) {
    err = "file not found: " + rel;
    return false;
  }
  if (!std::filesystem::is_regular_file(st)) {
    err = "not a file: " + rel;
    return false;
  }

  const std::uintmax_t size = std::filesystem::file_size(p, ec);
  if (ec) {
    err = sys_err("cannot size file", ec);
    return false;
  }
  if (size > static_cast<std::uintmax_t>(std::string().max_size())) {
    err = "file is too large to read: " + rel;
    return false;
  }

  std::ifstream f(p, std::ios::binary);
  if (!f.is_open()) {
    err = "cannot open for reading: " + rel;
    return false;
  }
  out.resize(static_cast<size_t>(size));
  if (size != 0) {
    f.read(out.data(), static_cast<std::streamsize>(size));
    if (f.gcount() != static_cast<std::streamsize>(size)) {
      out.clear();
      err = "short read: " + rel;
      return false;
    }
  }
  return true;
}

bool is_file(const std::string& rel, bool& out, std::string& err) {
  err.clear();
  out = false;
  std::filesystem::path p;
  if (!resolve_impl(rel, /*allow_empty=*/false, p, err)) return false;

  std::error_code ec;
  const bool regular = std::filesystem::is_regular_file(p, ec);
  if (ec) {
    if (is_not_found(ec)) return true;  // out stays false
    err = sys_err("cannot stat", ec);
    return false;
  }
  out = regular;
  return true;
}

bool is_folder(const std::string& rel, bool& out, std::string& err) {
  err.clear();
  out = false;
  std::filesystem::path p;
  if (!resolve_impl(rel, /*allow_empty=*/false, p, err)) return false;

  std::error_code ec;
  const bool dir = std::filesystem::is_directory(p, ec);
  if (ec) {
    if (is_not_found(ec)) return true;  // out stays false
    err = sys_err("cannot stat", ec);
    return false;
  }
  out = dir;
  return true;
}

bool delete_file(const std::string& rel, std::string& err) {
  err.clear();
  std::filesystem::path p;
  if (!resolve_impl(rel, /*allow_empty=*/false, p, err)) return false;

  std::error_code ec;
  const std::filesystem::file_status st = std::filesystem::symlink_status(p, ec);
  if (ec) {
    if (is_not_found(ec)) {
      err = "file not found: " + rel;
      return false;
    }
    err = sys_err("cannot stat", ec);
    return false;
  }
  if (!std::filesystem::exists(st)) {
    err = "file not found: " + rel;
    return false;
  }
  if (std::filesystem::is_directory(st)) {
    err = "not a file: " + rel;
    return false;
  }

  const bool removed = std::filesystem::remove(p, ec);
  if (ec) {
    err = sys_err("delete failed", ec);
    return false;
  }
  if (!removed) {
    err = "delete failed: " + rel;
    return false;
  }
  return true;
}

bool delete_folder(const std::string& rel, std::string& err) {
  err.clear();
  std::filesystem::path p;
  if (!resolve_impl(rel, /*allow_empty=*/false, p, err)) return false;

  std::error_code ec;
  const std::filesystem::file_status st = std::filesystem::symlink_status(p, ec);
  if (ec) {
    if (is_not_found(ec)) {
      err = "folder not found: " + rel;
      return false;
    }
    err = sys_err("cannot stat", ec);
    return false;
  }
  if (!std::filesystem::exists(st)) {
    err = "folder not found: " + rel;
    return false;
  }
  if (!std::filesystem::is_directory(st)) {
    err = "not a folder: " + rel;
    return false;
  }

  // Non-recursive: the sUNC filesystem test only ever deletes folders it has already
  // emptied (program.lua 2513, 2559, 2693), so a non-empty folder is an error and a
  // typo cannot wipe a populated directory.
  const bool removed = std::filesystem::remove(p, ec);
  if (ec) {
    err = sys_err("delete folder failed", ec);
    return false;
  }
  if (!removed) {
    err = "delete folder failed: " + rel;
    return false;
  }
  return true;
}

bool make_folder(const std::string& rel, std::string& err) {
  err.clear();
  std::filesystem::path p;
  if (!resolve_impl(rel, /*allow_empty=*/false, p, err)) return false;

  std::error_code ec;
  std::filesystem::create_directories(p, ec);
  if (!ec) return true;

  // Existing folder is success: the test deletes "meow" before recreating it, so the
  // existing-folder case is unconstrained; idempotent is what scripts expect.
  std::error_code ec2;
  if (std::filesystem::is_directory(p, ec2)) return true;

  err = sys_err("cannot create folder", ec);
  return false;
}

bool list_dir(const std::string& rel, std::vector<std::string>& out, std::string& err) {
  err.clear();
  out.clear();
  std::filesystem::path p;
  if (!resolve_impl(rel, /*allow_empty=*/true, p, err)) return false;

  std::wstring native;
  std::string prefix;
  if (!normalize_rel(rel, /*allow_empty=*/true, native, prefix, err)) return false;

  std::error_code ec;
  if (!std::filesystem::is_directory(p, ec)) {
    if (ec) {
      if (is_not_found(ec)) {
        err = "folder not found: " + rel;
        return false;
      }
      err = sys_err("cannot stat", ec);
      return false;
    }
    err = "not a folder: " + rel;
    return false;
  }

  std::filesystem::directory_iterator it(p, ec);
  if (ec) {
    err = sys_err("cannot list folder", ec);
    return false;
  }
  const std::filesystem::directory_iterator end;
  for (; it != end; it.increment(ec)) {
    if (ec) break;
    std::error_code sec;
    const std::filesystem::file_status st = it->symlink_status(sec);
    if (sec) continue;
    // A reparse child could never be resolved again, so it is not advertised.
    if (std::filesystem::is_symlink(st)) continue;

    std::string name;
    if (!wide_to_utf8(it->path().filename().wstring(), name)) {
      err = "entry name is not valid UTF-8";
      return false;
    }
    out.push_back(prefix.empty() ? name : prefix + "/" + name);
  }
  if (ec) {
    err = sys_err("cannot list folder", ec);
    return false;
  }

  std::sort(out.begin(), out.end());
  return true;
}

}  // namespace rbx::fsbridge
