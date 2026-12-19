// file: src/core/websocket_client.cpp — WinHTTP WebSocket client for rbxexec.
//
// *winhttp.lib is never linked.* Every entry point is resolved from
// winhttp.dll with LoadLibraryW + GetProcAddress on first use, so the module
// carries no import descriptor for winhttp and works in a process where the
// DLL was never loaded.
//
// Threading model: one receiver thread per socket blocked in
// WinHttpWebSocketReceive, one mutex-guarded event queue drained by poll().
// Shutdown closes the websocket handle out from under the receiver, which is
// the documented way to cancel a pending receive.
//
// Gotchas that are load-bearing here:
//  * WinHttpWebSocketReceive does not honour the session receive timeout; a
//    blocked receive only ends when data arrives or the handle is closed.
//  * WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET must be set on the *request* handle
//    before WinHttpSendRequest, with a null buffer and zero length.
//  * A *_MESSAGE_BUFFER_TYPE chunk is either the whole message or the last
//    fragment of it — fragments accumulate until one of those arrives.
//  * WinHttpWebSocketClose does not free the handle; WinHttpCloseHandle does.

#include "core/websocket_client.hpp"

#include <windows.h>
#include <winhttp.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <deque>
#include <mutex>
#include <new>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

namespace rbx::ws {
namespace {

constexpr size_t kRecvChunk = 64u * 1024u;
constexpr size_t kSendChunk = 64u * 1024u;
constexpr size_t kMaxMessageBytes = 64u * 1024u * 1024u;
constexpr size_t kMaxQueuedEvents = 4096u;
constexpr size_t kMaxQueuedBytes = 32u * 1024u * 1024u;
constexpr DWORD kTimeoutMs = 5000;

// ---------------------------------------------------------------------------
// winhttp.dll entry points, typed exactly as winhttp.h declares them
// ---------------------------------------------------------------------------
using FnWinHttpOpen = HINTERNET(WINAPI*)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
using FnWinHttpConnect = HINTERNET(WINAPI*)(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
using FnWinHttpOpenRequest = HINTERNET(WINAPI*)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR*, DWORD);
using FnWinHttpSetOption = BOOL(WINAPI*)(HINTERNET, DWORD, LPVOID, DWORD);
using FnWinHttpSetTimeouts = BOOL(WINAPI*)(HINTERNET, int, int, int, int);
using FnWinHttpSendRequest = BOOL(WINAPI*)(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
using FnWinHttpReceiveResponse = BOOL(WINAPI*)(HINTERNET, LPVOID);
using FnWinHttpQueryHeaders = BOOL(WINAPI*)(HINTERNET, DWORD, LPCWSTR, LPVOID, LPDWORD, LPDWORD);
using FnWinHttpWebSocketCompleteUpgrade = HINTERNET(WINAPI*)(HINTERNET, DWORD_PTR);
using FnWinHttpWebSocketSend = DWORD(WINAPI*)(HINTERNET, WINHTTP_WEB_SOCKET_BUFFER_TYPE, PVOID, DWORD);
using FnWinHttpWebSocketReceive = DWORD(WINAPI*)(HINTERNET, PVOID, DWORD, DWORD*, WINHTTP_WEB_SOCKET_BUFFER_TYPE*);
using FnWinHttpWebSocketClose = DWORD(WINAPI*)(HINTERNET, USHORT, PVOID, DWORD);
using FnWinHttpWebSocketShutdown = DWORD(WINAPI*)(HINTERNET, USHORT, PVOID, DWORD);
using FnWinHttpWebSocketQueryCloseStatus = DWORD(WINAPI*)(HINTERNET, USHORT*, PVOID, DWORD, DWORD*);
using FnWinHttpCloseHandle = BOOL(WINAPI*)(HINTERNET);

// ---------------------------------------------------------------------------
// small string helpers
// ---------------------------------------------------------------------------
std::string wide_to_utf8(std::wstring_view in) {
    if (in.empty()) return {};
    const int need = WideCharToMultiByte(CP_UTF8, 0, in.data(), static_cast<int>(in.size()), nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(static_cast<size_t>(need), '\0');
    const int wrote = WideCharToMultiByte(CP_UTF8, 0, in.data(), static_cast<int>(in.size()), out.data(), need, nullptr, nullptr);
    if (wrote <= 0) return {};
    out.resize(static_cast<size_t>(wrote));
    return out;
}

bool utf8_to_wide(const std::string& in, std::wstring& out) {
    out.clear();
    if (in.empty()) return true;
    const int need = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, in.data(), static_cast<int>(in.size()), nullptr, 0);
    if (need <= 0) return false;
    out.resize(static_cast<size_t>(need));
    const int wrote = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, in.data(), static_cast<int>(in.size()),
                                          out.data(), need);
    if (wrote <= 0) {
        out.clear();
        return false;
    }
    out.resize(static_cast<size_t>(wrote));
    return true;
}

// Strict RFC 3629 check. A text frame that is not valid UTF-8 is a protocol
// error (peer answers 1007), so it is rejected before it reaches the wire.
bool utf8_valid(const std::string& s, size_t& bad_at) {
    const size_t n = s.size();
    const auto* p = reinterpret_cast<const unsigned char*>(s.data());
    size_t i = 0;
    while (i < n) {
        const unsigned char c = p[i];
        if (c < 0x80) {
            ++i;
            continue;
        }
        size_t len = 0;
        uint32_t cp = 0;
        if ((c & 0xE0) == 0xC0) {
            len = 2;
            cp = c & 0x1F;
        } else if ((c & 0xF0) == 0xE0) {
            len = 3;
            cp = c & 0x0F;
        } else if ((c & 0xF8) == 0xF0) {
            len = 4;
            cp = c & 0x07;
        } else {
            bad_at = i;
            return false;
        }
        if (i + len > n) {
            bad_at = i;
            return false;
        }
        for (size_t k = 1; k < len; ++k) {
            if ((p[i + k] & 0xC0) != 0x80) {
                bad_at = i + k;
                return false;
            }
            cp = (cp << 6) | (p[i + k] & 0x3F);
        }
        if ((len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) || (len == 4 && cp < 0x10000)) {
            bad_at = i;  // overlong
            return false;
        }
        if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
            bad_at = i;  // out of range / surrogate
            return false;
        }
        i += len;
    }
    return true;
}

std::string system_message(DWORD code) {
    LPWSTR buf = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                             nullptr, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                             reinterpret_cast<LPWSTR>(&buf), 0, nullptr);
    std::string out;
    if (n > 0 && buf) {
        out = wide_to_utf8(std::wstring_view(buf, n));
        while (!out.empty()) {
            const char c = out.back();
            if (c == '\r' || c == '\n' || c == ' ' || c == '\t' || c == '.') out.pop_back();
            else break;
        }
    }
    if (buf) LocalFree(buf);
    return out;
}

std::string err_text_plain(const char* what, DWORD code) {
    std::string msg = system_message(code);
    std::string out(what);
    out += " failed: ";
    out += std::to_string(static_cast<unsigned long>(code));
    if (!msg.empty()) {
        out += " (";
        out += msg;
        out += ")";
    }
    return out;
}

// ---------------------------------------------------------------------------
// lazy loader
// ---------------------------------------------------------------------------
struct WinHttpApi {
    HMODULE mod = nullptr;
    FnWinHttpOpen open = nullptr;
    FnWinHttpConnect connect = nullptr;
    FnWinHttpOpenRequest open_request = nullptr;
    FnWinHttpSetOption set_option = nullptr;
    FnWinHttpSetTimeouts set_timeouts = nullptr;
    FnWinHttpSendRequest send_request = nullptr;
    FnWinHttpReceiveResponse receive_response = nullptr;
    FnWinHttpQueryHeaders query_headers = nullptr;
    FnWinHttpWebSocketCompleteUpgrade complete_upgrade = nullptr;
    FnWinHttpWebSocketSend ws_send = nullptr;
    FnWinHttpWebSocketReceive ws_receive = nullptr;
    FnWinHttpWebSocketClose ws_close = nullptr;
    FnWinHttpWebSocketShutdown ws_shutdown = nullptr;
    FnWinHttpWebSocketQueryCloseStatus ws_query_close = nullptr;
    FnWinHttpCloseHandle close_handle = nullptr;
    std::string load_error;

    bool ready() const {
        return mod != nullptr && open && connect && open_request && set_option && set_timeouts && send_request &&
               receive_response && query_headers && complete_upgrade && ws_send && ws_receive && ws_close &&
               ws_shutdown && ws_query_close && close_handle;
    }
};

WinHttpApi load_winhttp() {
    WinHttpApi w;

    // Load from System32 by full path first: a winhttp.dll dropped next to the
    // host executable must never win the search order.
    wchar_t sysdir[MAX_PATH] = {};
    const UINT len = GetSystemDirectoryW(sysdir, MAX_PATH);
    if (len > 0 && len < static_cast<UINT>(MAX_PATH)) {
        std::wstring full(sysdir, len);
        full += L"\\winhttp.dll";
        w.mod = LoadLibraryW(full.c_str());
    }
    if (!w.mod) w.mod = LoadLibraryW(L"winhttp.dll");
    if (!w.mod) {
        w.load_error = err_text_plain("LoadLibraryW(winhttp.dll)", GetLastError());
        return w;
    }

    std::string missing;
    auto bind = [&](auto& slot, const char* name) {
        slot = reinterpret_cast<std::decay_t<decltype(slot)>>(reinterpret_cast<void*>(GetProcAddress(w.mod, name)));
        if (!slot) {
            if (!missing.empty()) missing += ", ";
            missing += name;
        }
    };

    bind(w.open, "WinHttpOpen");
    bind(w.connect, "WinHttpConnect");
    bind(w.open_request, "WinHttpOpenRequest");
    bind(w.set_option, "WinHttpSetOption");
    bind(w.set_timeouts, "WinHttpSetTimeouts");
    bind(w.send_request, "WinHttpSendRequest");
    bind(w.receive_response, "WinHttpReceiveResponse");
    bind(w.query_headers, "WinHttpQueryHeaders");
    bind(w.complete_upgrade, "WinHttpWebSocketCompleteUpgrade");
    bind(w.ws_send, "WinHttpWebSocketSend");
    bind(w.ws_receive, "WinHttpWebSocketReceive");
    bind(w.ws_close, "WinHttpWebSocketClose");
    bind(w.ws_shutdown, "WinHttpWebSocketShutdown");
    bind(w.ws_query_close, "WinHttpWebSocketQueryCloseStatus");
    bind(w.close_handle, "WinHttpCloseHandle");

    if (!missing.empty()) {
        w.load_error = "winhttp.dll is missing exports: " + missing;
        FreeLibrary(w.mod);
        w.mod = nullptr;
    }
    return w;
}

// rbxexec.dll is manual-mapped: the image never runs namespace-scope dynamic
// initializers and a function-local magic static's guard is never initialized
// (src/common/scan.cpp documents the rule). A `static const WinHttpApi api`
// here returned zeroed storage in the live client - ready() false with an empty
// load_error, surfacing as "winhttp.dll is unavailable". Raw storage + an atomic
// gate builds the table on first use with no CRT help.
alignas(WinHttpApi) unsigned char g_api_storage[sizeof(WinHttpApi)];
std::atomic<int> g_api_state{0};  // 0 empty, 1 building, 2 ready

const WinHttpApi* winhttp_api() {
    int s = g_api_state.load(std::memory_order_acquire);
    if (s != 2) {
        int expected = 0;
        if (g_api_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
            new (g_api_storage) WinHttpApi(load_winhttp());
            g_api_state.store(2, std::memory_order_release);
        } else {
            while (g_api_state.load(std::memory_order_acquire) != 2) YieldProcessor();
        }
    }
    return reinterpret_cast<const WinHttpApi*>(g_api_storage);
}

// WinHTTP error codes (12001+) live in winhttp.dll's own message table, so the
// module handle is tried before the system table.
std::string winhttp_message(const WinHttpApi& api, DWORD code) {
    if (api.mod) {
        LPWSTR buf = nullptr;
        const DWORD n = FormatMessageW(
            FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, api.mod,
            code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), reinterpret_cast<LPWSTR>(&buf), 0, nullptr);
        std::string out;
        if (n > 0 && buf) {
            out = wide_to_utf8(std::wstring_view(buf, n));
            while (!out.empty()) {
                const char c = out.back();
                if (c == '\r' || c == '\n' || c == ' ' || c == '\t' || c == '.') out.pop_back();
                else break;
            }
        }
        if (buf) LocalFree(buf);
        if (!out.empty()) return out;
    }
    return system_message(code);
}

std::string err_text(const WinHttpApi& api, const char* what, DWORD code) {
    std::string msg = winhttp_message(api, code);
    std::string out(what);
    out += " failed: ";
    out += std::to_string(static_cast<unsigned long>(code));
    if (!msg.empty()) {
        out += " (";
        out += msg;
        out += ")";
    }
    return out;
}

unsigned short normalize_close_code(int code) {
    if (code >= 1000 && code <= 1014 && code != 1004 && code != 1005 && code != 1006) return static_cast<unsigned short>(code);
    if (code >= 3000 && code <= 4999) return static_cast<unsigned short>(code);
    return static_cast<unsigned short>(WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS);
}

// Close reasons are capped at 123 bytes and must stay valid UTF-8.
std::string clamp_close_reason(const std::string& reason) {
    if (reason.size() <= WINHTTP_WEB_SOCKET_MAX_CLOSE_REASON_LENGTH) return reason;
    std::string out = reason.substr(0, WINHTTP_WEB_SOCKET_MAX_CLOSE_REASON_LENGTH);
    while (!out.empty() && (static_cast<unsigned char>(out.back()) & 0xC0) == 0x80) out.pop_back();
    if (!out.empty() && static_cast<unsigned char>(out.back()) >= 0xC0) out.pop_back();
    return out;
}

// Case-insensitive ASCII prefix test for scheme checks on a Location header.
bool ci_starts_with(const std::string& text, const char* prefix) {
    size_t i = 0;
    for (; prefix[i] != '\0'; ++i) {
        if (i >= text.size()) return false;
        unsigned char a = static_cast<unsigned char>(text[i]);
        unsigned char b = static_cast<unsigned char>(prefix[i]);
        if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a + 32);
        if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b + 32);
        if (a != b) return false;
    }
    return true;
}

std::string origin_of(const ParsedUrl& cur) {
    std::string host = wide_to_utf8(cur.host);
    if (host.find(':') != std::string::npos && (host.empty() || host.front() != '[')) {
        host = "[" + host + "]";
    }
    std::string origin = std::string(cur.secure ? "wss://" : "ws://") + host;
    const unsigned short default_port = cur.secure ? 443 : 80;
    if (cur.port != default_port) origin += ":" + std::to_string(static_cast<unsigned long>(cur.port));
    return origin;
}

// Turn a 3xx Location header from an upgrade request into the next ws:// or
// wss:// URL. http(s) map to ws(s); protocol-relative and path-relative targets
// resolve against the current origin. The live test server (suncws.numelon.com)
// answers the upgrade with 301 -> https://twss.sunc.io/, so this is the path the
// official WebSocket.connect test takes. A wss->ws downgrade is refused by the
// caller before the next hop is opened.
std::string resolve_redirect(const ParsedUrl& cur, const std::string& location, std::string& err) {
    err.clear();
    size_t begin = 0;
    size_t end = location.size();
    const auto is_space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (begin < end && is_space(location[begin])) ++begin;
    while (end > begin && is_space(location[end - 1])) --end;
    const std::string loc = location.substr(begin, end - begin);
    if (loc.empty()) {
        err = "websocket redirect has an empty Location header";
        return {};
    }
    if (ci_starts_with(loc, "wss://") || ci_starts_with(loc, "ws://")) return loc;
    if (ci_starts_with(loc, "https://")) return "wss://" + loc.substr(8);
    if (ci_starts_with(loc, "http://")) return "ws://" + loc.substr(7);

    const std::string origin = origin_of(cur);
    if (loc.rfind("//", 0) == 0) return std::string(cur.secure ? "wss:" : "ws:") + loc;
    if (loc.front() == '/') return origin + loc;

    std::string path = wide_to_utf8(cur.path);
    if (path.empty()) path = "/";
    if (loc.front() == '?') return origin + path + loc;
    const size_t slash = path.rfind('/');
    const std::string base = slash == std::string::npos ? std::string("/") : path.substr(0, slash + 1);
    return origin + base + loc;
}

}  // namespace

// ---------------------------------------------------------------------------
// parse_url
// ---------------------------------------------------------------------------
bool parse_url(const std::string& url, ParsedUrl& out, std::string& err) {
    out = ParsedUrl{};
    err.clear();

    const size_t scheme_end = url.find("://");
    if (scheme_end == std::string::npos) {
        err = "url is missing a scheme (expected ws:// or wss://)";
        return false;
    }

    std::string scheme = url.substr(0, scheme_end);
    for (char& c : scheme) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (scheme != "ws" && scheme != "wss") {
        err = "unsupported scheme '" + url.substr(0, scheme_end) + "' (only ws:// and wss://)";
        return false;
    }

    const std::string rest = url.substr(scheme_end + 3);
    if (rest.empty()) {
        err = "url has no host";
        return false;
    }

    for (size_t i = 0; i < rest.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(rest[i]);
        if (c <= 0x20 || c == 0x7F) {
            err = "url contains a space or control byte at offset " + std::to_string(scheme_end + 3 + i);
            return false;
        }
    }
    if (rest.find('#') != std::string::npos) {
        err = "url must not carry a fragment ('#')";
        return false;
    }

    const size_t slash = rest.find('/');
    const size_t query = rest.find('?');
    size_t cut = rest.size();
    if (slash != std::string::npos) cut = std::min(cut, slash);
    if (query != std::string::npos) cut = std::min(cut, query);

    const std::string authority = rest.substr(0, cut);
    const std::string tail = rest.substr(cut);
    if (authority.empty()) {
        err = "url has no host";
        return false;
    }
    if (authority.find('@') != std::string::npos) {
        err = "userinfo is not supported in a websocket url";
        return false;
    }

    std::string host;
    std::string port_text;
    bool has_port = false;

    if (authority.front() == '[') {
        const size_t close_br = authority.find(']');
        if (close_br == std::string::npos) {
            err = "ipv6 literal is missing its closing ']'";
            return false;
        }
        host = authority.substr(1, close_br - 1);
        if (host.find(':') == std::string::npos) {
            err = "malformed ipv6 literal";
            return false;
        }
        const std::string after = authority.substr(close_br + 1);
        if (!after.empty()) {
            if (after.front() != ':') {
                err = "unexpected text after the ipv6 literal";
                return false;
            }
            has_port = true;
            port_text = after.substr(1);
        }
    } else {
        const size_t colon = authority.find(':');
        if (colon == std::string::npos) {
            host = authority;
        } else {
            if (authority.find(':', colon + 1) != std::string::npos) {
                err = "ipv6 literals must be bracketed";
                return false;
            }
            host = authority.substr(0, colon);
            has_port = true;
            port_text = authority.substr(colon + 1);
        }
    }

    if (host.empty()) {
        err = "url has no host";
        return false;
    }

    for (const char ch : host) {
        const unsigned char c = static_cast<unsigned char>(ch);
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
                        c == '.' || c == '_' || c == '~' || c == '%' || c == ':';
        if (!ok) {
            err = std::string("invalid character in host: '") + ch + "'";
            return false;
        }
    }

    unsigned short port = (scheme == "wss") ? 443 : 80;
    if (has_port) {
        if (port_text.empty()) {
            err = "url has an empty port after ':'";
            return false;
        }
        if (port_text.size() > 5) {
            err = "port out of range: " + port_text;
            return false;
        }
        unsigned long value = 0;
        for (const char ch : port_text) {
            if (ch < '0' || ch > '9') {
                err = "port is not numeric: " + port_text;
                return false;
            }
            value = value * 10u + static_cast<unsigned long>(ch - '0');
        }
        if (value == 0 || value > 65535ul) {
            err = "port out of range: " + port_text;
            return false;
        }
        port = static_cast<unsigned short>(value);
    }

    std::string path;
    if (tail.empty()) path = "/";
    else if (tail.front() == '?') path = "/" + tail;
    else path = tail;

    if (!utf8_to_wide(host, out.host)) {
        err = "host is not valid UTF-8";
        return false;
    }
    if (!utf8_to_wide(path, out.path)) {
        err = "path is not valid UTF-8";
        return false;
    }
    out.secure = (scheme == "wss");
    out.port = port;
    return true;
}

// ---------------------------------------------------------------------------
// implementation state
// ---------------------------------------------------------------------------
struct Socket::Impl {
    const WinHttpApi* api = nullptr;
    HINTERNET session = nullptr;
    HINTERNET connection = nullptr;
    HINTERNET ws = nullptr;

    std::thread rx;
    std::mutex send_mu;   // serialises sends and guards the handle during send
    std::mutex life_mu;   // serialises teardown
    std::mutex q_mu;      // guards q / queued_bytes
    std::deque<Event> q;
    size_t queued_bytes = 0;

    std::atomic<bool> open{false};
    std::atomic<bool> stop{false};
    bool torn_down = false;

    bool push(Event ev);
    void queue_overflow();
    void receive_loop();
};

bool Socket::Impl::push(Event ev) {
    std::lock_guard<std::mutex> lk(q_mu);
    if (q.size() >= kMaxQueuedEvents || queued_bytes + ev.data.size() > kMaxQueuedBytes) return false;
    queued_bytes += ev.data.size();
    q.push_back(std::move(ev));
    return true;
}

// A consumer that stops polling would otherwise grow the queue without bound
// inside the game process. Drop the backlog, leave one diagnostic event, and
// retire the socket.
void Socket::Impl::queue_overflow() {
    {
        std::lock_guard<std::mutex> lk(q_mu);
        q.clear();
        queued_bytes = 0;
        Event ev;
        ev.kind = Event::Kind::Error;
        ev.data = "receive queue overflow: consumer stopped polling, socket retired";
        ev.code = static_cast<int>(ERROR_NOT_ENOUGH_MEMORY);
        queued_bytes = ev.data.size();
        q.push_back(std::move(ev));
    }
    open.store(false, std::memory_order_release);
}

void Socket::Impl::receive_loop() {
    if (!api || !api->ws_receive) return;

    std::vector<char> buf(kRecvChunk);
    std::string acc;
    acc.reserve(kRecvChunk);

    for (;;) {
        if (stop.load(std::memory_order_acquire)) return;

        DWORD got = 0;
        WINHTTP_WEB_SOCKET_BUFFER_TYPE type = WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;
        const DWORD status = api->ws_receive(ws, buf.data(), static_cast<DWORD>(buf.size()), &got, &type);

        if (status != ERROR_SUCCESS) {
            if (stop.load(std::memory_order_acquire)) return;  // our own close() pulled the handle
            if (status == ERROR_WINHTTP_OPERATION_CANCELLED || status == ERROR_INVALID_HANDLE) return;
            Event ev;
            ev.kind = Event::Kind::Error;
            ev.data = err_text(*api, "WinHttpWebSocketReceive", status);
            ev.code = static_cast<int>(status);
            push(std::move(ev));
            open.store(false, std::memory_order_release);
            return;
        }

        if (type == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE) {
            // Close frame on the wire: big-endian uint16 status, then UTF-8
            // reason. WinHTTP reports the CLOSE buffer with dwBytesRead == 0
            // and leaves the payload to WinHttpWebSocketQueryCloseStatus; the
            // inline parse below covers builds that hand the payload back in
            // the receive buffer instead.
            int code = static_cast<int>(WINHTTP_WEB_SOCKET_EMPTY_CLOSE_STATUS);
            std::string reason;
            if (got >= 2) {
                code = static_cast<int>((static_cast<unsigned>(static_cast<unsigned char>(buf[0])) << 8) |
                                        static_cast<unsigned>(static_cast<unsigned char>(buf[1])));
                if (got > 2) reason.assign(buf.data() + 2, static_cast<size_t>(got) - 2);
            } else if (api->ws_query_close) {
                USHORT status = 0;
                DWORD consumed = 0;
                char reason_buf[WINHTTP_WEB_SOCKET_MAX_CLOSE_REASON_LENGTH + 1] = {};
                const DWORD q = api->ws_query_close(ws, &status, reason_buf,
                                                    WINHTTP_WEB_SOCKET_MAX_CLOSE_REASON_LENGTH, &consumed);
                if (q == ERROR_SUCCESS && consumed <= WINHTTP_WEB_SOCKET_MAX_CLOSE_REASON_LENGTH) {
                    code = static_cast<int>(status);
                    reason.assign(reason_buf, static_cast<size_t>(consumed));
                }
            }
            Event ev;
            ev.kind = Event::Kind::Closed;
            ev.data = std::move(reason);
            ev.code = code;
            push(std::move(ev));
            open.store(false, std::memory_order_release);
            return;
        }

        if (got > 0) acc.append(buf.data(), static_cast<size_t>(got));

        if (type == WINHTTP_WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE ||
            type == WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE) {
            if (acc.size() > kMaxMessageBytes) {
                Event ev;
                ev.kind = Event::Kind::Error;
                ev.data = "websocket message exceeded the 64 MiB reassembly limit";
                ev.code = static_cast<int>(ERROR_NOT_ENOUGH_MEMORY);
                push(std::move(ev));
                open.store(false, std::memory_order_release);
                return;
            }
            continue;
        }

        // BINARY_MESSAGE / UTF8_MESSAGE: whole message, or its final fragment.
        Event ev;
        ev.kind = Event::Kind::Message;
        ev.data = std::move(acc);
        ev.code = 0;
        acc.clear();
        acc.reserve(kRecvChunk);
        if (!push(std::move(ev))) {
            queue_overflow();
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// Socket
// ---------------------------------------------------------------------------
Socket::Socket() : impl_(std::make_unique<Impl>()) {}

Socket::~Socket() {
    if (!impl_) return;
    std::string ignored;
    close(static_cast<int>(WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS), std::string(), ignored);
}

std::shared_ptr<Socket> Socket::connect(const std::string& url, std::string& err) {
    err.clear();
    try {
        constexpr int kMaxRedirects = 5;
        std::string current = url;
        std::shared_ptr<Socket> self;
        bool initial_secure = false;

        for (int hop = 0;; ++hop) {
            ParsedUrl parsed;
            if (!parse_url(current, parsed, err)) return nullptr;
            if (hop == 0) {
                initial_secure = parsed.secure;
            } else if (initial_secure && !parsed.secure) {
                err = "websocket connect failed: refusing wss:// -> ws:// redirect";
                return nullptr;
            }

            const WinHttpApi& api = *winhttp_api();
            if (!api.ready()) {
                err = api.load_error.empty() ? std::string("winhttp.dll is unavailable") : api.load_error;
                return nullptr;
            }

            // The shared_ptr owns teardown from here on: every early return below
            // runs ~Socket, which closes whatever handles were already opened.
            if (!self) {
                self.reset(new Socket());
                self->impl_->api = &api;
            }
            Impl& d = *self->impl_;

            d.session = api.open(L"rbxexec/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME,
                                 WINHTTP_NO_PROXY_BYPASS, 0);
            if (!d.session) {
                err = err_text(api, "WinHttpOpen", GetLastError());
                return nullptr;
            }
            api.set_timeouts(d.session, static_cast<int>(kTimeoutMs), static_cast<int>(kTimeoutMs),
                             static_cast<int>(kTimeoutMs), static_cast<int>(kTimeoutMs));

            d.connection = api.connect(d.session, parsed.host.c_str(), static_cast<INTERNET_PORT>(parsed.port), 0);
            if (!d.connection) {
                err = err_text(api, "WinHttpConnect", GetLastError());
                return nullptr;
            }

            HINTERNET request = api.open_request(d.connection, L"GET", parsed.path.c_str(), nullptr, nullptr, nullptr,
                                                 parsed.secure ? WINHTTP_FLAG_SECURE : 0);
            if (!request) {
                err = err_text(api, "WinHttpOpenRequest", GetLastError());
                return nullptr;
            }

            // The request handle is closed by hand on success and by this guard on
            // every failure path below.
            struct RequestGuard {
                FnWinHttpCloseHandle close = nullptr;
                HINTERNET handle = nullptr;
                ~RequestGuard() {
                    if (handle && close) close(handle);
                }
            } guard{api.close_handle, request};

            // WinHTTP must never follow an upgrade redirect behind our back (the
            // upgraded socket would target the old request's connection). 3xx is
            // answered to this code and the Location target is re-opened in the
            // next loop iteration with a fresh session/connection/request.
            DWORD redirect = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
            api.set_option(request, WINHTTP_OPTION_REDIRECT_POLICY, &redirect, sizeof(redirect));

            if (!api.set_option(request, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0)) {
                err = err_text(api, "WinHttpSetOption(WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET)", GetLastError());
                return nullptr;
            }

            if (!api.send_request(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
                err = err_text(api, "WinHttpSendRequest", GetLastError());
                return nullptr;
            }
            if (!api.receive_response(request, nullptr)) {
                err = err_text(api, "WinHttpReceiveResponse", GetLastError());
                return nullptr;
            }

            DWORD status_code = 0;
            DWORD status_size = sizeof(status_code);
            if (!api.query_headers(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                                   &status_code, &status_size, WINHTTP_NO_HEADER_INDEX)) {
                err = err_text(api, "WinHttpQueryHeaders(status)", GetLastError());
                return nullptr;
            }

            const bool is_redirect = status_code == 301 || status_code == 302 || status_code == 303 ||
                                     status_code == 307 || status_code == 308;
            if (is_redirect) {
                if (hop >= kMaxRedirects) {
                    err = "websocket connect failed: more than " + std::to_string(kMaxRedirects) + " redirects";
                    return nullptr;
                }

                // Size probe -> sized read. WinHttpQueryHeaders returns
                // ERROR_INSUFFICIENT_BUFFER and the byte count (including the
                // terminating null) when the buffer is null/zero.
                DWORD location_bytes = 0;
                SetLastError(0);
                const BOOL probed = api.query_headers(request, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX,
                                                      nullptr, &location_bytes, WINHTTP_NO_HEADER_INDEX);
                if (probed) {
                    err = "websocket redirect has no Location header";
                    return nullptr;
                }
                const DWORD probe_error = GetLastError();
                if (probe_error != ERROR_INSUFFICIENT_BUFFER || location_bytes == 0) {
                    err = err_text(api, "WinHttpQueryHeaders(Location)", probe_error);
                    return nullptr;
                }
                std::wstring location(static_cast<size_t>(location_bytes / sizeof(wchar_t)) + 1, L'\0');
                DWORD location_size = static_cast<DWORD>(location.size() * sizeof(wchar_t));
                if (!api.query_headers(request, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX, location.data(),
                                       &location_size, WINHTTP_NO_HEADER_INDEX)) {
                    err = err_text(api, "WinHttpQueryHeaders(Location)", GetLastError());
                    return nullptr;
                }
                size_t wlen = location_size / sizeof(wchar_t);
                while (wlen > 0 && location[wlen - 1] == L'\0') --wlen;
                location.resize(wlen);

                std::string next = resolve_redirect(parsed, wide_to_utf8(location), err);
                if (next.empty()) return nullptr;

                // Drop this hop's handles before the next one is opened.
                guard.handle = nullptr;
                api.close_handle(request);
                api.close_handle(d.connection);
                d.connection = nullptr;
                api.close_handle(d.session);
                d.session = nullptr;
                current = next;
                continue;
            }

            if (status_code != 101) {
                err = "websocket upgrade refused: HTTP " + std::to_string(static_cast<unsigned long>(status_code));
                return nullptr;
            }

            d.ws = api.complete_upgrade(request, 0);
            const DWORD upgrade_error = GetLastError();
            api.close_handle(request);
            guard.handle = nullptr;
            if (!d.ws) {
                err = err_text(api, "WinHttpWebSocketCompleteUpgrade", upgrade_error);
                return nullptr;
            }

            d.open.store(true, std::memory_order_release);
            d.rx = std::thread([&d] { d.receive_loop(); });
            return self;
        }
    } catch (const std::exception& e) {
        err = std::string("websocket connect failed: ") + e.what();
        return nullptr;
    } catch (...) {
        err = "websocket connect failed: unknown exception";
        return nullptr;
    }
}

bool Socket::send_text(const std::string& data, std::string& err) {
    err.clear();
    if (!impl_) {
        err = "socket is not initialised";
        return false;
    }
    Impl& d = *impl_;
    if (!d.open.load(std::memory_order_acquire)) {
        err = "socket is not open";
        return false;
    }
    if (data.size() > 0xFFFFFFFFull) {
        err = "payload exceeds the 4 GiB single-message limit";
        return false;
    }
    size_t bad_at = 0;
    if (!utf8_valid(data, bad_at)) {
        err = "payload is not valid UTF-8 (offset " + std::to_string(bad_at) + "); a text frame must be UTF-8";
        return false;
    }

    std::lock_guard<std::mutex> lk(d.send_mu);
    if (!d.open.load(std::memory_order_acquire) || !d.ws) {
        err = "socket is not open";
        return false;
    }

    DWORD status = ERROR_SUCCESS;
    if (data.size() <= kSendChunk) {
        status = d.api->ws_send(d.ws, WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
                                data.empty() ? static_cast<PVOID>(const_cast<char*>(""))
                                             : static_cast<PVOID>(const_cast<char*>(data.data())),
                                static_cast<DWORD>(data.size()));
    } else {
        // Large payload: WinHTTP takes one frame per call, so the message goes
        // out as fragments and is terminated by a UTF8_MESSAGE chunk.
        size_t offset = 0;
        while (offset < data.size()) {
            const size_t chunk = std::min(kSendChunk, data.size() - offset);
            const bool last = (offset + chunk) == data.size();
            status = d.api->ws_send(d.ws,
                                    last ? WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE
                                         : WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE,
                                    static_cast<PVOID>(const_cast<char*>(data.data() + offset)),
                                    static_cast<DWORD>(chunk));
            if (status != ERROR_SUCCESS) break;
            offset += chunk;
        }
    }

    if (status != ERROR_SUCCESS) {
        err = err_text(*d.api, "WinHttpWebSocketSend", status);
        if (status == ERROR_INVALID_HANDLE || status == ERROR_WINHTTP_OPERATION_CANCELLED ||
            status == ERROR_INVALID_OPERATION) {
            d.open.store(false, std::memory_order_release);
        }
        return false;
    }
    return true;
}

bool Socket::close(int code, const std::string& reason, std::string& err) {
    err.clear();
    if (!impl_) return true;
    Impl& d = *impl_;
    try {
        std::lock_guard<std::mutex> send_lk(d.send_mu);  // no send may race the handle teardown
        std::lock_guard<std::mutex> life_lk(d.life_mu);
        if (d.torn_down) return true;
        d.torn_down = true;

        const bool was_open = d.open.exchange(false, std::memory_order_acq_rel);
        d.stop.store(true, std::memory_order_release);

        if (d.ws) {
            if (was_open && d.api && d.api->ws_close) {
                const std::string trimmed = clamp_close_reason(reason);
                d.api->ws_close(d.ws, normalize_close_code(code),
                                trimmed.empty() ? nullptr : static_cast<PVOID>(const_cast<char*>(trimmed.data())),
                                static_cast<DWORD>(trimmed.size()));
            }
            if (d.api && d.api->close_handle) d.api->close_handle(d.ws);  // cancels a blocked receive
            d.ws = nullptr;
        }

        if (d.rx.joinable()) d.rx.join();
        if (d.connection) {
            d.api->close_handle(d.connection);
            d.connection = nullptr;
        }
        if (d.session) {
            d.api->close_handle(d.session);
            d.session = nullptr;
        }
        return true;
    } catch (...) {
        err = "websocket close failed";
        return false;
    }
}

bool Socket::poll(Event& ev) {
    if (!impl_) return false;
    Impl& d = *impl_;
    std::lock_guard<std::mutex> lk(d.q_mu);
    if (d.q.empty()) return false;
    d.queued_bytes -= std::min(d.queued_bytes, d.q.front().data.size());
    ev = std::move(d.q.front());
    d.q.pop_front();
    return true;
}

bool Socket::is_open() const {
    return impl_ && impl_->open.load(std::memory_order_acquire);
}

}  // namespace rbx::ws
