// file: tools/probe.cpp - talk to the executor pipe with hard timeouts
//
// Why not PowerShell: a nested powershell -File call takes seconds to start and
// can hang a test harness in ways that look exactly like a dead client. This is
// a 40 KB binary that opens the pipe, sends one line, and always exits.
//
//   rbxprobe --cmd ".state"
//   rbxprobe --cmd ".vmap" --timeout 5000 --pipe rbxexec
//
// exit 0 = reply complete, 2 = connected but no reply, 3 = no server, 4 = other
#include <windows.h>

#include <cstdio>
#include <string>
#include <vector>

int wmain(int argc, wchar_t** argv) {
    std::wstring pipe = L"rbxexec";
    std::wstring cmd = L".state";
    int timeout_ms = 5000;

    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--pipe" && i + 1 < argc) pipe = argv[++i];
        else if (a == L"--cmd" && i + 1 < argc) cmd = argv[++i];
        else if (a == L"--timeout" && i + 1 < argc) timeout_ms = _wtoi(argv[++i]);
    }

    std::wstring path = L"\\\\.\\pipe\\" + pipe;
    DWORD start = GetTickCount();
    HANDLE h = INVALID_HANDLE_VALUE;
    DWORD last = 0;
    for (;;) {
        h = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED, nullptr);
        if (h != INVALID_HANDLE_VALUE) break;
        last = GetLastError();
        if (last != ERROR_PIPE_BUSY && last != ERROR_FILE_NOT_FOUND) {
            wprintf(L"open failed (%lu)\n", last);
            return 4;
        }
        if (GetTickCount() - start > (DWORD)timeout_ms) {
            wprintf(L"no server within %d ms (err=%lu)\n", timeout_ms, last);
            return 3;
        }
        if (last == ERROR_PIPE_BUSY) WaitNamedPipeW(path.c_str(), 100);
        else Sleep(20);
    }

    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    OVERLAPPED ov{};
    ov.hEvent = ev;

    std::string line;
    for (wchar_t c : cmd) line.push_back((char)c);
    line.push_back('\n');

    DWORD wrote = 0;
    BOOL ok = WriteFile(h, line.data(), (DWORD)line.size(), &wrote, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        if (WaitForSingleObject(ev, timeout_ms) != WAIT_OBJECT_0) {
            wprintf(L"write timeout\n");
            CloseHandle(h);
            return 2;
        }
        GetOverlappedResult(h, &ov, &wrote, FALSE);
    }

    std::string reply;
    bool done = false;
    while (!done && GetTickCount() - start < (DWORD)timeout_ms) {
        char buf[8192];
        DWORD got = 0;
        ResetEvent(ev);
        ZeroMemory(&ov, sizeof(ov));
        ov.hEvent = ev;
        ok = ReadFile(h, buf, sizeof(buf), &got, &ov);
        if (!ok) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) {
                wprintf(L"read failed (%lu)\n", err);
                CloseHandle(h);
                return 2;
            }
            DWORD left = (DWORD)timeout_ms - (GetTickCount() - start);
            if (WaitForSingleObject(ev, left) != WAIT_OBJECT_0) break;
            if (!GetOverlappedResult(h, &ov, &got, FALSE)) break;
        }
        if (!got) break;
        reply.append(buf, got);
        if (reply.find(".__END__") != std::string::npos) done = true;
    }

    fwrite(reply.data(), 1, reply.size(), stdout);
    fflush(stdout);
    CloseHandle(h);

    if (!done) {
        wprintf(L"\n[probe] no complete reply in %d ms\n", timeout_ms);
        return 2;
    }
    return 0;
}
