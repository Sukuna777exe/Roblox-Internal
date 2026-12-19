// file: src/core/forensics.hpp - who killed the process, and where
#pragma once

namespace rbx::forensics {

// Installs a vectored exception handler plus detours on the process-exit path.
// Everything is written with raw CreateFileW/WriteFile so a handler can log while
// the CRT mutex is held or the heap is unusable. Gated by RBXEXEC_FORENSICS=1:
// hooking ntdll is not free, and a normal run does not need it.
void install();

// Opens the raw log channel and nothing else. The naked timer vehicle needs a
// place to write a tick line without touching the CRT, and it must not install
// handlers or hooks - the point of that vehicle is to prove the callback is still
// scheduled with zero instrumentation.
bool open_log();

// One line from the pump, so a death can be timestamped against the last tick.
void heartbeat(unsigned long long ticks);

}  // namespace rbx::forensics
