// file: src/core/boot.hpp — resumable boot, never blocks the caller
//
// The first boot implementation ran the whole sequence inline from a WM_TIMER
// handler. Windows declares a window "Not Responding" after ~5 s without message
// dispatch, and that sequence spent far longer than that inside
// scan::modules()/export_contains() (a fresh Toolhelp snapshot plus a full export
// table parse, ~40 symbols deep) on the client's own UI thread. The client froze.
//
// So boot is a state machine now. Every vehicle — window timer, timer queue,
// hook pump, work item — calls tick() and gets control back inside a millisecond
// budget. No single call can starve the message loop, no matter how slow the
// machine or how large the client's module list.
#pragma once

#include <string>

namespace rbx::core::boot {

// Starts the sequence. Cheap: sets a flag, records a start time.
void kick();

// Advances the sequence by at most `budget_ms` of work. Safe to call from any
// thread, any number of times; safe to call before kick() (returns immediately).
// Returns true once the sequence has finished (success or terminal failure).
bool tick(int budget_ms);

// True after a terminal outcome — either the executor is installed or boot gave
// up. Vehicles use this to stop calling tick().
bool done();

// Human-readable stage, for the console `.state` command and the log.
const char* stage_name();

// Percent complete estimate for the heap sweep (0-100), or -1 when not sweeping.
int progress();

// Host handoff. A process that created the lua_State itself (the offline
// harness, an embedded VM) offers it here instead of waiting for a scan: the
// published C API is bound against the loaded modules, the executor is
// installed on the offered state, and the boot machine closes. Returns true
// when the state is live and the executor is installed; false leaves boot
// running exactly as it was.
bool adopt(void* state);

// Re-read vm.txt (written by `rbxinject --find-vm`) and move the executor onto
// the candidate that answers as the game DataModel (game.PlaceId > 0) - the
// path for a client that was joined after the executor had already bound the
// home shell, or dropped back to the home screen and joined again. Blocks the
// calling (pipe) thread while each candidate is probed through run_blocking;
// falls back to the previous state when none answers. The reply is the pipe
// response body for the `.rebind` console command.
std::string rebind_from_vm();

// Automatic VM follow. A place switch / rejoin replaces the Luau VM, and the
// old state's postresume callback - the executor's only clock - goes silent.
// Once boot is done every vehicle calls this; it returns immediately unless the
// bound VM has been quiet, then scans the image's writable data for the state
// the engine is resuming now and moves the binding there. Non-blocking: the
// scan is budgeted and candidate probes are polled.
void auto_tick(int budget_ms);

}  // namespace rbx::core::boot
