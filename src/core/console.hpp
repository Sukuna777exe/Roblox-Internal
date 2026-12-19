// file: src/core/console.hpp — console REPL + named-pipe server
#pragma once

#include <string>

#include "common/config.hpp"

namespace rbx::core::console {

void start(const cfg::Config& config, bool external_pump);
void stop();

// Called repeatedly from whichever vehicle is currently pumping. Every pipe
// operation is non-blocking, so this never stalls the game's UI thread.
void pump();

// Drops the current pipe instance. A pump takeover calls this so two threads
// never share one instance's state.
void reset_instance();

// Vehicle experiments: the pipe server can be turned off or renamed without a
// rebuild, so "the client reacts to the pipe" and "the client reacts to the
// pump" are separable measurements.
void set_pipe_enabled(bool on);
void set_pipe_name(const std::wstring& name);

// Executes one line (Lua or a dot-command) and returns the formatted response.
std::string dispatch(const std::string& line, bool include_output);

}  // namespace rbx::core::console
