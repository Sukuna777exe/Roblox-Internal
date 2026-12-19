// file: src/core/scheduler.hpp — game-thread execution vehicle (Luau postresume + watchdog)
#pragma once

#include <cstdint>
#include <functional>

#include "luau/api.hpp"

namespace rbx::core::sched {

// tick(main, on_game_thread)
using TickFn = std::function<void(luau::lua_State*, bool)>;

void start(luau::lua_State* main, TickFn tick, int64_t postresume_offset,
           void* callbacks_addr = nullptr);
void notify();
void stop();
bool callbacks_mode();
// True when the caller is the OS thread the engine last resumed a VM on. A
// vehicle that finds itself here must not swap the binding: it is standing on
// the state being replaced.
bool on_engine_thread();

// Dance-mode park interrupt. Installed around one lua_resume only when the
// injector's park mailbox exists (dance mode on the live client): a VM
// safepoint reached while cb+0x00 parked is set writes LUA_YIELD into the
// watched thread's status byte and returns, so the engine's own VM_INTERRUPT
// unwinds the resume with the instruction rewound. The slot is restored to
// whatever the engine had in it as soon as lua_resume returns. Never arms on
// the stock 0.750 harness VM, where the raw lua_State offsets do not apply.
bool interrupt_arm(luau::lua_State* thread);
void interrupt_disarm();
// True when the last armed resume ended because the park interrupt fired.
bool interrupt_take();

}  // namespace rbx::core::sched
