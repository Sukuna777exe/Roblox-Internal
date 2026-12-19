// file: src/hook/detour.hpp — MinHook wrapper for inline detours
#pragma once

namespace rbx::hook {

bool init();
bool attach(void* target, void* detour, void** original, const char* name);
void detach_all();

}  // namespace rbx::hook
