// file: src/hook/detour.cpp — MinHook (x64 trampoline) lifecycle + named attach
#include "hook/detour.hpp"

#include "common/log.hpp"

#include <MinHook.h>

namespace rbx::hook {
namespace {

bool g_ready = false;

const char* status_name(MH_STATUS s) {
    switch (s) {
        case MH_OK: return "ok";
        case MH_ERROR_ALREADY_INITIALIZED: return "already initialized";
        case MH_ERROR_NOT_INITIALIZED: return "not initialized";
        case MH_ERROR_ALREADY_CREATED: return "already created";
        case MH_ERROR_NOT_CREATED: return "not created";
        case MH_ERROR_ENABLED: return "already enabled";
        case MH_ERROR_DISABLED: return "already disabled";
        case MH_ERROR_NOT_EXECUTABLE: return "target not executable";
        case MH_ERROR_UNSUPPORTED_FUNCTION: return "unsupported function";
        case MH_ERROR_MEMORY_ALLOC: return "memory alloc failed";
        case MH_ERROR_MEMORY_PROTECT: return "memory protect failed";
        case MH_ERROR_MODULE_NOT_FOUND: return "module not found";
        case MH_ERROR_FUNCTION_NOT_FOUND: return "function not found";
        default: return "unknown";
    }
}

}  // namespace

bool init() {
    MH_STATUS s = MH_Initialize();
    g_ready = s == MH_OK || s == MH_ERROR_ALREADY_INITIALIZED;
    log::write("hook: init %s", status_name(s));
    return g_ready;
}

bool attach(void* target, void* detour, void** original, const char* name) {
    if (!g_ready) {
        log::write("hook: attach(%s) before init", name);
        return false;
    }
    if (!target || !detour) {
        log::write("hook: attach(%s) null target", name);
        return false;
    }

    MH_STATUS s = MH_CreateHook(target, detour, original);
    if (s != MH_OK) {
        log::write("hook: create %s @ %p failed: %s", name, target, status_name(s));
        return false;
    }
    s = MH_EnableHook(target);
    if (s != MH_OK) {
        log::write("hook: enable %s @ %p failed: %s", name, target, status_name(s));
        return false;
    }
    log::write("hook: %s @ %p -> %p", name, target, detour);
    return true;
}

void detach_all() {
    if (!g_ready) return;
    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();
    g_ready = false;
    log::write("hook: detached");
}

}  // namespace rbx::hook
