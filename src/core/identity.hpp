// file: src/core/identity.hpp — thread identity / capability patching
#pragma once

#include <cstdint>
#include <string>

#include "luau/api.hpp"

namespace rbx::core::identity {

void configure(int level, int64_t state_offset, int64_t capabilities_offset, uint64_t caps);

// Writes identity (and capabilities when configured) into the lua_State.
// Returns true only when the readback matched.
bool apply(luau::lua_State* L, int level);

int read(luau::lua_State* L);
int current();
bool dump(luau::lua_State* L, const std::wstring& path);

}  // namespace rbx::core::identity
