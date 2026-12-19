// file: src/core/identity_caps.hpp — identity level -> 64-bit capability mask
#pragma once

#include <cstdint>

namespace rbx::idcaps {

// Valid thread identity levels: 0..13 inclusive.
bool valid_identity(int identity);

// Stable lowercase name for 0..13; nullptr for any other value.
const char* identity_name(int identity);

// Capability mask the rbxexec bridge installs for `identity`. This is the
// reduced table, not the engine's full per-identity set: 0, 2 and 6 drop one
// capability each (LocalUser, NotAccessible, CreateInstances); 8 and every
// other level, valid or not, return ~0ull.
std::uint64_t mask_for_identity(int identity);

}  // namespace rbx::idcaps
