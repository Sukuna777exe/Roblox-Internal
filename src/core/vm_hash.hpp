// file: src/core/vm_hash.hpp - canonical SHA-384 fingerprint of a Luau Proto tree
//
// The hash covers only executable identity: scalar flags, raw instruction
// words, raw TValue constants, and the child Proto tree. source, lineinfo,
// debugname, and every pointer value are excluded, so two builds of the same
// function hash equal even when ASLR or the allocator moves everything.
#pragma once

#include <cstdint>
#include <string>

namespace rbx::vmhash {

// Lowercase hex SHA-384 of the canonical Proto tree rooted at `proto`.
// Fails (returns false, clears hex_out) on a null/non-Proto pointer, an
// unreadable span, a count > 1<<20, depth > 64, or more than 4096 nodes.
bool hash_proto(uintptr_t proto, std::string& hex_out);

// Reads a Lua Closure at `closure`: isC at +0x05 (a C closure is refused),
// proto pointer at +0x18 (8 bytes). Hashes the referenced Proto tree.
bool hash_closure(const void* closure, std::string& hex_out);

}  // namespace rbx::vmhash
