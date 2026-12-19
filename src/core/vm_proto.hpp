// file: src/core/vm_proto.hpp - Luau Proto reader for Roblox 0.751.1594
//
// Every offset below was read out of the client's own instructions (see
// docs/B3_PROTO.md for the VA + instruction bytes behind each one). The 0.751
// Proto is NOT the 0.750 source layout: Roblox repacked and permuted the fields
// and encoded several pointers as (field address +/- target). Never index a
// Proto with an offset from the 0.750 source tree.
#pragma once

#include <cstddef>
#include <cstdint>

namespace rbx::vmproto {

// GC header tag byte written by luaF_newproto (0.751.1594: 0x25518B0, `mov
// byte ptr [rbx], 0xe` at 0x25519F1). A pointer whose first byte is not this is
// not a Proto and every accessor refuses it.
constexpr uint8_t kProtoTag = 0x0E;

// sizeof(Proto) as allocated by luaF_newproto: `mov r9d, 0xf0` (0x2551963).
constexpr int kProtoBytes = 0xF0;

// Field offsets, 0.751.1594. Confidence is graded in docs/B3_PROTO.md; the
// low-confidence entries carry a derivation step there instead of a guess.
namespace off {

// --- scalar header -------------------------------------------------------
constexpr uintptr_t kTag = 0x00;          // byte   GC tag (kProtoTag)
constexpr uintptr_t kNups = 0x03;         // byte   undump byte #4
constexpr uintptr_t kMaxStackSize = 0x04; // byte   VERIFIED: luaF_newLclosure copies it into
                                         // Closure+3; undump stores it here first
constexpr uintptr_t kNumParams = 0x05;    // byte   undump byte #3
constexpr uintptr_t kFlags = 0x06;        // byte   undump byte #5; bit 3 gates an optional TString
constexpr uintptr_t kIsVararg = 0x07;     // byte   undump byte #2 (candidate, see doc)

// --- GC list link --------------------------------------------------------
constexpr uintptr_t kGclist = 0x38;       // reallymarkobject proto case: [obj+0x38]=g->gray

// --- pointer fields ------------------------------------------------------
// Encoding of each pointer field differs; the decoders live in vm_proto.cpp and
// are named per field here:
constexpr uintptr_t kProtos = 0x18;        // Proto**   plain
constexpr uintptr_t kConstants = 0x48;     // TValue*   plain
constexpr uintptr_t kInstructions = 0x50;  // Instruction* plain
constexpr uintptr_t kSource = 0x68;        // TString*  stored = field XOR target
constexpr uintptr_t kCapabilities = 0x70;  // void*     stored = field - target
constexpr uintptr_t kLineInfo = 0x20;      // LineInfo* stored = field - target
constexpr uintptr_t kAbsLineInfo = 0x30;   // AbsLineInfo* stored = field - target
constexpr uintptr_t kLocVars = 0x78;       // LocVar*   stored = target + field
constexpr uintptr_t kUpvalueNames = 0x88;  // TString** stored = target + field
constexpr uintptr_t kDebugName = 0x40;     // TString*  stored = target - field (candidate)
constexpr uintptr_t kExecData = 0x80;      // uint8_t*  stored = target - field
constexpr uintptr_t kFeedbackVec = 0xC0;   // plain
constexpr uintptr_t kTypeInfo = 0xE0;      // TString*  loaded only when kFlags & 8 (candidate)

// --- size fields (int32) -------------------------------------------------
constexpr uintptr_t kSizeK = 0xA4;         // VERIFIED by undump k loop + set_caps sibling
constexpr uintptr_t kSizeCode = 0xB0;      // VERIFIED by undump code patch loop
constexpr uintptr_t kSizeP = 0xB4;         // VERIFIED by proto_set_caps recursion
constexpr uintptr_t kSizeLineInfo = 0xA8;
constexpr uintptr_t kSizeLocVars = 0x9C;
constexpr uintptr_t kSizeUpvalues = 0xB8;
constexpr uintptr_t kFeedbackVecSize = 0xC8;
constexpr uintptr_t kSizeExecData = 0x98;
constexpr uintptr_t kLineGapLog2 = 0xBC;   // int32 (stored from a byte)
constexpr uintptr_t kBytecodeId = 0xAC;
constexpr uintptr_t kFuncId = 0xCC;
constexpr uintptr_t kLineDefined = 0xA0;   // candidate: loadInt immediately before lineinfo

}  // namespace off

// Decoded view of one Proto. `instructions`/`constants`/`protos`/`source` are
// raw decoded pointers (0 when the field is null/undecodable).
struct Geometry {
    uintptr_t instructions;
    int sizecode;
    uintptr_t constants;
    int sizek;
    uintptr_t protos;
    int sizep;
    int stacksize;
    bool vararg;
    uintptr_t source;
    int linedefined;
};

// Fills `out` from the Proto at `proto`. Returns false (and leaves `out`
// zeroed) when `proto` is null, unaligned, unreadable, or its tag byte is not
// kProtoTag. Never faults: every read goes through rbx::mem::read.
bool geometry(const void* proto, Geometry& out);

// Bounds-checked accessors. Each returns 0/false on a null/garbage Proto, a
// failed read, or an out-of-range index.
int sizek(const void* proto);
bool constant(const void* proto, int idx, uint64_t out16[2]);
int sizep(const void* proto);
uintptr_t child_proto(const void* proto, int idx);

}  // namespace rbx::vmproto
