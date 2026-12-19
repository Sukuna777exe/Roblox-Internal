// file: src/core/identity_caps.cpp — identity level -> capability mask for the rbxexec bridge
//
// 0.751 capability getter (0x2009670 in 0.751.1602; 0x2009630 in 1594):
//
//   target = (proto+0x70) - [proto+0x70]      ; proto_set_caps (0x20095C0) stores
//                                             ;   [proto+0x70] = (proto+0x70) - mask_ptr
//   caps   = [[L+0x10]+0x80] & *(target ? target : <static zero word>)
//
// rbxexec points every granted chunk proto at its own g_full_caps_mask qword
// (executor.cpp: grant_proto_caps) and sets the thread default
// [[L+0x10]+0x80] = ~0ull (grant_thread_caps), so the effective mask is the
// value stored in g_full_caps_mask. mask_for_identity() returns that value per
// identity level: a reduced table, not the engine's full per-identity set.
//
// Capability bit indices (Rojo rbx-dom PR #483 / API dump, 0.751 image):
//   0  Plugin             1  LocalUser          2  WritePlayer        3  RobloxScript
//   4  RobloxEngine       5  NotAccessible      8  RunClientScript    9  RunServerScript
//   11 AccessOutsideWrite 16 AssetRequire       17 LoadString         18 ScriptGlobals
//   19 CreateInstances    20 Basic              21 Audio              22 DataStore
//   23 Network            24 Physics            25 UI                 26 CSG
//   27 Chat               28 Animation          29 Avatar             30 Input
//   31 Environment        32 RemoteEvent        33 LegacySound
#include "core/identity_caps.hpp"

namespace rbx::idcaps {
namespace {

constexpr std::uint64_t kAllCaps = ~std::uint64_t{0};

// Only the bits the reduced table clears.
constexpr unsigned kBitLocalUser = 1;
constexpr unsigned kBitNotAccessible = 5;
constexpr unsigned kBitCreateInstances = 19;

constexpr std::uint64_t without(unsigned bit) { return kAllCaps & ~(std::uint64_t{1} << bit); }

// Identity labels 0..8 follow the rbxexec table (anonymous, admin, game_script,
// plugin, roblox_script, roblox_engine, elevated_studio_plugin, studio_plugin,
// web_service); 9..13 are the Pseudoreality/Roblox-Identities pages
// (Replicator, Assistant, OpenCloudSession, TestingGameScript, UndoStack).
constexpr const char* kIdentityNames[] = {
    "anonymous",               // 0
    "admin",                   // 1
    "game_script",             // 2
    "plugin",                  // 3
    "roblox_script",           // 4
    "roblox_engine",           // 5
    "elevated_studio_plugin",  // 6
    "studio_plugin",           // 7
    "web_service",             // 8
    "replicator",              // 9
    "assistant",               // 10
    "open_cloud_session",      // 11
    "testing_game_script",     // 12
    "undo_stack",              // 13
};

constexpr int kIdentityCount = static_cast<int>(sizeof(kIdentityNames) / sizeof(kIdentityNames[0]));
static_assert(kIdentityCount == 14, "identity range is 0..13");

}  // namespace

bool valid_identity(int identity) { return identity >= 0 && identity < kIdentityCount; }

const char* identity_name(int identity) {
    return valid_identity(identity) ? kIdentityNames[identity] : nullptr;
}

std::uint64_t mask_for_identity(int identity) {
    switch (identity) {
        // 0 anonymous: held below LocalUserSecurity, carries no LocalUser
        // capability. sUNC probe: reading Instance.new("DataCost").Value must
        // fail (DataCost Security Read = LocalUserSecurity). Dropping bit 1
        // makes the capability operand refuse the read.
        case 0:
            return without(kBitLocalUser);  // 0xfffffffffffffffd

        // 2 game_script: a published game Script/LocalScript. NotAccessible is
        // not in its capability set (only identities 7 and 8 carry it). sUNC
        // probe: writing LocalPlayer.GameplayPaused must error (Write security
        // = NotAccessibleSecurity). Dropping bit 5 makes the capability operand
        // refuse the write.
        case 2:
            return without(kBitNotAccessible);  // 0xffffffffffffffdf

        // 6 elevated_studio_plugin: sUNC probe: Instance.new("Player") must
        // not return an Instance. Instance.new (0x20C2C70) tests
        // caps & 0x80000 (CreateInstances), so dropping bit 19 refuses
        // creation for every class. (Stock identity 6 lacks WritePlayer, so
        // stock Roblox names WritePlayer for this probe; either refusal passes
        // the "must not return an Instance" check.)
        case 6:
            return without(kBitCreateInstances);  // 0xfffffffffff7ffff

        // 8 web_service: the executor's working identity and the engine's
        // highest script identity (Plugin, LocalUser, WritePlayer,
        // RobloxScript, RobloxEngine, NotAccessible). sUNC probe:
        // Instance.new("Player") must succeed with ClassName == "Player".
        //
        // 1, 3, 4, 5, 7, 9..13 are valid but not in the reduced table, and
        // unknown levels are not a mask error (callers gate on
        // valid_identity()): all fall through to the unmodulated mask.
        default:
            return kAllCaps;
    }
}

}  // namespace rbx::idcaps
