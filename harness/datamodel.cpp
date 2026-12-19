// file: harness/datamodel.cpp — the engine-shaped half of the offline host
//
// rbxexec is only half-testable against a bare VM: everything a real script
// touches (game:GetService, Instance.new, workspace, the character rig,
// RunService) lives in the engine's object layer. This file installs the
// smallest object layer that keeps those calls honest, plus a one-frame
// integrator so a BodyVelocity actually moves the part it is parented to.
//
// It is a fixture, not a reimplementation. Two deliberate simplifications:
//   * every Instance ever created stays alive in Fixture::all for the lifetime
//     of the VM, so a raw Instance* can never dangle while Lua holds a handle.
//     Destroy() detaches and empties; it does not return memory.
//   * rotation is a 3x3 basis with no constraints and no joint simulation.
//     CFrame composition is exact; physics is one translation per tick.
#include "datamodel.hpp"

extern "C" {
#include "lualib.h"
}

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <map>
#include <memory>
#include <new>
#include <string>
#include <vector>

namespace {

// ------------------------------------------------------------------ math ---

struct Vec3 {
    double x = 0.0;
    double y = 0.0;
    double z = 0.0;
};

// Row-major 3x3. Roblox's columns are RightVector, UpVector, -LookVector.
struct Rot {
    double m[9] = {1, 0, 0, 0, 1, 0, 0, 0, 1};
};

Vec3 v_add(Vec3 a, Vec3 b) { return {a.x + b.x, a.y + b.y, a.z + b.z}; }
Vec3 v_sub(Vec3 a, Vec3 b) { return {a.x - b.x, a.y - b.y, a.z - b.z}; }
Vec3 v_scale(Vec3 a, double s) { return {a.x * s, a.y * s, a.z * s}; }
double v_dot(Vec3 a, Vec3 b) { return a.x * b.x + a.y * b.y + a.z * b.z; }

Vec3 v_cross(Vec3 a, Vec3 b) {
    return {a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x};
}

double v_len(Vec3 a) { return std::sqrt(v_dot(a, a)); }

Vec3 v_unit(Vec3 a) {
    const double l = v_len(a);
    return l > 1e-12 ? v_scale(a, 1.0 / l) : Vec3{};
}

Vec3 v_rot(const Rot& r, Vec3 v) {
    return {r.m[0] * v.x + r.m[1] * v.y + r.m[2] * v.z,
            r.m[3] * v.x + r.m[4] * v.y + r.m[5] * v.z,
            r.m[6] * v.x + r.m[7] * v.y + r.m[8] * v.z};
}

Rot rot_mul(const Rot& a, const Rot& b) {
    Rot r;
    for (int i = 0; i < 3; ++i) {
        for (int j = 0; j < 3; ++j) {
            r.m[i * 3 + j] = a.m[i * 3 + 0] * b.m[0 * 3 + j] +
                             a.m[i * 3 + 1] * b.m[1 * 3 + j] +
                             a.m[i * 3 + 2] * b.m[2 * 3 + j];
        }
    }
    return r;
}

Rot rot_transpose(const Rot& a) {
    Rot r;
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j) r.m[i * 3 + j] = a.m[j * 3 + i];
    return r;
}

Rot rot_x(double a) {
    Rot r;
    const double c = std::cos(a), s = std::sin(a);
    r.m[4] = c;
    r.m[5] = -s;
    r.m[7] = s;
    r.m[8] = c;
    return r;
}

Rot rot_y(double a) {
    Rot r;
    const double c = std::cos(a), s = std::sin(a);
    r.m[0] = c;
    r.m[2] = s;
    r.m[6] = -s;
    r.m[8] = c;
    return r;
}

Rot rot_z(double a) {
    Rot r;
    const double c = std::cos(a), s = std::sin(a);
    r.m[0] = c;
    r.m[1] = -s;
    r.m[3] = s;
    r.m[4] = c;
    return r;
}

// CFrame.lookAt basis: +Z points from target back to the eye, so -Z (the
// LookVector) points at the target.
Rot look_rot(Vec3 from, Vec3 at) {
    Vec3 back = v_unit(v_sub(from, at));
    if (v_len(back) < 1e-9) back = Vec3{0, 0, 1};
    Vec3 right = v_unit(v_cross(Vec3{0, 1, 0}, back));
    if (v_len(right) < 1e-9) right = Vec3{1, 0, 0};
    const Vec3 up = v_cross(back, right);
    Rot r;
    r.m[0] = right.x;
    r.m[1] = up.x;
    r.m[2] = back.x;
    r.m[3] = right.y;
    r.m[4] = up.y;
    r.m[5] = back.y;
    r.m[6] = right.z;
    r.m[7] = up.z;
    r.m[8] = back.z;
    return r;
}

// ------------------------------------------------------------------ tree ---

struct Signal;

struct Connection {
    int fn = -1;  // registry ref to the Lua callback
    Signal* sig = nullptr;
    bool once = false;
    bool connected = true;
};

struct Signal {
    std::string name;
    std::vector<std::shared_ptr<Connection>> conns;
};

struct Instance {
    std::string name;
    std::string cls;
    Instance* parent = nullptr;
    std::vector<Instance*> children;
    bool destroyed = false;

    // Native state: only what the tick integrator and the rig need.
    Vec3 pos;
    Rot rot;
    Vec3 velocity;
    bool has_velocity = false;
    bool anchored = false;
    Vec3 target;  // BodyPosition goal
    bool has_target = false;
    bool moved = false;

    // Scalar properties through __index/__newindex. Everything else (CFrames,
    // vectors, Instances, functions) lives in the props table.
    std::map<std::string, double> nums;
    std::map<std::string, bool> bools;
    std::map<std::string, std::string> strs;
    int props_ref = -1;

    std::map<std::string, std::shared_ptr<Signal>> signals;
};

struct Fixture {
    std::vector<std::unique_ptr<Instance>> all;
    Instance* game = nullptr;
    Instance* workspace = nullptr;
    Instance* players = nullptr;
    Instance* run_service = nullptr;
    Instance* lighting = nullptr;
    Instance* camera = nullptr;
    Instance* character = nullptr;
    Instance* root = nullptr;
    Instance* humanoid = nullptr;
    Instance* local_player = nullptr;
    Signal* heartbeat = nullptr;
    Signal* stepped = nullptr;
    Signal* render_stepped = nullptr;
    double elapsed = 0.0;
    unsigned long long frames = 0;

    struct Timer {
        double due;
        int ref;
    };
    std::vector<Timer> timers;
};

Fixture* g_fx = nullptr;

constexpr const char* kInstanceMT = "dm.Instance";
constexpr const char* kVectorMT = "dm.Vector3";
constexpr const char* kCFrameMT = "dm.CFrame";
constexpr const char* kSignalMT = "dm.RBXScriptSignal";
constexpr const char* kConnMT = "dm.RBXScriptConnection";

struct InstUD {
    Instance* in;
};
struct VecUD {
    Vec3 v;
};
struct CFUD {
    Vec3 p;
    Rot r;
};
struct SigUD {
    Signal* sig;
};
struct ConnUD {
    std::shared_ptr<Connection> conn;
};

// ------------------------------------------------------------- utilities ---

Instance* check_instance(lua_State* L, int idx) {
    auto* ud = static_cast<InstUD*>(luaL_checkudata(L, idx, kInstanceMT));
    return ud ? ud->in : nullptr;
}

bool is_ud(lua_State* L, int idx, const char* mt) {
    if (!lua_isuserdata(L, idx)) return false;
    if (!lua_getmetatable(L, idx)) return false;
    luaL_getmetatable(L, mt);
    const bool same = lua_rawequal(L, -1, -2) != 0;
    lua_pop(L, 2);
    return same;
}

void push_vec(lua_State* L, Vec3 v) {
    void* mem = lua_newuserdata(L, sizeof(VecUD));
    new (mem) VecUD{v};
    luaL_getmetatable(L, kVectorMT);
    lua_setmetatable(L, -2);
}

void push_cframe(lua_State* L, Vec3 p, const Rot& r) {
    void* mem = lua_newuserdata(L, sizeof(CFUD));
    new (mem) CFUD{p, r};
    luaL_getmetatable(L, kCFrameMT);
    lua_setmetatable(L, -2);
}

bool read_vec(lua_State* L, int idx, Vec3& out) {
    if (is_ud(L, idx, kVectorMT)) {
        out = static_cast<VecUD*>(lua_touserdata(L, idx))->v;
        return true;
    }
    if (lua_istable(L, idx)) {
        const int t = lua_absindex(L, idx);
        lua_getfield(L, t, "X");
        lua_getfield(L, t, "Y");
        lua_getfield(L, t, "Z");
        const bool ok = lua_isnumber(L, -3) && lua_isnumber(L, -2) && lua_isnumber(L, -1);
        if (ok) {
            out.x = lua_tonumber(L, -3);
            out.y = lua_tonumber(L, -2);
            out.z = lua_tonumber(L, -1);
        }
        lua_pop(L, 3);
        return ok;
    }
    return false;
}

bool read_cframe(lua_State* L, int idx, Vec3& p, Rot& r) {
    if (is_ud(L, idx, kCFrameMT)) {
        auto* ud = static_cast<CFUD*>(lua_touserdata(L, idx));
        p = ud->p;
        r = ud->r;
        return true;
    }
    if (read_vec(L, idx, p)) {
        r = Rot{};
        return true;
    }
    return false;
}

// luaL_error is noreturn but declared void in Luau's C API, so this wrapper
// keeps every `return fail(...)` site type-correct.
int fail(lua_State* L, const char* msg) {
    luaL_error(L, "%s", msg);
    return 0;
}

// One userdata per Instance, cached in the registry, so `part.Parent ==
// workspace` is a plain identity comparison the way it is on the engine.
void push_instance(lua_State* L, Instance* in) {
    if (!in) {
        lua_pushnil(L);
        return;
    }
    lua_getfield(L, LUA_REGISTRYINDEX, "dm.instances");
    lua_pushlightuserdata(L, in);
    lua_rawget(L, -2);
    if (lua_isuserdata(L, -1)) {
        lua_remove(L, -2);
        return;
    }
    lua_pop(L, 1);
    auto* ud = static_cast<InstUD*>(lua_newuserdata(L, sizeof(InstUD)));
    ud->in = in;
    luaL_getmetatable(L, kInstanceMT);
    lua_setmetatable(L, -2);
    lua_pushlightuserdata(L, in);
    lua_pushvalue(L, -2);
    lua_rawset(L, -4);
    lua_remove(L, -2);
}

// ------------------------------------------------------------ properties ---

void ensure_props(lua_State* L, Instance* in) {
    if (in->props_ref >= 0) return;
    lua_newtable(L);
    in->props_ref = lua_ref(L, -1);
    lua_pop(L, 1);
}

void set_prop_value(lua_State* L, Instance* in, const char* key, int value_idx) {
    const int v = lua_absindex(L, value_idx);
    ensure_props(L, in);
    lua_rawgeti(L, LUA_REGISTRYINDEX, in->props_ref);
    lua_pushvalue(L, v);
    lua_setfield(L, -2, key);
    lua_pop(L, 1);
}

void set_prop_vec(lua_State* L, Instance* in, const char* key, Vec3 v) {
    push_vec(L, v);
    set_prop_value(L, in, key, -1);
    lua_pop(L, 1);
}

void set_prop_instance(lua_State* L, Instance* in, const char* key, Instance* value) {
    push_instance(L, value);
    set_prop_value(L, in, key, -1);
    lua_pop(L, 1);
}

Instance* get_prop_instance(lua_State* L, Instance* in, const char* key) {
    if (in->props_ref < 0) return nullptr;
    lua_rawgeti(L, LUA_REGISTRYINDEX, in->props_ref);
    lua_getfield(L, -1, key);
    Instance* out = nullptr;
    if (is_ud(L, -1, kInstanceMT)) out = static_cast<InstUD*>(lua_touserdata(L, -1))->in;
    lua_pop(L, 2);
    return out;
}

void clear_prop(lua_State* L, Instance* in, const char* key) {
    if (in->props_ref < 0) return;
    lua_rawgeti(L, LUA_REGISTRYINDEX, in->props_ref);
    lua_pushnil(L);
    lua_setfield(L, -2, key);
    lua_pop(L, 1);
}

// --------------------------------------------------------------- signals ---

Signal* get_signal(Instance* in, const std::string& name) {
    auto it = in->signals.find(name);
    if (it != in->signals.end()) return it->second.get();
    auto sig = std::make_shared<Signal>();
    sig->name = name;
    Signal* raw = sig.get();
    in->signals.emplace(name, std::move(sig));
    return raw;
}

void push_connection(lua_State* L, std::shared_ptr<Connection> c) {
    void* mem = lua_newuserdatadtor(
        L, sizeof(ConnUD), [](lua_State*, void* p) { static_cast<ConnUD*>(p)->~ConnUD(); });
    new (mem) ConnUD{std::move(c)};
    luaL_getmetatable(L, kConnMT);
    lua_setmetatable(L, -2);
}

void push_signal(lua_State* L, Signal* s) {
    if (!s) {
        lua_pushnil(L);
        return;
    }
    void* mem = lua_newuserdata(L, sizeof(SigUD));
    new (mem) SigUD{s};
    luaL_getmetatable(L, kSignalMT);
    lua_setmetatable(L, -2);
}

// Args are the top `nargs` values; they are consumed here.
void fire_signal(lua_State* L, Signal* sig, int nargs) {
    if (!sig) {
        lua_settop(L, lua_gettop(L) - nargs);
        return;
    }
    const int first = lua_gettop(L) - nargs + 1;
    // A callback may connect, disconnect or destroy anything. Snapshot first so
    // the vector cannot be reallocated under the iteration.
    std::vector<std::shared_ptr<Connection>> snapshot = sig->conns;
    for (const auto& c : snapshot) {
        if (!c->connected || c->fn < 0) continue;
        if (c->once) c->connected = false;
        lua_rawgeti(L, LUA_REGISTRYINDEX, c->fn);
        for (int i = 0; i < nargs; ++i) lua_pushvalue(L, first + i);
        if (lua_pcall(L, nargs, 0, 0) != 0) {
            const char* msg = lua_tostring(L, -1);
            std::printf("rbxtarget: dm: %s callback error: %s\n", sig->name.c_str(),
                        msg ? msg : "unknown");
            std::fflush(stdout);
            lua_pop(L, 1);
        }
    }
    sig->conns.erase(std::remove_if(sig->conns.begin(), sig->conns.end(),
                                    [](const std::shared_ptr<Connection>& c) {
                                        return !c->connected;
                                    }),
                     sig->conns.end());
    lua_settop(L, first - 1);
}

// ------------------------------------------------------------ tree verbs ---

void detach(Instance* in) {
    if (!in) return;
    if (in->parent) {
        auto& v = in->parent->children;
        v.erase(std::remove(v.begin(), v.end(), in), v.end());
    }
    in->parent = nullptr;
}

void reparent(Instance* in, Instance* p) {
    if (!in || in == p) return;
    if (in->parent == p) return;
    // Refuse a cycle: p's ancestor walk must never reach in.
    for (Instance* q = p; q; q = q->parent)
        if (q == in) return;
    detach(in);
    if (!p) return;
    in->parent = p;
    p->children.push_back(in);
}

void destroy(Instance* in) {
    if (!in || in->destroyed) return;
    in->destroyed = true;
    for (Instance* c : in->children) {
        c->parent = nullptr;
        destroy(c);
    }
    in->children.clear();
    detach(in);
}

Instance* find_child(Instance* in, const std::string& name) {
    if (!in) return nullptr;
    for (Instance* c : in->children) {
        if (!c->destroyed && c->name == name) return c;
    }
    return nullptr;
}

Instance* find_child_deep(Instance* in, const std::string& name, bool recursive) {
    if (!in) return nullptr;
    for (Instance* c : in->children) {
        if (c->destroyed) continue;
        if (c->name == name) return c;
        if (recursive) {
            if (Instance* d = find_child_deep(c, name, true)) return d;
        }
    }
    return nullptr;
}

Instance* find_child_of_class(Instance* in, const std::string& cls) {
    for (Instance* c : in->children) {
        if (!c->destroyed && c->cls == cls) return c;
    }
    return nullptr;
}

bool is_basepart(const std::string& c) {
    return c == "Part" || c == "MeshPart" || c == "WedgePart" ||
           c == "CornerWedgePart" || c == "TrussPart" || c == "UnionOperation" ||
           c == "IntersectOperation" || c == "NegateOperation" || c == "Seat" ||
           c == "SpawnLocation" || c == "BasePart";
}

bool class_in(const std::string& c, std::initializer_list<const char*> list) {
    for (const char* item : list)
        if (c == item) return true;
    return false;
}

bool is_a(const std::string& c, const std::string& want) {
    if (c == want) return true;
    if (want == "Instance" || want == "Object") return true;
    if (want == "BasePart") return is_basepart(c);
    if (want == "PVInstance") return is_basepart(c) || c == "Model" || c == "Workspace";
    if (want == "Model") return c == "Workspace";
    if (want == "BodyMover")
        return class_in(c, {"BodyVelocity", "BodyGyro", "BodyPosition", "BodyForce",
                            "BodyThrust", "BodyAngularVelocity"});
    if (want == "LuaSourceContainer")
        return class_in(c, {"Script", "LocalScript", "ModuleScript"});
    if (want == "Script") return c == "LocalScript";
    return false;
}

// --------------------------------------------------------------- factory ---

Instance* make_instance(lua_State* L, const std::string& cls, const std::string& name) {
    auto up = std::make_unique<Instance>();
    Instance* in = up.get();
    in->cls = cls;
    in->name = name;
    g_fx->all.push_back(std::move(up));

    if (is_basepart(cls)) {
        in->nums["Transparency"] = 0.0;
        in->nums["Reflectance"] = 0.0;
        in->bools["CanCollide"] = true;
        in->bools["Massless"] = false;
        in->bools["Locked"] = false;
        in->bools["CastShadow"] = true;
        set_prop_vec(L, in, "Size", Vec3{4, 1, 2});
    }
    if (cls == "Humanoid") {
        in->nums["Health"] = 100.0;
        in->nums["MaxHealth"] = 100.0;
        in->nums["WalkSpeed"] = 16.0;
        in->nums["JumpPower"] = 50.0;
        in->nums["HipHeight"] = 2.0;
        in->bools["Jump"] = false;
        in->bools["PlatformStand"] = false;
        in->bools["Sit"] = false;
        set_prop_vec(L, in, "MoveDirection", Vec3{});
    }
    if (cls == "BodyVelocity") {
        in->nums["P"] = 1250.0;
        set_prop_vec(L, in, "MaxForce", Vec3{4000, 4000, 4000});
    }
    if (cls == "BodyGyro") {
        in->nums["P"] = 3000.0;
        in->nums["D"] = 500.0;
        set_prop_vec(L, in, "MaxTorque", Vec3{400000, 400000, 400000});
    }
    if (cls == "BodyPosition") {
        in->nums["P"] = 1250.0;
        in->nums["D"] = 500.0;
        set_prop_vec(L, in, "MaxForce", Vec3{4000, 4000, 4000});
    }
    if (cls == "Camera") {
        in->nums["FieldOfView"] = 70.0;
        in->nums["NearPlaneZ"] = 0.1;
        in->nums["FarPlaneZ"] = 1000.0;
        in->strs["CameraType"] = "Custom";
    }
    if (cls == "Player") {
        in->nums["UserId"] = 1.0;
        in->nums["AccountAge"] = 0.0;
        in->strs["DisplayName"] = name;
    }
    return in;
}

// ------------------------------------------------------ instance methods ---

int i_get_children(lua_State* L) {
    Instance* in = check_instance(L, 1);
    lua_createtable(L, (int)in->children.size(), 0);
    const int t = lua_gettop(L);
    int n = 0;
    for (Instance* c : in->children) {
        if (c->destroyed) continue;
        push_instance(L, c);
        lua_rawseti(L, t, ++n);
    }
    return 1;
}

int i_get_descendants(lua_State* L) {
    Instance* in = check_instance(L, 1);
    lua_createtable(L, 0, 0);
    const int t = lua_gettop(L);
    int n = 0;
    std::vector<Instance*> stack(in->children.rbegin(), in->children.rend());
    while (!stack.empty()) {
        Instance* c = stack.back();
        stack.pop_back();
        if (c->destroyed) continue;
        push_instance(L, c);
        lua_rawseti(L, t, ++n);
        for (auto it = c->children.rbegin(); it != c->children.rend(); ++it) stack.push_back(*it);
    }
    return 1;
}

int i_find_first_child(lua_State* L) {
    Instance* in = check_instance(L, 1);
    const char* name = luaL_checkstring(L, 2);
    const bool deep = lua_toboolean(L, 3) != 0;
    push_instance(L, find_child_deep(in, name, deep));
    return 1;
}

int i_find_first_child_of_class(lua_State* L) {
    Instance* in = check_instance(L, 1);
    const char* cls = luaL_checkstring(L, 2);
    push_instance(L, find_child_of_class(in, cls));
    return 1;
}

int i_find_first_child_which_is_a(lua_State* L) {
    Instance* in = check_instance(L, 1);
    const char* cls = luaL_checkstring(L, 2);
    Instance* found = nullptr;
    for (Instance* c : in->children) {
        if (!c->destroyed && is_a(c->cls, cls)) {
            found = c;
            break;
        }
    }
    push_instance(L, found);
    return 1;
}

int i_wait_for_child(lua_State* L) {
    Instance* in = check_instance(L, 1);
    const char* name = luaL_checkstring(L, 2);
    Instance* c = find_child(in, name);
    // Nothing resumes a parked script thread in this host, so a missing child is
    // nil instead of an infinite wait. Everything the rig needs exists already.
    push_instance(L, c);
    return 1;
}

int i_is_a(lua_State* L) {
    Instance* in = check_instance(L, 1);
    const char* cls = luaL_checkstring(L, 2);
    lua_pushboolean(L, is_a(in->cls, cls));
    return 1;
}

int i_get_full_name(lua_State* L) {
    Instance* in = check_instance(L, 1);
    std::string s = in->name;
    for (Instance* p = in->parent; p; p = p->parent) s = p->name + "." + s;
    lua_pushlstring(L, s.data(), s.size());
    return 1;
}

int i_destroy(lua_State* L) {
    destroy(check_instance(L, 1));
    return 0;
}

int i_clear_all_children(lua_State* L) {
    Instance* in = check_instance(L, 1);
    const std::vector<Instance*> children = in->children;  // destroy() mutates it
    for (Instance* c : children) destroy(c);
    return 0;
}

int i_get_service(lua_State* L) {
    Instance* in = check_instance(L, 1);
    const char* name = luaL_checkstring(L, 2);
    Instance* svc = find_child(in, name);
    if (!svc) {
        svc = make_instance(L, name, name);
        reparent(svc, in);
    }
    push_instance(L, svc);
    return 1;
}

int i_http_get(lua_State* L) {
    lua_pushstring(L, "harness");
    return 1;
}

int i_get_players(lua_State* L) {
    Instance* in = check_instance(L, 1);
    lua_createtable(L, 0, 0);
    const int t = lua_gettop(L);
    int n = 0;
    for (Instance* c : in->children) {
        if (!c->destroyed && c->cls == "Player") {
            push_instance(L, c);
            lua_rawseti(L, t, ++n);
        }
    }
    return 1;
}

int i_get_player_from_character(lua_State* L) {
    check_instance(L, 1);  // Players service
    Instance* ch = check_instance(L, 2);
    Instance* player = nullptr;
    if (g_fx && g_fx->character == ch && g_fx->local_player) player = g_fx->local_player;
    push_instance(L, player);
    return 1;
}

int i_is_client(lua_State* L) {
    lua_pushboolean(L, 1);
    return 1;
}

int i_is_server(lua_State* L) {
    lua_pushboolean(L, 0);
    return 1;
}

int i_is_studio(lua_State* L) {
    lua_pushboolean(L, 0);
    return 1;
}

int i_find_first_ancestor(lua_State* L) {
    Instance* in = check_instance(L, 1);
    const char* name = luaL_checkstring(L, 2);
    Instance* found = nullptr;
    for (Instance* p = in->parent; p; p = p->parent) {
        if (p->name == name) {
            found = p;
            break;
        }
    }
    push_instance(L, found);
    return 1;
}

int i_is_descendant_of(lua_State* L) {
    Instance* in = check_instance(L, 1);
    Instance* ancestor = check_instance(L, 2);
    bool ok = false;
    for (Instance* p = in->parent; p; p = p->parent) {
        if (p == ancestor) {
            ok = true;
            break;
        }
    }
    lua_pushboolean(L, ok);
    return 1;
}

int i_get_pivot(lua_State* L) {
    Instance* in = check_instance(L, 1);
    Instance* primary = get_prop_instance(L, in, "PrimaryPart");
    if (!primary && in->cls == "Model") {
        for (Instance* c : in->children) {
            if (!c->destroyed && is_basepart(c->cls)) {
                primary = c;
                break;
            }
        }
    }
    if (primary) {
        push_cframe(L, primary->pos, primary->rot);
    } else {
        push_cframe(L, in->pos, in->rot);
    }
    return 1;
}

int i_pivot_to(lua_State* L) {
    Instance* in = check_instance(L, 1);
    Vec3 p;
    Rot r;
    if (!read_cframe(L, 2, p, r)) return fail(L, "PivotTo expects a CFrame");
    const Vec3 delta = v_sub(p, in->pos);
    std::vector<Instance*> stack(in->children.begin(), in->children.end());
    while (!stack.empty()) {
        Instance* c = stack.back();
        stack.pop_back();
        if (c->destroyed) continue;
        if (is_basepart(c->cls)) c->pos = v_add(c->pos, delta);
        for (Instance* g : c->children) stack.push_back(g);
    }
    in->pos = p;
    in->rot = r;
    return 0;
}

using MethodFn = int (*)(lua_State*);

MethodFn instance_method(const std::string& k) {
    if (k == "GetChildren") return i_get_children;
    if (k == "GetDescendants") return i_get_descendants;
    if (k == "FindFirstChild") return i_find_first_child;
    if (k == "FindFirstChildOfClass") return i_find_first_child_of_class;
    if (k == "FindFirstChildWhichIsA") return i_find_first_child_which_is_a;
    if (k == "WaitForChild") return i_wait_for_child;
    if (k == "IsA") return i_is_a;
    if (k == "GetFullName") return i_get_full_name;
    if (k == "Destroy") return i_destroy;
    if (k == "Remove") return i_destroy;
    if (k == "ClearAllChildren") return i_clear_all_children;
    if (k == "GetService") return i_get_service;
    if (k == "HttpGet") return i_http_get;
    if (k == "HttpGetAsync") return i_http_get;
    if (k == "GetPlayers") return i_get_players;
    if (k == "GetPlayerFromCharacter") return i_get_player_from_character;
    if (k == "IsClient") return i_is_client;
    if (k == "IsServer") return i_is_server;
    if (k == "IsStudio") return i_is_studio;
    if (k == "FindFirstAncestor") return i_find_first_ancestor;
    if (k == "IsDescendantOf") return i_is_descendant_of;
    if (k == "GetPivot") return i_get_pivot;
    if (k == "PivotTo") return i_pivot_to;
    if (k == "SetPrimaryPartCFrame") return i_pivot_to;
    return nullptr;
}

bool is_signal_name(const Instance* in, const std::string& k) {
    if (k == "ChildAdded" || k == "ChildRemoved" || k == "DescendantAdded" ||
        k == "DescendantRemoving" || k == "AncestryChanged" || k == "Changed" ||
        k == "Destroying" || k == "AttributeChanged")
        return true;
    if (in->cls == "RunService")
        return k == "Heartbeat" || k == "Stepped" || k == "RenderStepped" ||
               k == "PreRender" || k == "PreSimulation" || k == "PostSimulation" ||
               k == "PreAnimation";
    if (in->cls == "Players") return k == "PlayerAdded" || k == "PlayerRemoving";
    if (in->cls == "Humanoid") return k == "Died" || k == "HealthChanged" ||
                                         k == "StateChanged" || k == "Running";
    if (k == "Touched" || k == "TouchEnded") return is_basepart(in->cls);
    return false;
}

int instance_index(lua_State* L) {
    Instance* in = check_instance(L, 1);
    const char* raw = lua_tostring(L, 2);
    if (!in || !raw) {
        lua_pushnil(L);
        return 1;
    }
    const std::string k(raw);

    if (k == "Name") {
        lua_pushlstring(L, in->name.data(), in->name.size());
        return 1;
    }
    if (k == "ClassName") {
        lua_pushlstring(L, in->cls.data(), in->cls.size());
        return 1;
    }
    if (k == "Parent") {
        push_instance(L, in->parent);
        return 1;
    }
    if (k == "CFrame") {
        push_cframe(L, in->pos, in->rot);
        return 1;
    }
    if (k == "Position") {
        // BodyPosition.Position is the goal, not the current part location.
        const bool goal = in->cls == "BodyPosition" && in->has_target;
        push_vec(L, goal ? in->target : in->pos);
        return 1;
    }
    if (k == "Velocity" || k == "AssemblyLinearVelocity") {
        push_vec(L, in->velocity);
        return 1;
    }
    if (k == "Anchored") {
        lua_pushboolean(L, in->anchored);
        return 1;
    }

    if (MethodFn fn = instance_method(k)) {
        lua_pushcfunction(L, fn, k.c_str());
        return 1;
    }

    auto ni = in->nums.find(k);
    if (ni != in->nums.end()) {
        lua_pushnumber(L, ni->second);
        return 1;
    }
    auto bi = in->bools.find(k);
    if (bi != in->bools.end()) {
        lua_pushboolean(L, bi->second);
        return 1;
    }
    auto si = in->strs.find(k);
    if (si != in->strs.end()) {
        lua_pushlstring(L, si->second.data(), si->second.size());
        return 1;
    }

    if (in->props_ref >= 0) {
        lua_rawgeti(L, LUA_REGISTRYINDEX, in->props_ref);
        lua_getfield(L, -1, k.c_str());
        if (!lua_isnil(L, -1)) {
            lua_remove(L, -2);
            return 1;
        }
        lua_pop(L, 2);
    }

    if (Instance* c = find_child(in, k)) {
        push_instance(L, c);
        return 1;
    }
    if (is_signal_name(in, k)) {
        push_signal(L, get_signal(in, k));
        return 1;
    }
    lua_pushnil(L);
    return 1;
}

int instance_newindex(lua_State* L) {
    Instance* in = check_instance(L, 1);
    const char* raw = lua_tostring(L, 2);
    if (!in || !raw) return 0;
    const std::string k(raw);

    if (k == "Name") {
        if (lua_type(L, 3) == LUA_TSTRING) {
            in->name = lua_tostring(L, 3);
        } else if (lua_type(L, 3) == LUA_TNUMBER) {
            char buf[32];
            std::snprintf(buf, sizeof buf, "%g", lua_tonumber(L, 3));
            in->name = buf;
        }
        return 0;
    }
    if (k == "Parent") {
        if (lua_isnoneornil(L, 3)) {
            detach(in);
        } else {
            reparent(in, check_instance(L, 3));
        }
        return 0;
    }
    if (k == "CFrame") {
        Vec3 p;
        Rot r;
        if (read_cframe(L, 3, p, r)) {
            in->pos = p;
            in->rot = r;
        }
        return 0;
    }
    if (k == "Position") {
        Vec3 v;
        if (read_vec(L, 3, v)) {
            if (in->cls == "BodyPosition") {
                in->target = v;
                in->has_target = true;
            } else {
                in->pos = v;
            }
        }
        return 0;
    }
    if (k == "Velocity" || k == "AssemblyLinearVelocity") {
        Vec3 v;
        if (read_vec(L, 3, v)) {
            in->velocity = v;
            in->has_velocity = true;
        }
        return 0;
    }
    if (k == "Anchored") {
        in->anchored = lua_toboolean(L, 3) != 0;
        return 0;
    }

    if (lua_isnil(L, 3)) {
        in->nums.erase(k);
        in->bools.erase(k);
        in->strs.erase(k);
        clear_prop(L, in, k.c_str());
        return 0;
    }
    switch (lua_type(L, 3)) {
        case LUA_TNUMBER:
            in->nums[k] = lua_tonumber(L, 3);
            return 0;
        case LUA_TBOOLEAN:
            in->bools[k] = lua_toboolean(L, 3) != 0;
            return 0;
        case LUA_TSTRING:
            in->strs[k] = lua_tostring(L, 3);
            return 0;
        default:
            break;
    }
    set_prop_value(L, in, k.c_str(), 3);
    return 0;
}

int instance_tostring(lua_State* L) {
    Instance* in = check_instance(L, 1);
    if (!in) {
        lua_pushstring(L, "Instance");
        return 1;
    }
    lua_pushlstring(L, in->name.data(), in->name.size());
    return 1;
}

// ---------------------------------------------------------- vector3 type ---

Vec3 check_vec(lua_State* L, int idx) {
    return static_cast<VecUD*>(luaL_checkudata(L, idx, kVectorMT))->v;
}

int v_new(lua_State* L) {
    Vec3 v;
    const int n = lua_gettop(L);
    if (n == 0) {
        v = Vec3{};
    } else if (n == 1) {
        if (!read_vec(L, 1, v)) return fail(L, "Vector3.new: expected 3 numbers or a Vector3");
    } else {
        v.x = luaL_checknumber(L, 1);
        v.y = luaL_checknumber(L, 2);
        v.z = luaL_checknumber(L, 3);
    }
    push_vec(L, v);
    return 1;
}

int v_dot_m(lua_State* L) {
    lua_pushnumber(L, v_dot(check_vec(L, 1), check_vec(L, 2)));
    return 1;
}

int v_cross_m(lua_State* L) {
    push_vec(L, v_cross(check_vec(L, 1), check_vec(L, 2)));
    return 1;
}

int v_lerp(lua_State* L) {
    const Vec3 a = check_vec(L, 1);
    const Vec3 b = check_vec(L, 2);
    const double t = luaL_checknumber(L, 3);
    push_vec(L, v_add(a, v_scale(v_sub(b, a), t)));
    return 1;
}

int v_fuzzy_eq(lua_State* L) {
    const Vec3 a = check_vec(L, 1);
    const Vec3 b = check_vec(L, 2);
    const double eps = luaL_optnumber(L, 3, 1e-5);
    const bool same = std::fabs(a.x - b.x) <= eps && std::fabs(a.y - b.y) <= eps &&
                      std::fabs(a.z - b.z) <= eps;
    lua_pushboolean(L, same);
    return 1;
}

int v_index(lua_State* L) {
    const Vec3 v = check_vec(L, 1);
    const char* raw = lua_tostring(L, 2);
    if (!raw) {
        lua_pushnil(L);
        return 1;
    }
    if (std::strcmp(raw, "X") == 0) {
        lua_pushnumber(L, v.x);
        return 1;
    }
    if (std::strcmp(raw, "Y") == 0) {
        lua_pushnumber(L, v.y);
        return 1;
    }
    if (std::strcmp(raw, "Z") == 0) {
        lua_pushnumber(L, v.z);
        return 1;
    }
    if (std::strcmp(raw, "Magnitude") == 0) {
        lua_pushnumber(L, v_len(v));
        return 1;
    }
    if (std::strcmp(raw, "Unit") == 0) {
        push_vec(L, v_unit(v));
        return 1;
    }
    if (std::strcmp(raw, "Dot") == 0) {
        lua_pushcfunction(L, v_dot_m, "Dot");
        return 1;
    }
    if (std::strcmp(raw, "Cross") == 0) {
        lua_pushcfunction(L, v_cross_m, "Cross");
        return 1;
    }
    if (std::strcmp(raw, "Lerp") == 0) {
        lua_pushcfunction(L, v_lerp, "Lerp");
        return 1;
    }
    if (std::strcmp(raw, "FuzzyEq") == 0) {
        lua_pushcfunction(L, v_fuzzy_eq, "FuzzyEq");
        return 1;
    }
    if (std::strcmp(raw, "Abs") == 0) {
        push_vec(L, Vec3{std::fabs(v.x), std::fabs(v.y), std::fabs(v.z)});
        return 1;
    }
    lua_pushnil(L);
    return 1;
}

int v_newindex(lua_State* L) { return fail(L, "Vector3 is immutable"); }

int v_add_m(lua_State* L) {
    push_vec(L, v_add(check_vec(L, 1), check_vec(L, 2)));
    return 1;
}

int v_sub_m(lua_State* L) {
    push_vec(L, v_sub(check_vec(L, 1), check_vec(L, 2)));
    return 1;
}

int v_mul_m(lua_State* L) {
    Vec3 a;
    if (read_vec(L, 1, a)) {
        if (lua_isnumber(L, 2)) {
            push_vec(L, v_scale(a, lua_tonumber(L, 2)));
            return 1;
        }
        Vec3 b;
        if (read_vec(L, 2, b)) {
            push_vec(L, Vec3{a.x * b.x, a.y * b.y, a.z * b.z});
            return 1;
        }
    }
    if (lua_isnumber(L, 1) && read_vec(L, 2, a)) {
        push_vec(L, v_scale(a, lua_tonumber(L, 1)));
        return 1;
    }
    return fail(L, "Vector3 * : unsupported operands");
}

int v_div_m(lua_State* L) {
    Vec3 a;
    if (read_vec(L, 1, a)) {
        if (lua_isnumber(L, 2)) {
            const double d = lua_tonumber(L, 2);
            push_vec(L, Vec3{d != 0.0 ? a.x / d : 0.0, d != 0.0 ? a.y / d : 0.0,
                             d != 0.0 ? a.z / d : 0.0});
            return 1;
        }
        Vec3 b;
        if (read_vec(L, 2, b)) {
            push_vec(L, Vec3{b.x != 0.0 ? a.x / b.x : 0.0,
                             b.y != 0.0 ? a.y / b.y : 0.0,
                             b.z != 0.0 ? a.z / b.z : 0.0});
            return 1;
        }
    }
    return fail(L, "Vector3 / : unsupported operands");
}

int v_unm(lua_State* L) {
    push_vec(L, v_scale(check_vec(L, 1), -1.0));
    return 1;
}

int v_eq(lua_State* L) {
    Vec3 a;
    Vec3 b;
    const bool ok = read_vec(L, 1, a) && read_vec(L, 2, b);
    lua_pushboolean(L, ok && a.x == b.x && a.y == b.y && a.z == b.z);
    return 1;
}

int v_tostring(lua_State* L) {
    const Vec3 v = check_vec(L, 1);
    char buf[96];
    std::snprintf(buf, sizeof buf, "%g, %g, %g", v.x, v.y, v.z);
    lua_pushstring(L, buf);
    return 1;
}

// ----------------------------------------------------------- cframe type ---

CFUD* check_cf(lua_State* L, int idx) {
    return static_cast<CFUD*>(luaL_checkudata(L, idx, kCFrameMT));
}

int c_new(lua_State* L) {
    const int n = lua_gettop(L);
    Vec3 p;
    Rot r;
    if (n == 0) {
        p = Vec3{};
    } else if (n == 1 && lua_isnumber(L, 1)) {
        p = Vec3{lua_tonumber(L, 1), 0, 0};
    } else if (n == 1) {
        if (!read_vec(L, 1, p)) return fail(L, "CFrame.new: expected numbers or a Vector3");
    } else if (lua_isnumber(L, 1) && lua_isnumber(L, 2) && lua_isnumber(L, 3)) {
        p = Vec3{lua_tonumber(L, 1), lua_tonumber(L, 2), lua_tonumber(L, 3)};
    } else {
        Vec3 at;
        if (!read_vec(L, 1, p) || !read_vec(L, 2, at))
            return fail(L, "CFrame.new: expected (position, lookAt)");
        r = look_rot(p, at);
    }
    push_cframe(L, p, r);
    return 1;
}

int c_look_at(lua_State* L) {
    Vec3 p;
    Vec3 at;
    if (!read_vec(L, 1, p) || !read_vec(L, 2, at))
        return fail(L, "CFrame.lookAt: expected two Vector3");
    push_cframe(L, p, look_rot(p, at));
    return 1;
}

int c_angles(lua_State* L) {
    const double x = luaL_checknumber(L, 1);
    const double y = luaL_checknumber(L, 2);
    const double z = luaL_checknumber(L, 3);
    push_cframe(L, Vec3{}, rot_mul(rot_mul(rot_x(x), rot_y(y)), rot_z(z)));
    return 1;
}

int c_inverse(lua_State* L) {
    CFUD* ud = check_cf(L, 1);
    const Rot t = rot_transpose(ud->r);
    push_cframe(L, v_scale(v_rot(t, ud->p), -1.0), t);
    return 1;
}

int c_lerp(lua_State* L) {
    CFUD* a = check_cf(L, 1);
    CFUD* b = check_cf(L, 2);
    const double t = luaL_checknumber(L, 3);
    push_cframe(L, v_add(a->p, v_scale(v_sub(b->p, a->p), t)), a->r);
    return 1;
}

int c_to_world(lua_State* L) {
    CFUD* cf = check_cf(L, 1);
    Vec3 v;
    if (!read_vec(L, 2, v)) return fail(L, "ToWorldSpace expects a Vector3");
    push_vec(L, v_add(v_rot(cf->r, v), cf->p));
    return 1;
}

int c_to_object(lua_State* L) {
    CFUD* cf = check_cf(L, 1);
    Vec3 v;
    if (!read_vec(L, 2, v)) return fail(L, "ToObjectSpace expects a Vector3");
    push_vec(L, v_rot(rot_transpose(cf->r), v_sub(v, cf->p)));
    return 1;
}

int c_index(lua_State* L) {
    CFUD* cf = check_cf(L, 1);
    const char* raw = lua_tostring(L, 2);
    if (!raw) {
        lua_pushnil(L);
        return 1;
    }
    if (std::strcmp(raw, "Position") == 0 || std::strcmp(raw, "p") == 0) {
        push_vec(L, cf->p);
        return 1;
    }
    if (std::strcmp(raw, "X") == 0) {
        lua_pushnumber(L, cf->p.x);
        return 1;
    }
    if (std::strcmp(raw, "Y") == 0) {
        lua_pushnumber(L, cf->p.y);
        return 1;
    }
    if (std::strcmp(raw, "Z") == 0) {
        lua_pushnumber(L, cf->p.z);
        return 1;
    }
    if (std::strcmp(raw, "LookVector") == 0) {
        push_vec(L, Vec3{-cf->r.m[2], -cf->r.m[5], -cf->r.m[8]});
        return 1;
    }
    if (std::strcmp(raw, "RightVector") == 0) {
        push_vec(L, Vec3{cf->r.m[0], cf->r.m[3], cf->r.m[6]});
        return 1;
    }
    if (std::strcmp(raw, "UpVector") == 0) {
        push_vec(L, Vec3{cf->r.m[1], cf->r.m[4], cf->r.m[7]});
        return 1;
    }
    if (std::strcmp(raw, "Inverse") == 0) {
        lua_pushcfunction(L, c_inverse, "Inverse");
        return 1;
    }
    if (std::strcmp(raw, "Lerp") == 0) {
        lua_pushcfunction(L, c_lerp, "Lerp");
        return 1;
    }
    if (std::strcmp(raw, "ToWorldSpace") == 0) {
        lua_pushcfunction(L, c_to_world, "ToWorldSpace");
        return 1;
    }
    if (std::strcmp(raw, "ToObjectSpace") == 0) {
        lua_pushcfunction(L, c_to_object, "ToObjectSpace");
        return 1;
    }
    lua_pushnil(L);
    return 1;
}

int c_newindex(lua_State* L) { return fail(L, "CFrame is immutable"); }

int c_mul(lua_State* L) {
    if (is_ud(L, 1, kCFrameMT)) {
        CFUD* a = check_cf(L, 1);
        if (is_ud(L, 2, kCFrameMT)) {
            CFUD* b = check_cf(L, 2);
            push_cframe(L, v_add(a->p, v_rot(a->r, b->p)), rot_mul(a->r, b->r));
            return 1;
        }
        Vec3 v;
        if (read_vec(L, 2, v)) {
            push_vec(L, v_add(v_rot(a->r, v), a->p));
            return 1;
        }
    }
    return fail(L, "CFrame * : unsupported operands");
}

int c_add(lua_State* L) {
    CFUD* cf = check_cf(L, 1);
    Vec3 v;
    if (!read_vec(L, 2, v)) return fail(L, "CFrame + expects a Vector3");
    push_cframe(L, v_add(cf->p, v), cf->r);
    return 1;
}

int c_sub(lua_State* L) {
    CFUD* cf = check_cf(L, 1);
    Vec3 v;
    if (!read_vec(L, 2, v)) return fail(L, "CFrame - expects a Vector3");
    push_cframe(L, v_sub(cf->p, v), cf->r);
    return 1;
}

int c_eq(lua_State* L) {
    if (!is_ud(L, 1, kCFrameMT) || !is_ud(L, 2, kCFrameMT)) {
        lua_pushboolean(L, 0);
        return 1;
    }
    CFUD* a = check_cf(L, 1);
    CFUD* b = check_cf(L, 2);
    bool same = a->p.x == b->p.x && a->p.y == b->p.y && a->p.z == b->p.z;
    for (int i = 0; same && i < 9; ++i) same = a->r.m[i] == b->r.m[i];
    lua_pushboolean(L, same);
    return 1;
}

int c_tostring(lua_State* L) {
    CFUD* cf = check_cf(L, 1);
    char buf[320];
    std::snprintf(buf, sizeof buf,
                  "%g, %g, %g, %g, %g, %g, %g, %g, %g, %g, %g, %g", cf->p.x, cf->p.y,
                  cf->p.z, cf->r.m[0], cf->r.m[3], cf->r.m[6], cf->r.m[1], cf->r.m[4],
                  cf->r.m[7], cf->r.m[2], cf->r.m[5], cf->r.m[8]);
    lua_pushstring(L, buf);
    return 1;
}

// ------------------------------------------------------- signal/connect ---

int s_connect_impl(lua_State* L, bool once) {
    auto* ud = static_cast<SigUD*>(luaL_checkudata(L, 1, kSignalMT));
    luaL_checktype(L, 2, LUA_TFUNCTION);
    auto c = std::make_shared<Connection>();
    c->sig = ud->sig;
    c->once = once;
    c->fn = lua_ref(L, 2);
    ud->sig->conns.push_back(c);
    push_connection(L, c);
    return 1;
}

int s_connect(lua_State* L) { return s_connect_impl(L, false); }
int s_once(lua_State* L) { return s_connect_impl(L, true); }

int s_wait(lua_State* L) {
    luaL_checkudata(L, 1, kSignalMT);
    // Nothing resumes a parked script thread in this host: Wait parks the script
    // exactly like the engine would until a fire the fixture never delivers.
    return lua_yield(L, 0);
}

int s_fire(lua_State* L) {
    auto* ud = static_cast<SigUD*>(luaL_checkudata(L, 1, kSignalMT));
    const int nargs = lua_gettop(L) - 1;
    fire_signal(L, ud->sig, nargs);
    return 0;
}

int s_index(lua_State* L) {
    luaL_checkudata(L, 1, kSignalMT);
    const char* raw = lua_tostring(L, 2);
    if (!raw) {
        lua_pushnil(L);
        return 1;
    }
    if (std::strcmp(raw, "Connect") == 0) {
        lua_pushcfunction(L, s_connect, "Connect");
        return 1;
    }
    if (std::strcmp(raw, "Once") == 0) {
        lua_pushcfunction(L, s_once, "Once");
        return 1;
    }
    if (std::strcmp(raw, "Wait") == 0) {
        lua_pushcfunction(L, s_wait, "Wait");
        return 1;
    }
    if (std::strcmp(raw, "Fire") == 0) {
        lua_pushcfunction(L, s_fire, "Fire");
        return 1;
    }
    lua_pushnil(L);
    return 1;
}

int cn_disconnect(lua_State* L) {
    auto* ud = static_cast<ConnUD*>(luaL_checkudata(L, 1, kConnMT));
    if (ud->conn) ud->conn->connected = false;
    return 0;
}

int cn_index(lua_State* L) {
    auto* ud = static_cast<ConnUD*>(luaL_checkudata(L, 1, kConnMT));
    const char* raw = lua_tostring(L, 2);
    if (!raw) {
        lua_pushnil(L);
        return 1;
    }
    if (std::strcmp(raw, "Connected") == 0) {
        lua_pushboolean(L, (ud->conn && ud->conn->connected) ? 1 : 0);
        return 1;
    }
    if (std::strcmp(raw, "Disconnect") == 0) {
        lua_pushcfunction(L, cn_disconnect, "Disconnect");
        return 1;
    }
    lua_pushnil(L);
    return 1;
}

// ------------------------------------------------------------- task glue ---

int t_spawn(lua_State* L) {
    if (!lua_isfunction(L, 1)) {
        lua_pushnil(L);
        return 1;
    }
    const int nargs = lua_gettop(L) - 1;
    lua_State* co = lua_newthread(L);
    lua_pushvalue(L, 1);
    lua_xmove(L, co, 1);
    for (int i = 0; i < nargs; ++i) {
        lua_pushvalue(L, 2 + i);
        lua_xmove(L, co, 1);
    }
    const int rc = lua_resume(co, L, nargs);
    if (rc != 0 && rc != LUA_YIELD) {
        const char* msg = lua_tostring(co, -1);
        std::printf("rbxtarget: dm: task.spawn error: %s\n", msg ? msg : "unknown");
        std::fflush(stdout);
    }
    return 1;  // the coroutine, same as Roblox
}

int t_delay(lua_State* L) {
    const double t = luaL_optnumber(L, 1, 0.0);
    luaL_checktype(L, 2, LUA_TFUNCTION);
    const int n = lua_gettop(L);
    lua_createtable(L, n - 1, 0);
    const int tbl = lua_gettop(L);
    for (int i = 2; i <= n; ++i) {
        lua_pushvalue(L, i);
        lua_rawseti(L, tbl, i - 1);
    }
    const int ref = lua_ref(L, tbl);
    lua_pop(L, 1);
    if (g_fx) g_fx->timers.push_back({g_fx->elapsed + (t > 0.0 ? t : 0.0), ref});
    return 0;
}

int t_wait(lua_State* L) {
    const double t = luaL_optnumber(L, 1, 0.0);
    lua_pushnumber(L, t);
    return lua_yield(L, 1);
}

int g_time(lua_State* L) {
    lua_pushnumber(L, g_fx ? g_fx->elapsed : 0.0);
    return 1;
}

int g_tick(lua_State* L) {
    lua_pushnumber(L, 1700000000.0 + (g_fx ? g_fx->elapsed : 0.0));
    return 1;
}

// ------------------------------------------------------------------ enum ---

int et_index(lua_State* L) {
    const char* raw = lua_tostring(L, 2);
    if (!raw) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushvalue(L, 2);
    lua_rawget(L, 1);
    if (!lua_isnil(L, -1)) return 1;
    lua_pop(L, 1);

    lua_newtable(L);
    const int item = lua_gettop(L);
    lua_pushstring(L, raw);
    lua_setfield(L, item, "Name");
    lua_getfield(L, 1, "__next");
    const double value = lua_tonumber(L, -1) + 1.0;
    lua_pop(L, 1);
    lua_pushnumber(L, value);
    lua_setfield(L, 1, "__next");
    lua_pushnumber(L, value);
    lua_setfield(L, item, "Value");
    lua_pushvalue(L, 1);
    lua_setfield(L, item, "EnumType");

    lua_pushvalue(L, 2);
    lua_pushvalue(L, item);
    lua_rawset(L, 1);
    return 1;
}

int e_index(lua_State* L) {
    const char* raw = lua_tostring(L, 2);
    if (!raw) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushvalue(L, 2);
    lua_rawget(L, 1);
    if (lua_istable(L, -1)) return 1;
    lua_pop(L, 1);

    lua_newtable(L);
    const int type = lua_gettop(L);
    lua_pushstring(L, raw);
    lua_setfield(L, type, "__name");
    lua_pushnumber(L, 0);
    lua_setfield(L, type, "__next");
    lua_newtable(L);
    lua_pushcfunction(L, et_index, "EnumType");
    lua_setfield(L, -2, "__index");
    lua_setmetatable(L, type);

    lua_pushvalue(L, 2);
    lua_pushvalue(L, type);
    lua_rawset(L, 1);
    return 1;
}

// ----------------------------------------------------------- registration ---

void register_metatables(lua_State* L) {
    luaL_newmetatable(L, kInstanceMT);
    lua_pushcfunction(L, instance_index, "__index");
    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, instance_newindex, "__newindex");
    lua_setfield(L, -2, "__newindex");
    lua_pushcfunction(L, instance_tostring, "__tostring");
    lua_setfield(L, -2, "__tostring");
    lua_pushstring(L, "Instance");
    lua_setfield(L, -2, "__type");
    lua_pop(L, 1);

    luaL_newmetatable(L, kVectorMT);
    lua_pushcfunction(L, v_index, "__index");
    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, v_newindex, "__newindex");
    lua_setfield(L, -2, "__newindex");
    lua_pushcfunction(L, v_add_m, "__add");
    lua_setfield(L, -2, "__add");
    lua_pushcfunction(L, v_sub_m, "__sub");
    lua_setfield(L, -2, "__sub");
    lua_pushcfunction(L, v_mul_m, "__mul");
    lua_setfield(L, -2, "__mul");
    lua_pushcfunction(L, v_div_m, "__div");
    lua_setfield(L, -2, "__div");
    lua_pushcfunction(L, v_unm, "__unm");
    lua_setfield(L, -2, "__unm");
    lua_pushcfunction(L, v_eq, "__eq");
    lua_setfield(L, -2, "__eq");
    lua_pushcfunction(L, v_tostring, "__tostring");
    lua_setfield(L, -2, "__tostring");
    lua_pushstring(L, "Vector3");
    lua_setfield(L, -2, "__type");
    lua_pop(L, 1);

    luaL_newmetatable(L, kCFrameMT);
    lua_pushcfunction(L, c_index, "__index");
    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, c_newindex, "__newindex");
    lua_setfield(L, -2, "__newindex");
    lua_pushcfunction(L, c_mul, "__mul");
    lua_setfield(L, -2, "__mul");
    lua_pushcfunction(L, c_add, "__add");
    lua_setfield(L, -2, "__add");
    lua_pushcfunction(L, c_sub, "__sub");
    lua_setfield(L, -2, "__sub");
    lua_pushcfunction(L, c_eq, "__eq");
    lua_setfield(L, -2, "__eq");
    lua_pushcfunction(L, c_tostring, "__tostring");
    lua_setfield(L, -2, "__tostring");
    lua_pushstring(L, "CFrame");
    lua_setfield(L, -2, "__type");
    lua_pop(L, 1);

    luaL_newmetatable(L, kSignalMT);
    lua_pushcfunction(L, s_index, "__index");
    lua_setfield(L, -2, "__index");
    lua_pushstring(L, "RBXScriptSignal");
    lua_setfield(L, -2, "__type");
    lua_pop(L, 1);

    luaL_newmetatable(L, kConnMT);
    lua_pushcfunction(L, cn_index, "__index");
    lua_setfield(L, -2, "__index");
    lua_pushstring(L, "RBXScriptConnection");
    lua_setfield(L, -2, "__type");
    lua_pop(L, 1);
}

// ---------------------------------------------------------------- world ----

Instance* ensure_service(lua_State* L, const char* name) {
    Instance* svc = find_child(g_fx->game, name);
    if (!svc) {
        svc = make_instance(L, name, name);
        reparent(svc, g_fx->game);
    }
    return svc;
}

void build_tree(lua_State* L) {
    Fixture* fx = g_fx;

    fx->game = make_instance(L, "DataModel", "rbxtarget");
    fx->game->nums["PlaceId"] = 0.0;
    fx->game->nums["GameId"] = 0.0;
    fx->game->nums["__frames"] = 0.0;
    fx->game->nums["__elapsed"] = 0.0;
    fx->game->strs["JobId"] = "rbxtarget";
    fx->game->strs["PlaceVersion"] = "1";

    fx->workspace = ensure_service(L, "Workspace");
    fx->workspace->nums["Gravity"] = 196.2;
    fx->workspace->nums["DistributedGameTime"] = 0.0;
    fx->workspace->nums["FallenPartsDestroyHeight"] = -500.0;
    fx->workspace->bools["StreamingEnabled"] = false;

    fx->players = ensure_service(L, "Players");
    fx->players->nums["MaxPlayers"] = 1.0;
    fx->players->nums["PlayerCount"] = 1.0;

    fx->run_service = ensure_service(L, "RunService");
    fx->run_service->nums["FrameTime"] = 1.0 / 60.0;

    fx->lighting = ensure_service(L, "Lighting");
    fx->lighting->nums["Brightness"] = 2.0;
    fx->lighting->nums["ClockTime"] = 14.0;

    for (const char* name : {"ReplicatedFirst", "ReplicatedStorage", "StarterGui",
                             "StarterPack", "StarterPlayer", "SoundService",
                             "UserInputService", "TweenService"}) {
        ensure_service(L, name);
    }
    if (Instance* sp = find_child(fx->game, "StarterPlayer")) {
        for (const char* name : {"StarterPlayerScripts", "StarterCharacterScripts"}) {
            Instance* folder = make_instance(L, "Folder", name);
            reparent(folder, sp);
        }
    }

    fx->camera = make_instance(L, "Camera", "Camera");
    fx->camera->pos = Vec3{0, 10, 15};
    fx->camera->rot = look_rot(fx->camera->pos, Vec3{0, 2, 0});
    reparent(fx->camera, fx->workspace);
    set_prop_instance(L, fx->workspace, "CurrentCamera", fx->camera);

    fx->local_player = make_instance(L, "Player", "LocalPlayer");
    fx->local_player->strs["DisplayName"] = "LocalPlayer";
    reparent(fx->local_player, fx->players);

    fx->character = make_instance(L, "Model", "LocalPlayer");
    reparent(fx->character, fx->workspace);

    fx->root = make_instance(L, "Part", "HumanoidRootPart");
    fx->root->pos = Vec3{0, 5, 0};
    set_prop_vec(L, fx->root, "Size", Vec3{2, 2, 1});
    reparent(fx->root, fx->character);

    Instance* head = make_instance(L, "Part", "Head");
    head->pos = Vec3{0, 6.5, 0};
    set_prop_vec(L, head, "Size", Vec3{2, 1, 1});
    reparent(head, fx->character);

    fx->humanoid = make_instance(L, "Humanoid", "Humanoid");
    reparent(fx->humanoid, fx->character);

    set_prop_instance(L, fx->character, "PrimaryPart", fx->root);
    set_prop_instance(L, fx->local_player, "Character", fx->character);
    set_prop_instance(L, fx->players, "LocalPlayer", fx->local_player);
    set_prop_instance(L, fx->camera, "CameraSubject", fx->humanoid);

    fx->heartbeat = get_signal(fx->run_service, "Heartbeat");
    fx->stepped = get_signal(fx->run_service, "Stepped");
    fx->render_stepped = get_signal(fx->run_service, "RenderStepped");
}

int i_new(lua_State* L) {
    const char* cls = luaL_checkstring(L, 1);
    Instance* in = make_instance(L, cls, cls);
    if (!lua_isnoneornil(L, 2)) reparent(in, check_instance(L, 2));
    push_instance(L, in);
    return 1;
}

void install_globals(lua_State* L) {
    lua_newtable(L);
    lua_pushcfunction(L, i_new, "new");
    lua_setfield(L, -2, "new");
    lua_setglobal(L, "Instance");

    lua_newtable(L);
    lua_pushcfunction(L, v_new, "new");
    lua_setfield(L, -2, "new");
    push_vec(L, Vec3{});
    lua_setfield(L, -2, "zero");
    push_vec(L, Vec3{1, 1, 1});
    lua_setfield(L, -2, "one");
    lua_setglobal(L, "Vector3");

    lua_newtable(L);
    lua_pushcfunction(L, c_new, "new");
    lua_setfield(L, -2, "new");
    lua_pushcfunction(L, c_look_at, "lookAt");
    lua_setfield(L, -2, "lookAt");
    lua_pushcfunction(L, c_angles, "Angles");
    lua_setfield(L, -2, "Angles");
    lua_pushcfunction(L, c_angles, "fromEulerAnglesXYZ");
    lua_setfield(L, -2, "fromEulerAnglesXYZ");
    lua_pushcfunction(L, c_angles, "fromOrientation");
    lua_setfield(L, -2, "fromOrientation");
    push_cframe(L, Vec3{}, Rot{});
    lua_setfield(L, -2, "identity");
    lua_setglobal(L, "CFrame");

    lua_newtable(L);
    lua_pushcfunction(L, t_spawn, "spawn");
    lua_setfield(L, -2, "spawn");
    lua_pushcfunction(L, t_spawn, "defer");
    lua_setfield(L, -2, "defer");
    lua_pushcfunction(L, t_delay, "delay");
    lua_setfield(L, -2, "delay");
    lua_pushcfunction(L, t_wait, "wait");
    lua_setfield(L, -2, "wait");
    lua_setglobal(L, "task");

    lua_pushcfunction(L, t_wait, "wait");
    lua_setglobal(L, "wait");
    lua_pushcfunction(L, t_spawn, "spawn");
    lua_setglobal(L, "spawn");
    lua_pushcfunction(L, t_delay, "delay");
    lua_setglobal(L, "delay");
    lua_pushcfunction(L, g_time, "time");
    lua_setglobal(L, "time");
    lua_pushcfunction(L, g_tick, "tick");
    lua_setglobal(L, "tick");

    lua_newtable(L);
    lua_newtable(L);
    lua_pushcfunction(L, e_index, "__index");
    lua_setfield(L, -2, "__index");
    lua_setmetatable(L, -2);
    lua_setglobal(L, "Enum");

    push_instance(L, g_fx->game);
    lua_setglobal(L, "game");
    push_instance(L, g_fx->workspace);
    lua_setglobal(L, "workspace");
}

// ------------------------------------------------------------- integrate ---

void integrate(Fixture* fx, double dt) {
    // Pass 1: movers act on their parent.
    for (auto& up : fx->all) {
        Instance* in = up.get();
        if (!in->parent || in->destroyed) continue;
        if (in->cls == "BodyVelocity" && in->has_velocity) {
            in->parent->pos = v_add(in->parent->pos, v_scale(in->velocity, dt));
            in->parent->velocity = in->velocity;
            in->parent->has_velocity = true;
            in->parent->moved = true;
        } else if (in->cls == "BodyPosition" && in->has_target) {
            in->parent->pos = in->target;
            in->parent->moved = true;
        }
    }
    // Pass 2: a base part with a Velocity of its own integrates once. Anything a
    // mover already displaced is skipped so one tick is never two moves.
    for (auto& up : fx->all) {
        Instance* in = up.get();
        const bool moved = in->moved;
        in->moved = false;
        if (moved || in->anchored || !is_basepart(in->cls) || !in->has_velocity) continue;
        in->pos = v_add(in->pos, v_scale(in->velocity, dt));
    }
}

void run_timers(lua_State* L, Fixture* fx) {
    std::vector<Fixture::Timer> due;
    for (auto it = fx->timers.begin(); it != fx->timers.end();) {
        if (it->due <= fx->elapsed) {
            due.push_back(*it);
            it = fx->timers.erase(it);
        } else {
            ++it;
        }
    }
    for (const auto& t : due) {
        lua_rawgeti(L, LUA_REGISTRYINDEX, t.ref);
        const int tbl = lua_gettop(L);
        const int n = (int)lua_objlen(L, tbl);
        if (n >= 1) {
            lua_rawgeti(L, tbl, 1);
            for (int i = 2; i <= n; ++i) lua_rawgeti(L, tbl, i);
            if (lua_pcall(L, n - 1, 0, 0) != 0) {
                const char* msg = lua_tostring(L, -1);
                std::printf("rbxtarget: dm: task.delay error: %s\n", msg ? msg : "unknown");
                std::fflush(stdout);
                lua_pop(L, 1);
            }
        }
        lua_settop(L, tbl - 1);
        lua_unref(L, t.ref);
    }
}

}  // namespace

// ---------------------------------------------------------------- public ---

void dm::install(lua_State* L) {
    if (!L) return;
    g_fx = new Fixture();
    register_metatables(L);
    lua_newtable(L);
    lua_setfield(L, LUA_REGISTRYINDEX, "dm.instances");
    build_tree(L);
    install_globals(L);
}

void dm::tick(lua_State* L, double dt) {
    Fixture* fx = g_fx;
    if (!L || !fx || !fx->game) return;
    if (!(dt > 0.0) || dt > 1.0) dt = 0.02;

    fx->elapsed += dt;
    ++fx->frames;

    lua_pushnumber(L, dt);
    fire_signal(L, fx->render_stepped, 1);

    integrate(fx, dt);

    fx->game->nums["__frames"] = static_cast<double>(fx->frames);
    fx->game->nums["__elapsed"] = fx->elapsed;
    if (fx->workspace) fx->workspace->nums["DistributedGameTime"] = fx->elapsed;
    if (fx->run_service) fx->run_service->nums["FrameTime"] = dt;

    lua_pushnumber(L, fx->elapsed);
    lua_pushnumber(L, dt);
    fire_signal(L, fx->stepped, 2);

    lua_pushnumber(L, dt);
    fire_signal(L, fx->heartbeat, 1);

    run_timers(L, fx);
}
