// file: harness/datamodel.hpp — DataModel-shaped fixture for the offline host
//
// The executor is only half-testable against a bare VM: everything a real script
// touches (game:GetService, Instance.new, workspace, RenderStepped, the character
// rig) lives in the engine's object layer, not in Luau. This fixture is the
// smallest object layer that keeps those calls honest: a tree, property access,
// signals the pump fires, and a one-frame integrator so a BodyVelocity actually
// moves the part it is parented to.
//
// It is a fixture, not a reimplementation. Classes, defaults and behaviour are
// the subset a script needs to arm and observe motion; nothing here claims to be
// the engine.
#pragma once

extern "C" {
#include "lua.h"
}

namespace dm {

// Builds the fixture tree and installs the globals a Roblox script expects:
// game, workspace, Instance, Vector3, CFrame, Enum and a typeof that names the
// fixture's userdata types.
void install(lua_State* L);

// One frame: RenderStepped fires, BodyVelocity is applied to its parent,
// Velocity integrates into CFrame, Heartbeat fires. Call from the pump loop so
// connections run on the host thread, exactly where the engine runs them.
void tick(lua_State* L, double dt);

}  // namespace dm
