// file: src/luau/sign.hpp - 0.751 bytecode post-processing: opcode encoding and
// trailer signing. Both steps are required by the live client's loader:
//   * the low byte of every instruction word carries opcode * 227 (mod 256);
//   * the payload ends in a 24-byte trailer whose 16-byte signature is a
//     128-bit GF(2) quadratic preimage of BLAKE3(body)[4..16].
// The 8-byte loader magic is NOT added here - luau_load_thunk prefixes the
// build-derived signature when it is absent, so the signed body is a plain
//   [Luau payload][24-byte trailer]
// and becomes [magic][payload][trailer] at the one load door.
#pragma once

#include <string>

namespace rbx::sign {

// Rewrites each proto's opcode low bytes in place (opcode * 227 & 0xFF).
// Walks every instruction with Luau::getOpLength so auxiliary words are left
// untouched. Returns false with `err` when the stream does not parse.
bool encode_opcodes(std::string& body, std::string& err);

// Appends the 24-byte trailer for `body` (body = encoded Luau payload without
// the magic). Tables load once from RBXEXEC_TABLES, else from
// %LOCALAPPDATA%\rbxexec\tables. Returns false with `err` when the tables are
// absent or the solver cannot produce a verified preimage.
bool sign_body(const std::string& body, std::string& out, std::string& err);

// Loads the signer tables if they are not loaded yet.
bool ensure_tables(std::string& err);

}  // namespace rbx::sign
