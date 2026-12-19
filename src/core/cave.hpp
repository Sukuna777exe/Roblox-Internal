// file: src/core/cave.hpp - stub-in-a-signed-module vehicle
#pragma once
#include <windows.h>

namespace rbx::core::cave {

// Finds padding inside an executable section of a loaded, signed system module,
// writes a 14-byte "bump a counter and return" stub there, and arms the timer
// queue against it. Returns false (and logs why) if no usable cave exists.
//
// Why: a naked timer that calls into the mapped image dies with 0xC0000409 a few
// seconds after the callback starts firing. The one property an unbacked
// allocation cannot fake is "this address belongs to a module the loader knows".
// Inside a function that .pdata describes, even an unwind-based scan sees an
// ordinary frame. If this survives where the naked variant died, the check is
// address-based and the same cave becomes the executor's home.
bool arm();

// True when the injector that mapped this image prepared parked-aware stubs
// (cave.txt has dance=1 for this pid). In that mode no vector handler, timer or
// callback may point into the mapped image: the injector restores the host's own
// bytes over the image's pages through every periodic gate scan, so anything
// that fired inside that window would execute the host's code as a callback.
bool dance_mode();

// The injector's dance mailbox inflight counter (box+0x04), or null outside
// dance mode. Mapped entry points (rbx_tq_entry, postresume_hook) increment it
// on entry and decrement it before returning so the injector only restores the
// host's pages when no thread is executing inside this image.
volatile LONG* dance_inflight();

// The injector's parked flag (box+0x00), or null outside dance mode. While it
// is non-zero the injector is about to replace this image's pages with the
// host's own bytes; no new job may start and a running job yields out.
volatile LONG* dance_parked();

// Milliseconds of process uptime until the next park window opens, from the
// schedule the injector publishes in the mailbox (box+0x30 gate_first_ms,
// box+0x38 period_ms, box+0x40 lead_ms). Returns -1 when no schedule is there.
long long dance_park_runway_ms();

// Base of the injector's dance mailbox page (box+0 parked, box+4 inflight,
// box+8 TQ target, box+0x10 postresume active, box+0x18 parked target).
uintptr_t dance_box();

}  // namespace rbx::core::cave
