#pragma once

#include <cstdint>

namespace des {

// Opcode 0x1002 (MINIWIN): safe non-spinning window minimization when enable == 0.
// When enable != 0, returns true as a no-op matching stock behavior.
bool HandleMiniWinCommand(std::uint8_t enable) noexcept;

// Opcode 0x1005 (SWOEMV):
// - If p1 > 1000: calls ChangeDisplaySettingsW (p0 != 0 sets p1 x p2 @ p0 Hz with CDS_FULLSCREEN;
//   p0 == 0 restores default registry display mode).
// - If p1 <= 1000: returns true as a no-op (matching stock dead g_64828 behavior; zero LenovoIPF.dll dep).
bool HandleSwOemvCommand(std::uint16_t p0, std::uint16_t p1, std::uint16_t p2) noexcept;

} // namespace des
