// SPDX-License-Identifier: MIT
// x86-64 host open(2) flag remapping — identity, no translation needed.
// Included by Syscalls.h inside namespace FEX::HLE.

inline static int RemapFromX86Flags(int flags) {
  return flags;
}

inline static int RemapToX86Flags(int flags) {
  return flags;
}

inline static int RemapFromX86MmapFlags(int flags, bool Is64Bit) {
  constexpr int X86_MAP_32BIT          = 0x0040;
  constexpr int INTERNAL_MAP_32BIT     = 0x01000000;
  constexpr int UNKNOWN_FLAG_SURROGATE = 0x02000000;

  int new_flags = 0;
  if (flags & INTERNAL_MAP_32BIT) {
    flags &= ~INTERNAL_MAP_32BIT;
    new_flags |= UNKNOWN_FLAG_SURROGATE;
  }
  if (flags & X86_MAP_32BIT) {
    flags &= ~X86_MAP_32BIT;
    if (Is64Bit) {
      new_flags |= INTERNAL_MAP_32BIT;
    }
  }
  return flags | new_flags;
}

inline static int RemapFromX86MlockallFlags(int flags) {
  return flags;
}
