// SPDX-License-Identifier: MIT
// PPC64LE host open(2) flag remapping.
// Translates x86-64 O_* flag values to/from the ppc64le kernel values.
// Included by Syscalls.h inside namespace FEX::HLE.
//
// Flag         x86-64    ppc64le
// O_DIRECT    040000    0400000
// O_LARGEFILE 0100000   0200000
// O_DIRECTORY 0200000   040000
// O_NOFOLLOW  0400000   0100000

inline static int RemapFromX86Flags(int flags) {
  constexpr int X86_O_DIRECT    = 040000;
  constexpr int X86_O_LARGEFILE = 0100000;
  constexpr int X86_O_DIRECTORY = 0200000;
  constexpr int X86_O_NOFOLLOW  = 0400000;

  constexpr int PPC_O_DIRECTORY = 040000;
  constexpr int PPC_O_NOFOLLOW  = 0100000;
  constexpr int PPC_O_LARGEFILE = 0200000;
  constexpr int PPC_O_DIRECT    = 0400000;

  int new_flags = 0;
  if (flags & X86_O_DIRECT)    { flags &= ~X86_O_DIRECT;    new_flags |= PPC_O_DIRECT;    }
  if (flags & X86_O_LARGEFILE) { flags &= ~X86_O_LARGEFILE; new_flags |= PPC_O_LARGEFILE; }
  if (flags & X86_O_DIRECTORY) { flags &= ~X86_O_DIRECTORY; new_flags |= PPC_O_DIRECTORY; }
  if (flags & X86_O_NOFOLLOW)  { flags &= ~X86_O_NOFOLLOW;  new_flags |= PPC_O_NOFOLLOW;  }
  return flags | new_flags;
}

inline static int RemapToX86Flags(int flags) {
  constexpr int X86_O_DIRECT    = 040000;
  constexpr int X86_O_LARGEFILE = 0100000;
  constexpr int X86_O_DIRECTORY = 0200000;
  constexpr int X86_O_NOFOLLOW  = 0400000;

  constexpr int PPC_O_DIRECTORY = 040000;
  constexpr int PPC_O_NOFOLLOW  = 0100000;
  constexpr int PPC_O_LARGEFILE = 0200000;
  constexpr int PPC_O_DIRECT    = 0400000;

  int new_flags = 0;
  if (flags & PPC_O_DIRECT)    { flags &= ~PPC_O_DIRECT;    new_flags |= X86_O_DIRECT;    }
  if (flags & PPC_O_LARGEFILE) { flags &= ~PPC_O_LARGEFILE; new_flags |= X86_O_LARGEFILE; }
  if (flags & PPC_O_DIRECTORY) { flags &= ~PPC_O_DIRECTORY; new_flags |= X86_O_DIRECTORY; }
  if (flags & PPC_O_NOFOLLOW)  { flags &= ~PPC_O_NOFOLLOW;  new_flags |= X86_O_NOFOLLOW;  }
  return flags | new_flags;
}

// PPC64LE host mmap(2) and mlockall(2) flag remapping.
//
// Flag            x86 / x86-64   ppc64le
// MAP_32BIT       0x0040 (x64)   (none — 0x0040 IS MAP_NORESERVE on ppc64le!)
// MAP_LOCKED      0x2000         0x0080
// MAP_NORESERVE   0x4000         0x0040
//
// MCL_CURRENT     0x0001         0x2000
// MCL_FUTURE      0x0002         0x4000
// MCL_ONFAULT     0x0004         0x8000
inline static int RemapFromX86MmapFlags(int flags, bool Is64Bit) {
  constexpr int X86_MAP_32BIT     = 0x0040;
  constexpr int X86_MAP_LOCKED    = 0x2000;
  constexpr int X86_MAP_NORESERVE = 0x4000;

  constexpr int PPC_MAP_NORESERVE = 0x0040;
  constexpr int PPC_MAP_LOCKED    = 0x0080;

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
  if (flags & X86_MAP_LOCKED)    { flags &= ~X86_MAP_LOCKED;    new_flags |= PPC_MAP_LOCKED;    }
  if (flags & X86_MAP_NORESERVE) { flags &= ~X86_MAP_NORESERVE; new_flags |= PPC_MAP_NORESERVE; }
  return flags | new_flags;
}

inline static int RemapFromX86MlockallFlags(int flags) {
  constexpr int X86_MCL_CURRENT = 1;
  constexpr int X86_MCL_FUTURE  = 2;
  constexpr int X86_MCL_ONFAULT = 4;

  constexpr int PPC_MCL_CURRENT = 0x2000;
  constexpr int PPC_MCL_FUTURE  = 0x4000;
  constexpr int PPC_MCL_ONFAULT = 0x8000;

  int new_flags = 0;
  if (flags & X86_MCL_CURRENT) { flags &= ~X86_MCL_CURRENT; new_flags |= PPC_MCL_CURRENT; }
  if (flags & X86_MCL_FUTURE)  { flags &= ~X86_MCL_FUTURE;  new_flags |= PPC_MCL_FUTURE;  }
  if (flags & X86_MCL_ONFAULT) { flags &= ~X86_MCL_ONFAULT; new_flags |= PPC_MCL_ONFAULT; }
  return flags | new_flags;
}
