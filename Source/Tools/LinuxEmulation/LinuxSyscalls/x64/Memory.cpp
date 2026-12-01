// SPDX-License-Identifier: MIT
/*
$info$
tags: LinuxSyscalls|syscalls-x86-64
$end_info$
*/

#include "LinuxSyscalls/GranuleMemory.h"
#include "LinuxSyscalls/LinuxAllocator.h"
#include "LinuxSyscalls/Syscalls.h"
#include "LinuxSyscalls/x64/Syscalls.h"
#include <FEXCore/Core/Context.h>
#include <FEXCore/Debug/InternalThreadState.h>

#include <FEXCore/IR/IR.h>

#include <sys/mman.h>
#include <sys/shm.h>
#include <unistd.h>

#include <FEXCore/Core/Context.h>
#include <FEXCore/Config/Config.h>
#include <FEXCore/Utils/Allocator.h>
#include <FEXCore/Utils/MathUtils.h>

namespace FEX::HLE::x64 {

void RegisterMemory(FEX::HLE::SyscallHandler* Handler) {
  using namespace FEXCore::IR;

  REGISTER_SYSCALL_IMPL_X64(
    mmap, [](FEXCore::Core::CpuStateFrame* Frame, void* addr, size_t length, int prot, int flags, int fd, off_t offset) -> uint64_t {
      if (length == 0) {
        return -EINVAL;
      }
      const uint64_t AlignedLen = FEXCore::AlignUp(length, FEXCore::Utils::FEX_GUEST_PAGE_SIZE);
      if (AlignedLen == 0 || AlignedLen > FEX::HLE::X86_64_USER_VA_LIMIT) {
        return -ENOMEM;
      }

      const int HostFlags = FEX::HLE::RemapFromX86MmapFlags(flags, true);
      if (!(HostFlags & FEX::HLE::FEX_MAP_32BIT)) {
        const uint64_t GuestAddr = reinterpret_cast<uint64_t>(addr);
        const bool Fixed = (HostFlags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) != 0;
        if (Fixed) {
          if (GuestAddr & ~FEXCore::Utils::FEX_GUEST_PAGE_MASK) {
            return -EINVAL;
          }
          if (GuestAddr >= FEX::HLE::X86_64_USER_VA_LIMIT || FEX::HLE::X86_64_USER_VA_LIMIT - AlignedLen < GuestAddr) {
            return -ENOMEM;
          }
        } else if (GuestAddr != 0 &&
                   (GuestAddr >= FEX::HLE::X86_64_USER_VA_LIMIT || FEX::HLE::X86_64_USER_VA_LIMIT - AlignedLen < GuestAddr)) {
          // Drop hints above the 47-bit x86-64 user VA ceiling so a 52-bit Radix
          // MMU ppc64le kernel never expands addr_limit above 128 TiB or hands
          // back non-47-bit pointers.
          addr = nullptr;
        }
      }

      // 64K host: a MAP_FIXED the host cannot represent, or an unrepresentable
      // file offset, is emulated here. Returns false on a 4K host and for every
      // request a 64K host can take directly, which is the common case.
      uint64_t Emulated {};
      if (FEX::HLE::Granule::Mmap(Frame->Thread, true, addr, length, prot, HostFlags, fd, offset, &Emulated)) {
        return Emulated;
      }
      return (uint64_t)FEX::HLE::_SyscallHandler->GuestMmap(Frame->Thread, addr, length, prot, HostFlags, fd, offset);
    });

  REGISTER_SYSCALL_IMPL_X64(munmap, [](FEXCore::Core::CpuStateFrame* Frame, void* addr, size_t length) -> uint64_t {
    const uint64_t GuestAddr = reinterpret_cast<uint64_t>(addr);
    if ((GuestAddr & ~FEXCore::Utils::FEX_GUEST_PAGE_MASK) || length == 0) {
      return -EINVAL;
    }
    const uint64_t AlignedLen = FEXCore::AlignUp(length, FEXCore::Utils::FEX_GUEST_PAGE_SIZE);
    if (AlignedLen == 0 || GuestAddr >= FEX::HLE::X86_64_USER_VA_LIMIT || FEX::HLE::X86_64_USER_VA_LIMIT - AlignedLen < GuestAddr) {
      return -EINVAL;
    }

    uint64_t Emulated {};
    if (FEX::HLE::Granule::Munmap(Frame->Thread, addr, length, &Emulated)) {
      return Emulated;
    }
    return FEX::HLE::_SyscallHandler->GuestMunmap(Frame->Thread, addr, length);
  });

  REGISTER_SYSCALL_IMPL_X64(
    mremap, [](FEXCore::Core::CpuStateFrame* Frame, void* old_address, size_t old_size, size_t new_size, int flags, void* new_address) -> uint64_t {
      const uint64_t OldAddr = reinterpret_cast<uint64_t>(old_address);
      if ((OldAddr & ~FEXCore::Utils::FEX_GUEST_PAGE_MASK) || new_size == 0) {
        return -EINVAL;
      }
      const uint64_t AlignedOld = FEXCore::AlignUp(old_size, FEXCore::Utils::FEX_GUEST_PAGE_SIZE);
      const uint64_t AlignedNew = FEXCore::AlignUp(new_size, FEXCore::Utils::FEX_GUEST_PAGE_SIZE);
      if (AlignedNew == 0 || (old_size != 0 && AlignedOld == 0)) {
        return -EINVAL;
      }
      if (OldAddr >= FEX::HLE::X86_64_USER_VA_LIMIT || FEX::HLE::X86_64_USER_VA_LIMIT - AlignedOld < OldAddr) {
        return -EFAULT;
      }
      if (AlignedNew > FEX::HLE::X86_64_USER_VA_LIMIT) {
        return -ENOMEM;
      }
      constexpr int kMremapFixed = 2; // MREMAP_FIXED
      if (flags & kMremapFixed) {
        const uint64_t NewAddr = reinterpret_cast<uint64_t>(new_address);
        if ((NewAddr & ~FEXCore::Utils::FEX_GUEST_PAGE_MASK) || NewAddr >= FEX::HLE::X86_64_USER_VA_LIMIT ||
            FEX::HLE::X86_64_USER_VA_LIMIT - AlignedNew < NewAddr) {
          return -EINVAL;
        }
      }

      uint64_t Emulated {};
      if (FEX::HLE::Granule::Mremap(Frame->Thread, true, old_address, old_size, new_size, flags, new_address, &Emulated)) {
        return Emulated;
      }
      return FEX::HLE::_SyscallHandler->GuestMremap(true, Frame->Thread, old_address, old_size, new_size, flags, new_address);
    });

  REGISTER_SYSCALL_IMPL_X64(mprotect, [](FEXCore::Core::CpuStateFrame* Frame, void* addr, size_t len, int prot) -> uint64_t {
    const uint64_t GuestAddr = reinterpret_cast<uint64_t>(addr);
    if (GuestAddr & ~FEXCore::Utils::FEX_GUEST_PAGE_MASK) {
      return -EINVAL;
    }
    if (len != 0) {
      const uint64_t AlignedLen = FEXCore::AlignUp(len, FEXCore::Utils::FEX_GUEST_PAGE_SIZE);
      if (AlignedLen == 0) {
        return -EINVAL;
      }
      if (GuestAddr >= FEX::HLE::X86_64_USER_VA_LIMIT || FEX::HLE::X86_64_USER_VA_LIMIT - AlignedLen < GuestAddr) {
        return -ENOMEM;
      }
    }

    uint64_t Emulated {};
    if (FEX::HLE::Granule::Mprotect(Frame->Thread, addr, len, prot, &Emulated)) {
      return Emulated;
    }
    return FEX::HLE::_SyscallHandler->GuestMprotect(Frame->Thread, addr, len, prot);
  });

  REGISTER_SYSCALL_IMPL_X64(mlockall, [](FEXCore::Core::CpuStateFrame* Frame, int flags) -> uint64_t {
    uint64_t Result = ::mlockall(FEX::HLE::RemapFromX86MlockallFlags(flags));
    SYSCALL_ERRNO();
  });

  REGISTER_SYSCALL_IMPL_X64(shmat, ([](FEXCore::Core::CpuStateFrame* Frame, int shmid, const void* shmaddr, int shmflg) -> uint64_t {
                              return FEX::HLE::_SyscallHandler->GuestShmat(true, Frame->Thread, shmid, shmaddr, shmflg);
                            }));

  REGISTER_SYSCALL_IMPL_X64(shmdt, [](FEXCore::Core::CpuStateFrame* Frame, const void* shmaddr) -> uint64_t {
    return FEX::HLE::_SyscallHandler->GuestShmdt(true, Frame->Thread, shmaddr);
  });
}
} // namespace FEX::HLE::x64
