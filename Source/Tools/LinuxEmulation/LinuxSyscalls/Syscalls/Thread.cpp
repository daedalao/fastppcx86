// SPDX-License-Identifier: MIT
/*
$info$
tags: LinuxSyscalls|syscalls-shared
$end_info$
*/

#include "CodeLoader.h"

#include "LinuxSyscalls/SignalDelegator.h"
#include "LinuxSyscalls/Syscalls.h"
#include "LinuxSyscalls/Syscalls/Thread.h"
#include "LinuxSyscalls/ThreadCensus.h"
#include "LinuxSyscalls/x64/Syscalls.h"
#include "LinuxSyscalls/x64/Thread.h"
#include "LinuxSyscalls/x32/Syscalls.h"
#include "LinuxSyscalls/x32/Thread.h"
#include "LinuxSyscalls/Utils/Threads.h"

#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/X86Enums.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/IR/IR.h>
#include <FEXCore/Utils/Allocator.h>
#include <FEXCore/Utils/MathUtils.h>
#include <FEXCore/Utils/Event.h>
#include <FEXCore/Utils/THP.h>
#include <FEXCore/Utils/SignalScopeGuards.h>

#include <FEXHeaderUtils/Syscalls.h>

#include <grp.h>
#include <limits.h>
#include <linux/futex.h>
#include <linux/seccomp.h>
#include <linux/sched.h>
#include <stdint.h>
#include <sched.h>
#include <sys/personality.h>
#include <sys/poll.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sys/fsuid.h>
#include <fcntl.h>
#include <atomic>
#include <stdlib.h>

// FEX_TRACE_CLONE=1: log child-side thread bring-up so we can pair a
// CLONE-RETURN-THREAD (parent) with a CLONE-CHILD-START (child) that
// share the same TID.  If the parent line reports a child_tid the child
// side never emits, the child never ran.  If both appear with matching
// TIDs, the thread was actually created.
namespace CloneChildTrace {
static std::atomic<int> Fd {-2};
inline int Get() {
  int f = Fd.load(std::memory_order_acquire);
  if (f == -2) {
    if (getenv("FEX_TRACE_CLONE")) {
      f = ::open("/tmp/fex_clone_trace.log", O_WRONLY | O_CREAT | O_APPEND, 0644);
    } else {
      f = -1;
    }
    int expected = -2;
    if (!Fd.compare_exchange_strong(expected, f)) {
      if (f >= 0) ::close(f);
      f = Fd.load(std::memory_order_acquire);
    }
  }
  return f;
}
inline int Hex(char* dst, uint64_t v) {
  char tmp[18];
  int n = 0;
  if (v == 0) { tmp[n++] = '0'; }
  while (v) { int d = v & 0xf; tmp[n++] = (d < 10 ? '0' + d : 'a' + d - 10); v >>= 4; }
  int len = 0;
  dst[len++] = '0'; dst[len++] = 'x';
  while (n > 0) dst[len++] = tmp[--n];
  return len;
}
inline void EmitLine(const char* tag, uint64_t tid) {
  int f = Get();
  if (f < 0) return;
  char buf[128];
  int len = 0;
  while (*tag) buf[len++] = *tag++;
  len += Hex(buf + len, tid);
  buf[len++] = '\n';
  ssize_t off = 0;
  while (off < len) {
    ssize_t w = ::write(f, buf + off, len - off);
    if (w <= 0) break;
    off += w;
  }
}
}  // namespace CloneChildTrace

ARG_TO_STR(idtype_t, "%u")

namespace FEX::HLE {

struct ExecutionThreadHandler {
  FEXCore::Context::Context* CTX;
  FEX::HLE::ThreadStateObject* Thread;
  Event ThreadWaiting {};

  // Pause on thread start handling.
  FEXCore::InterruptableConditionVariable StartRunningCV {};
  FEXCore::InterruptableConditionVariable StartRunningResponse {};
};

static void* ThreadHandler(void* Data) {
  ExecutionThreadHandler* Handler = reinterpret_cast<ExecutionThreadHandler*>(Data);
  auto CTX = Handler->CTX;
  auto Thread = Handler->Thread;

  Thread->ThreadInfo.PID = ::getpid();
  Thread->ThreadInfo.TID = FHU::Syscalls::gettid();
  CloneChildTrace::EmitLine("CLONE-CHILD-START tid=", (uint64_t)Thread->ThreadInfo.TID.load());
  if (Thread->Thread->ThreadStats) {
    Thread->Thread->ThreadStats->TID.store(Thread->ThreadInfo.TID, std::memory_order_relaxed);
  }

  FEXCore::Allocator::InitializeThread();

  FEX::HLE::_SyscallHandler->RegisterTLSState(Thread);

  // Now notify the thread that we are initialized
  Handler->ThreadWaiting.NotifyOne();

  Handler->StartRunningCV.Wait();

  // Notify the parent thread that it can continue.
  // Handler is a stack object on the parent thread, and will be invalid after notification.
  Handler->StartRunningResponse.NotifyOne();

  CloneChildTrace::EmitLine("CLONE-CHILD-EXEC tid=", (uint64_t)Thread->ThreadInfo.TID.load());
  CTX->ExecuteThread(Thread->Thread);

  // Release any WritePriorityMutex shared locks the dying thread is still
  // registered for on its per-thread PendingSharedLockStack.  This recovers
  // the reader-count slot if the guest exited mid-GuardSignalDeferringSection
  // without unwinding the host C++ stack (e.g. guest _exit() syscall during
  // ContextImpl::CompileBlock or PPC64LE ExitFunctionLink) — without this
  // sweep the next writer on the mutex hangs forever, and every subsequent
  // reader queues behind that phantom writer.  See project_steam_2026-05-13
  // and project_steam_2026-05-14 memory entries for the deadlock signature.
  FEXCore::ReleaseAllPendingSharedLocks();

  FEX::HLE::_SyscallHandler->UninstallTLSState(Thread);
  FEX::HLE::_SyscallHandler->TM.DestroyThread(Thread);
  FEXCore::Allocator::FinalizeThread();
  return nullptr;
}

FEX::HLE::ThreadStateObject* CreateNewThread(FEXCore::Context::Context* CTX, FEXCore::Core::CpuStateFrame* Frame, FEX::HLE::clone3_args* args) {
  uint64_t flags = args->args.flags;
  auto NewThread = FEX::HLE::_SyscallHandler->TM.CreateThread(0, 0, &Frame->State, args->args.parent_tid,
                                                              FEX::HLE::ThreadManager::GetStateObjectFromCPUState(Frame));

  NewThread->Thread->CurrentFrame->State.gregs[FEXCore::X86State::REG_RAX] = 0;
  if (args->Type == TYPE_CLONE3) {
    // stack pointer points to the lowest address to the stack
    // set RSP to stack + size
    NewThread->Thread->CurrentFrame->State.gregs[FEXCore::X86State::REG_RSP] = args->args.stack + args->args.stack_size;
  } else {
    NewThread->Thread->CurrentFrame->State.gregs[FEXCore::X86State::REG_RSP] = args->args.stack;
  }

  if (FEX::HLE::_SyscallHandler->Is64BitMode()) {
    if (flags & CLONE_SETTLS) {
      x64::SetThreadArea(NewThread->Thread->CurrentFrame, reinterpret_cast<void*>(args->args.tls));
    }
    // Set us to start just after the syscall instruction
    x64::AdjustRipForNewThread(NewThread->Thread->CurrentFrame);
  } else {
    if (flags & CLONE_SETTLS) {
      x32::SetThreadArea(NewThread->Thread->CurrentFrame, reinterpret_cast<void*>(args->args.tls));
    }
    x32::AdjustRipForNewThread(NewThread->Thread->CurrentFrame);
  }

  // Initialize a new thread for execution.
  ExecutionThreadHandler Arg {
    .CTX = CTX,
    .Thread = NewThread,
  };
  NewThread->ExecutionThread = FEXCore::Threads::Thread::Create(ThreadHandler, &Arg);

  // Wait for the thread to have started.
  Arg.ThreadWaiting.Wait();

  if (FEX::HLE::_SyscallHandler->NeedXIDCheck()) {
    // The first time an application creates a thread, GLIBC installs their SETXID signal handler.
    // FEX needs to capture all signals and defer them to the guest.
    // Once FEX creates its first guest thread, overwrite the GLIBC SETXID handler *again* to ensure
    // FEX maintains control of the signal handler on this signal.
    FEX::HLE::_SyscallHandler->GetSignalDelegator()->CheckXIDHandler();
    FEX::HLE::_SyscallHandler->DisableXIDCheck();
  }

  // Return the new threads TID
  uint64_t Result = NewThread->ThreadInfo.TID;

  // Census: a CLONE_THREAD guest thread just came up. ThreadInfo.TID was
  // filled in by the new host thread's own gettid(), so guest TID == host TID
  // here. Frame->State.rip is still the guest RIP of the clone caller's
  // syscall instruction (the child's copy is what gets advanced past it by
  // AdjustRipForNewThread above), and is logged raw -- resolving it to a
  // module would mean walking the VMA structures under their locks.
  if (FEX::HLE::ThreadCensus::Enabled()) {
    FEX::HLE::ThreadCensus::OnThreadCreate(FEX::HLE::ThreadCensus::CloneKind::Thread, Result, Result, FHU::Syscalls::gettid(),
                                           Frame->State.rip, flags);
  }

  // Sets the child TID to pointer in ParentTID
  if (flags & CLONE_PARENT_SETTID) {
    *reinterpret_cast<pid_t*>(args->args.parent_tid) = Result;
  }

  // Sets the child TID to the pointer in ChildTID
  if (flags & CLONE_CHILD_SETTID) {
    NewThread->ThreadInfo.set_child_tid = reinterpret_cast<int32_t*>(args->args.child_tid);
    *reinterpret_cast<pid_t*>(args->args.child_tid) = Result;
  }

  // When the thread exits, clear the child thread ID at ChildTID
  // Additionally wakeup a futex at that address
  // Address /may/ be changed with SET_TID_ADDRESS syscall
  if (flags & CLONE_CHILD_CLEARTID) {
    NewThread->ThreadInfo.clear_child_tid = reinterpret_cast<int32_t*>(args->args.child_tid);
  }

  // clone3 flag
  if (flags & CLONE_PIDFD) {
    // Use pidfd_open to emulate this flag
    const int pidfd = ::syscall(SYSCALL_DEF(pidfd_open), Result, 0);
    if (pidfd < 0) {
      // Test pidfd, not Result.  Result is the child TID (positive on
      // success); the failure sentinel lives in pidfd itself (= -1).
      LogMan::Msg::EFmt("Couldn't get pidfd of TID {}\n", Result);
    } else {
      *reinterpret_cast<int*>(args->args.pidfd) = pidfd;
    }
  }

  FEX::HLE::_SyscallHandler->TM.TrackThread(NewThread);

  // Start running the thread
  Arg.StartRunningCV.NotifyOne();

  // Wait for the thread to start running.
  Arg.StartRunningResponse.Wait();

  return NewThread;
}

uint64_t HandleNewClone(FEX::HLE::ThreadStateObject* Thread, FEXCore::Context::Context* CTX, FEXCore::Core::CpuStateFrame* Frame,
                        FEX::HLE::clone3_args* CloneArgs) {
  FEXCore::Allocator::InitializeThread();
  auto GuestArgs = &CloneArgs->args;
  uint64_t flags = GuestArgs->flags;
  auto NewThread = Thread;
  bool CreatedNewThreadObject {};

  if (flags & CLONE_THREAD) {
    // Overwrite thread
    NewThread = FEX::HLE::_SyscallHandler->TM.CreateThread(0, 0, &Frame->State, GuestArgs->parent_tid,
                                                           FEX::HLE::ThreadManager::GetStateObjectFromCPUState(Frame));

    NewThread->Thread->CurrentFrame->State.gregs[FEXCore::X86State::REG_RAX] = 0;
    if (GuestArgs->stack == 0) {
      // Copies in the original thread's stack
    } else {
      NewThread->Thread->CurrentFrame->State.gregs[FEXCore::X86State::REG_RSP] = GuestArgs->stack;
    }

    // CLONE_PARENT_SETTID, CLONE_CHILD_SETTID, CLONE_CHILD_CLEARTID, CLONE_PIDFD will be handled by kernel
    // Call execution thread directly since we already are on the new thread
    CreatedNewThreadObject = true;
  } else {
    // If we don't have CLONE_THREAD then we are effectively a fork
    // Clear all the other threads that are being tracked
    // Frame->Thread is /ONLY/ safe to access when CLONE_THREAD flag is not set
    // Unlock the mutexes on both sides of the fork
    FEX::HLE::_SyscallHandler->UnlockAfterFork(Frame->Thread, true);

    ::syscall(SYS_rt_sigprocmask, SIG_SETMASK, &CloneArgs->SignalMask, nullptr, sizeof(CloneArgs->SignalMask));

    Thread->Thread->CurrentFrame->State.gregs[FEXCore::X86State::REG_RAX] = 0;
    if (GuestArgs->stack == 0) {
      // Copies in the original thread's stack
    } else {
      Thread->Thread->CurrentFrame->State.gregs[FEXCore::X86State::REG_RSP] = GuestArgs->stack;
    }
  }

  if (CloneArgs->Type == TYPE_CLONE3) {
    // If we are coming from a clone3 handler then we need to adjust RSP.
    Thread->Thread->CurrentFrame->State.gregs[FEXCore::X86State::REG_RSP] += CloneArgs->args.stack_size;
  }

  if (FEX::HLE::_SyscallHandler->Is64BitMode()) {
    if (flags & CLONE_SETTLS) {
      x64::SetThreadArea(NewThread->Thread->CurrentFrame, reinterpret_cast<void*>(GuestArgs->tls));
    }
    // Set us to start just after the syscall instruction
    x64::AdjustRipForNewThread(NewThread->Thread->CurrentFrame);
  } else {
    if (flags & CLONE_SETTLS) {
      x32::SetThreadArea(NewThread->Thread->CurrentFrame, reinterpret_cast<void*>(GuestArgs->tls));
    }
    x32::AdjustRipForNewThread(NewThread->Thread->CurrentFrame);
  }

  // Depending on clone settings, our TID and PID could have changed
  Thread->ThreadInfo.TID = FHU::Syscalls::gettid();
  Thread->ThreadInfo.PID = ::getpid();
  FEX::HLE::_SyscallHandler->FM.UpdatePID(Thread->ThreadInfo.PID);

  if (CreatedNewThreadObject) {
    FEX::HLE::_SyscallHandler->TM.TrackThread(Thread);
  }

  FEX::HLE::_SyscallHandler->RegisterTLSState(Thread);

  // Start exuting the thread directly
  // Our host clone starts in a new stack space, so it can't return back to the JIT space
  CTX->ExecuteThread(Thread->Thread);

  FEX::HLE::_SyscallHandler->UninstallTLSState(Thread);

  // The rest of the context remains as is and the thread will continue executing
  return Thread->StatusCode;
}

static int CloneFork(uint32_t flags, uint64_t exit_signal) {
  // For fork-style clones (no CLONE_THREAD) most flags can and should pass
  // through to the host kernel.  The previous code stripped EVERYTHING
  // except CLONE_FS | CLONE_FILES, which silently broke any caller that
  // relied on namespace flags (CLONE_NEWUSER, CLONE_NEWNS, CLONE_NEWPID,
  // CLONE_NEWNET, CLONE_NEWIPC, CLONE_NEWUTS, CLONE_NEWCGROUP), or
  // CLONE_PIDFD, CLONE_PARENT, CLONE_PARENT_SETTID, CLONE_CHILD_SETTID,
  // CLONE_CHILD_CLEARTID, CLONE_VFORK. bwrap / pressure-vessel exercises
  // many of these to set up sandbox containers; without them the "child"
  // is just a plain fork with no namespace isolation, the sandbox is
  // half-baked, and downstream code (libraries reading their data
  // sections from a broken bind-mount view) corrupts in subtle ways
  // (GLib NULL-name flood, garbage RSP, etc.).
  //
  // We must NOT pass:
  //   - CLONE_THREAD: callers of this function are explicitly fork-style
  //   - CLONE_VM:     incompatible without CLONE_THREAD; kernel will EINVAL
  //   - CLONE_SIGHAND: same
  //   - CLONE_SETTLS: TLS pointer is FEX-internal, not a guest TLS
  //
  // Everything else is safe to forward.
  constexpr uint64_t StripFlags = CLONE_THREAD | CLONE_VM | CLONE_SIGHAND | CLONE_SETTLS;
  return ::syscall(SYSCALL_DEF(clone), (flags & ~StripFlags) | exit_signal, nullptr, nullptr, nullptr, nullptr);
}

// vfork/posix_spawn history — three attempts, keep for archaeology:
//   1. Real vfork (CLONE_VM|CLONE_VFORK passed through, c00997674 + follow-up):
//      crashed parent on wake.  ANY FEX C++ the child runs between clone()
//      and execve mutates the shared heap; FEX's execve handler walks/unmaps
//      VMA regions, zeroing parent's PLT GOT slots.  Upstream hit the same
//      wall (d97fa9af1, 2023-05-26).  A real fix needs an asm-only child
//      path or a vfork-window minimal dispatcher mode — multi-week reworks.
//   2. Lock-free downgrade ("RealVForkGuest", removed 2026-07-30): stripped
//      CLONE_VM but KEPT CLONE_VFORK and skipped LockBeforeFork/atfork
//      entirely, on the reasoning that vfork's suspended parent made locks
//      unnecessary.  That reasoning only holds when the VM is shared.  With
//      a copied address space, the child inherits a snapshot in which locks
//      held by OTHER running threads (FEX mutexes, allocator state, guest
//      libc locks) are frozen locked; the first pre-execve guest syscall
//      that needs one wedges the child, and CLONE_VFORK then suspends the
//      parent in the kernel forever while it holds the guest libc lock it
//      took around the spawn.  Deterministic repro: Ziggurat (FMOD) with the
//      asound thunk enabled — host pipewire threads allocate constantly, so
//      the fork always catches a held lock (2026-07-30).
//   3. Current: route CLONE_VFORK through the ordinary locked fork path
//      below, with CLONE_VFORK itself stripped from the host clone.  The
//      parent waits for child exec/_exit on the pipe instead of in the
//      kernel, AFTER releasing the fork locks — so a wedged or crashed
//      child leaves the process debuggable instead of frozen.  Child-writes-
//      through-shared-VM semantics remain unimplemented (see
//      vfork-no-vm-sharing notes); exit-status/ordering semantics hold.
namespace {
  // Child side of the CLONE_VM copy-back: the write end of the pipe the parent
  // waits on, and the read end of the parent's acknowledgement pipe. Both are
  // close-on-exec, so a successful execve ends the parent's wait.
  int VForkSyncFD = -1;
  int VForkAckFD = -1;

  // Parent side: copy every guest page the child changed into this process.
  // The parent has been blocked since the clone, so a page that differs from
  // the child's copy was written by the child. Private, writable guest
  // mappings are copied (shared mappings are already shared). Mappings the
  // child created or removed are not reflected.
  //
  // A host page the SMC tracker has write-protected is read-only while its VMA
  // still says writable: an executable page with translated code, or on a 64K
  // host any page sharing a granule with one. A memcpy into it faults, and with
  // every signal blocked here the kernel kills the process. So a changed page
  // is written through /proc/self/mem first, which (FOLL_FORCE) goes through
  // the protection and leaves it armed, and its translated code is invalidated.
  // Kernels that refuse forced /proc/pid/mem writes (proc_mem.force_override)
  // fail that write; the page is then disarmed and unprotected the way a guest
  // write fault would do it (UnprotectGuestRangeForHostWrite, which also
  // invalidates) and copied directly.
  void VForkCopyBack(FEXCore::Core::InternalThreadState* Thread, pid_t Child) {
    const size_t HostPage = FEXCore::HostPage::Size();
    constexpr size_t Chunk = 1ULL << 20;
    fextl::vector<char> Buffer(FEXCore::AlignUp(Chunk, HostPage));
    struct Range {
      uint64_t Start;
      uint64_t End;
    };
    auto* Handler = FEX::HLE::_SyscallHandler;

    // The parent is single-threaded and blocked, so the mappings cannot change
    // underneath; take them out of the tracker and drop its lock, which ranks
    // after the CodeInvalidationMutex the invalidation below takes.
    fextl::vector<Range> Mappings;
    {
      std::shared_lock lk(Handler->VMATracking.Mutex);
      for (const auto& [Base, VMA] : Handler->VMATracking.VMAs) {
        if (!VMA.Prot.Readable || !VMA.Prot.Writable || VMA.Flags.Shared) {
          continue;
        }
        const uint64_t Start = FEXCore::HostPage::AlignDown(VMA.Base);
        const uint64_t End = FEXCore::HostPage::AlignUp(VMA.Base + VMA.Length);
        if (!Mappings.empty() && Mappings.back().End >= Start) {
          Mappings.back().End = std::max(Mappings.back().End, End);
        } else {
          Mappings.push_back({Start, End});
        }
      }
    }

    const int MemFD = open("/proc/self/mem", O_WRONLY | O_CLOEXEC);
    // Pages written through MemFD, merged, for invalidation.
    fextl::vector<Range> Written;
    // Set when the child's memory cannot be read at all; ends the walk. (An
    // earlier form cleared Mappings from inside this range-for, which leaves
    // the loop iterating storage it no longer owns.)
    bool Unreadable = false;
    for (const auto& M : Mappings) {
      if (Unreadable) {
        break;
      }
      for (uint64_t Addr = M.Start; Addr < M.End;) {
        const size_t Len = std::min<uint64_t>(Buffer.size(), M.End - Addr);
        iovec Local {Buffer.data(), Len};
        iovec Remote {reinterpret_cast<void*>(Addr), Len};
        const ssize_t Got = process_vm_readv(Child, &Local, 1, &Remote, 1, 0);
        if (Got <= 0) {
          if (Got < 0 && errno != EFAULT) {
            LogMan::Msg::IFmt("vfork: can't read the child's memory ({}); its writes stay invisible", errno);
            Unreadable = true;
            break;
          }
          // An unreadable host page in the child; skip it.
          Addr += HostPage;
          continue;
        }
        const size_t Whole = FEXCore::AlignDown(static_cast<uint64_t>(Got), HostPage);
        for (size_t Off = 0; Off < Whole; Off += HostPage) {
          const uint64_t Page = Addr + Off;
          const char* Theirs = Buffer.data() + Off;
          if (memcmp(reinterpret_cast<const char*>(Page), Theirs, HostPage) == 0) {
            continue;
          }
          if (MemFD != -1 && pwrite(MemFD, Theirs, HostPage, static_cast<off_t>(Page)) == static_cast<ssize_t>(HostPage)) {
            if (!Written.empty() && Written.back().End == Page) {
              Written.back().End = Page + HostPage;
            } else {
              Written.push_back({Page, Page + HostPage});
            }
            continue;
          }
          Handler->UnprotectGuestRangeForHostWrite(Thread, Page, HostPage);
          memcpy(reinterpret_cast<char*>(Page), Theirs, HostPage);
        }
        Addr += Whole ? Whole : HostPage;
      }
    }
    if (MemFD != -1) {
      close(MemFD);
    }
    for (const auto& R : Written) {
      Handler->TM.InvalidateGuestCodeRange(Thread, R.Start, R.End - R.Start);
    }
  }
} // namespace

void VForkChildSync() {
  if (VForkSyncFD == -1) {
    return;
  }
  char Byte = 's';
  if (write(VForkSyncFD, &Byte, 1) == 1) {
    while (read(VForkAckFD, &Byte, 1) == -1 && errno == EINTR)
      ;
  }
}

uint64_t ForkGuest(FEXCore::Core::InternalThreadState* Thread, FEXCore::Core::CpuStateFrame* Frame, FEX::HLE::clone3_args* args) {
  const uint64_t flags = args->args.flags;
  auto stack = reinterpret_cast<const void*>(args->args.stack);
  const uint64_t stack_size = args->args.stack_size;
  auto parent_tid = reinterpret_cast<pid_t*>(args->args.parent_tid);
  auto child_tid = reinterpret_cast<pid_t*>(args->args.child_tid);
  auto tls = reinterpret_cast<void*>(args->args.tls);
  const uint64_t exit_signal = args->args.exit_signal;

  // Sanity check flags here.
  if (args->Type == TypeOfClone::TYPE_CLONE3) {
    constexpr uint64_t UnsupportedFlags = CLONE_CLEAR_SIGHAND | CLONE_INTO_CGROUP | CLONE_NEWTIME;
    if (args->args.flags & UnsupportedFlags) {
      LogMan::Msg::EFmt("fork: Unsupported flags passed. {:#x}", args->args.flags & UnsupportedFlags);
    }
  }

  // Just before we fork, we lock all syscall mutexes so that both processes will end up with a locked mutex
  uint64_t Mask {~0ULL};
  ::syscall(SYS_rt_sigprocmask, SIG_SETMASK, &Mask, &Mask, sizeof(Mask));

  FEX::HLE::_SyscallHandler->LockBeforeFork(Frame->Thread);

  const bool IsVFork = flags & CLONE_VFORK;
  // clone(CLONE_VM|CLONE_VFORK) still runs the child in a copy of the address
  // space (see the history above), but the parent copies the child's guest
  // memory back whenever the child is about to execve or exit, so writes the
  // child makes before that (glibc posix_spawn's exec errno, vfork children
  // setting variables) reach the parent as they would through a shared VM. Only
  // while the parent has a single guest thread: another thread could write the
  // same pages meanwhile, and the copy would undo that.
  const bool CopyBack = IsVFork && (flags & CLONE_VM) && FEX::HLE::_SyscallHandler->TM.GetThreads()->size() == 1;
  pid_t Result {};
  int VForkFDs[2];
  int AckFDs[2] {-1, -1};
  if (IsVFork) {
    // Use pipes as a mechanism for knowing when the child process is exiting.
    // FEX can't use `waitpid` for this since the child process may want to use it.
    // If we use `waitpid` then the kernel won't return the same data if asked again.
    pipe2(VForkFDs, O_CLOEXEC);
    if (CopyBack) {
      pipe2(AckFDs, O_CLOEXEC);
    }

    // Strip CLONE_VFORK from the host clone: since CLONE_VM cannot be
    // honored, a kernel-level vfork suspension would park the parent —
    // holding the guest-side locks it took around the spawn — until a child
    // that inherited a COPIED address space (including any locks other
    // threads held at clone time) manages to exec.  If that child wedges,
    // the whole process freezes undebuggably.  The pipe below provides the
    // parent-waits-until-exec ordering instead, entered only after
    // UnlockAfterFork.  See the vfork history comment above ForkGuest.
    Result = CloneFork(flags & ~static_cast<uint64_t>(CLONE_VFORK), exit_signal);

    if (Result == 0) {
      // Close the read end of the pipe.
      // Keep the write end open so the parent can poll it.
      close(VForkFDs[0]);
      if (CopyBack) {
        close(AckFDs[1]);
        VForkSyncFD = VForkFDs[1];
        VForkAckFD = AckFDs[0];
      }
    } else {
      // Close the write end of the pipe.
      close(VForkFDs[1]);
      if (CopyBack) {
        close(AckFDs[0]);
      }
    }
  } else {
    Result = CloneFork(flags, exit_signal);
  }
  const bool IsChild = Result == 0;

  if (IsChild) {
    if (!CopyBack && VForkSyncFD != -1) {
      // This child is not the copy-back child, but it inherited the sync pipe
      // from a vfork child that forked. Left open, its exit would signal the
      // grandparent to copy the wrong process image back, and the two ack
      // bytes could be consumed by the wrong reader. Drop the inheritance.
      close(VForkSyncFD);
      close(VForkAckFD);
      VForkSyncFD = -1;
      VForkAckFD = -1;
    }
    auto ThreadObject = static_cast<FEX::HLE::ThreadStateObject*>(Thread->FrontendPtr);
    // Unlock the mutexes on both sides of the fork
    FEX::HLE::_SyscallHandler->UnlockAfterFork(Frame->Thread, IsChild);

    ::syscall(SYS_rt_sigprocmask, SIG_SETMASK, &Mask, nullptr, sizeof(Mask));

    // Child
    // update the internal TID
    ThreadObject->ThreadInfo.TID = FHU::Syscalls::gettid();
    ThreadObject->ThreadInfo.PID = ::getpid();
    FEX::HLE::_SyscallHandler->FM.UpdatePID(ThreadObject->ThreadInfo.PID);
    ThreadObject->ThreadInfo.clear_child_tid = nullptr;

    // only a  single thread running so no need to remove anything from the thread array

    // Handle child setup now
    if (stack != nullptr) {
      // use specified stack
      Frame->State.gregs[FEXCore::X86State::REG_RSP] = reinterpret_cast<uint64_t>(stack) + stack_size;
    } else {
      // In the case of fork and nullptr stack then the child uses the same stack space as the parent
      // Same virtual address, different addressspace
    }

    if (FEX::HLE::_SyscallHandler->Is64BitMode()) {
      if (flags & CLONE_SETTLS) {
        x64::SetThreadArea(Frame, tls);
      }
    } else {
      // 32bit TLS doesn't just set the fs register
      if (flags & CLONE_SETTLS) {
        x32::SetThreadArea(Frame, tls);
      }
    }

    // Sets the child TID to the pointer in ChildTID
    if (flags & CLONE_CHILD_SETTID) {
      ThreadObject->ThreadInfo.set_child_tid = child_tid;
      *child_tid = ThreadObject->ThreadInfo.TID;
    }

    // When the thread exits, clear the child thread ID at ChildTID
    // Additionally wakeup a futex at that address
    // Address /may/ be changed with SET_TID_ADDRESS syscall
    if (flags & CLONE_CHILD_CLEARTID) {
      ThreadObject->ThreadInfo.clear_child_tid = child_tid;
    }

    // the rest of the context remains as is, this thread will keep executing
    return 0;
  } else {
    if (Result != -1) {
      if (flags & CLONE_PARENT_SETTID) {
        *parent_tid = Result;
      }

      // CLONE_PIDFD emulation for the fork (non-CLONE_THREAD) path.
      // CloneFork() strips all flags except CLONE_FS|CLONE_FILES|exit_signal,
      // so the kernel does not populate args->pidfd as it would for a real
      // clone(CLONE_PIDFD). Mirror HandleNewClone's CLONE_PIDFD handling
      // (Thread.cpp:170-178) so pressure-vessel/bwrap and other fork-with-
      // pidfd callers get a usable pidfd in the parent.
      // Without this, Steam's pressure-vessel sniper sandbox setup fails:
      // bwrap forks the supervisor with CLONE_PIDFD, expects to poll the
      // pidfd for the child's exit, but pidfd is never populated -> waits
      // on an invalid fd -> sandbox setup is half-baked -> downstream
      // signal-delivery and guest-RSP corruption (2026-05-15).
      if (flags & CLONE_PIDFD) {
        const int pidfd = ::syscall(SYSCALL_DEF(pidfd_open), Result, 0);
        if (pidfd >= 0) {
          *reinterpret_cast<int*>(args->args.pidfd) = pidfd;
        } else {
          LogMan::Msg::EFmt("CLONE_PIDFD: pidfd_open for child pid {} failed (errno {})", Result, errno);
        }
      }
    }

    // Unlock the mutexes on both sides of the fork
    FEX::HLE::_SyscallHandler->UnlockAfterFork(Frame->Thread, IsChild);

    ::syscall(SYS_rt_sigprocmask, SIG_SETMASK, &Mask, nullptr, sizeof(Mask));

    // Census: record from the parent, and before the vfork wait below so the
    // line lands even if the child then wedges. Only the parent logs -- the
    // child shares the same census fd and would double-count.
    if (Result > 0 && FEX::HLE::ThreadCensus::Enabled()) {
      FEX::HLE::ThreadCensus::OnThreadCreate(FEX::HLE::ThreadCensus::CloneKind::Fork, Result, Result, FHU::Syscalls::gettid(),
                                             Frame->State.rip, flags);
    }

    // VFork needs the parent to wait for the child to exit.
    if (IsVFork) {
      // Wait for the read end of the pipe to close.
      pollfd PollFD {};
      PollFD.fd = VForkFDs[0];
      PollFD.events = POLLIN | POLLOUT | POLLRDHUP | POLLERR | POLLHUP | POLLNVAL;

      // Mask all signals until the child process returns.
      sigset_t SignalMask {};
      sigfillset(&SignalMask);
      if (!CopyBack) {
        while (ppoll(&PollFD, 1, nullptr, &SignalMask) == -1 && errno == EINTR)
          ;
      } else {
        // Each byte is a copy-back request from VForkChildSync; EOF means the
        // child has execve'd or exited.
        sigset_t Old {};
        sigprocmask(SIG_SETMASK, &SignalMask, &Old);
        char Byte {};
        for (;;) {
          const ssize_t Got = read(VForkFDs[0], &Byte, 1);
          if (Got == -1 && errno == EINTR) {
            continue;
          }
          if (Got != 1) {
            break;
          }
          if (Result > 0) {
            VForkCopyBack(Thread, Result);
          }
          (void)!write(AckFDs[1], &Byte, 1);
        }
        sigprocmask(SIG_SETMASK, &Old, nullptr);
        close(AckFDs[1]);
      }

      // Close the read end now.
      close(VForkFDs[0]);
    }

    // Parent
    SYSCALL_ERRNO();
  }
}

void RegisterThread(FEX::HLE::SyscallHandler* Handler) {
  using namespace FEXCore::IR;

  REGISTER_SYSCALL_IMPL(rt_sigreturn, [](FEXCore::Core::CpuStateFrame* Frame) -> uint64_t {
    FEX::HLE::_SyscallHandler->GetSignalDelegator()->HandleSignalHandlerReturn(true);
    FEX_UNREACHABLE;
  });

  REGISTER_SYSCALL_IMPL(fork, ([](FEXCore::Core::CpuStateFrame* Frame) -> uint64_t {
                          FEX::HLE::clone3_args args {.Type = TypeOfClone::TYPE_CLONE2,
                                                      .args = {
                                                        .flags = 0,
                                                        .pidfd = 0,
                                                        .child_tid = 0,
                                                        .parent_tid = 0,
                                                        .exit_signal = SIGCHLD,
                                                        .stack = 0,
                                                        .stack_size = 0,
                                                        .tls = 0,
                                                        .set_tid = 0,
                                                        .set_tid_size = 0,
                                                        .cgroup = 0,
                                                      }};

                          return ForkGuest(Frame->Thread, Frame, &args);
                        }));

  REGISTER_SYSCALL_IMPL(vfork, ([](FEXCore::Core::CpuStateFrame* Frame) -> uint64_t {
                          FEX::HLE::clone3_args args {.Type = TypeOfClone::TYPE_CLONE2,
                                                      .args = {
                                                        .flags = CLONE_VFORK | CLONE_VM,
                                                        .pidfd = 0,
                                                        .child_tid = 0,
                                                        .parent_tid = 0,
                                                        .exit_signal = SIGCHLD,
                                                        .stack = 0,
                                                        .stack_size = 0,
                                                        .tls = 0,
                                                        .set_tid = 0,
                                                        .set_tid_size = 0,
                                                        .cgroup = 0,
                                                      }};

                          return ForkGuest(Frame->Thread, Frame, &args);
                        }));

  REGISTER_SYSCALL_IMPL(getpgrp, [](FEXCore::Core::CpuStateFrame* Frame) -> uint64_t {
    uint64_t Result = ::getpgrp();
    SYSCALL_ERRNO();
  });

  REGISTER_SYSCALL_IMPL(clone3, ([](FEXCore::Core::CpuStateFrame* Frame, FEX::HLE::kernel_clone3_args* cl_args, size_t size) -> uint64_t {
                          // Kernel requires size >= CLONE_ARGS_SIZE_VER0 (= 64,
                          // the first clone3 ABI version).  Smaller sizes get
                          // -EINVAL from the host kernel anyway; reject early to
                          // avoid spawning an unflagged kernel thread on size=0
                          // (memcpy would copy zero bytes, leaving args.flags=0
                          // which is interpreted as fork-style).
                          // CLONE_ARGS_SIZE_VER0 comes from linux/sched.h (= 64).
                          if (size < CLONE_ARGS_SIZE_VER0) {
                            return -EINVAL;
                          }
                          FEX::HLE::clone3_args args {};
                          args.Type = TypeOfClone::TYPE_CLONE3;
                          memcpy(&args.args, cl_args, std::min(sizeof(FEX::HLE::kernel_clone3_args), size));
                          return CloneHandler(Frame, &args);
                        }));

  REGISTER_SYSCALL_IMPL(exit, [](FEXCore::Core::CpuStateFrame* Frame, int status) -> uint64_t {
    FEX::HLE::VForkChildSync();
    // Release any WritePriorityMutex shared locks this thread is still
    // registered for.  The exit path below either longjmps out (which skips
    // C++ stack unwinding) or hard-kills via the kernel without running
    // destructors -- without this sweep, a CompileBlock or ExitFunctionLink
    // scope guard that the thread was inside leaks its reader-count slot
    // and the mutex deadlocks every future writer.
    FEXCore::ReleaseAllPendingSharedLocks();

    // TLS/DTV teardown is something FEX can't control. Disable glibc checking when we leave a pthread.
    // Since this thread is hard stopping, we can't track the TLS/DTV teardown in FEX's thread handling.
    FEXCore::Allocator::YesIKnowImNotSupposedToUseTheGlibcAllocator::HardDisable();
    auto ThreadObject = FEX::HLE::ThreadManager::GetStateObjectFromCPUState(Frame);

    if (ThreadObject->ThreadInfo.clear_child_tid) {
      auto Addr = std::atomic_ref<int32_t>(*ThreadObject->ThreadInfo.clear_child_tid);
      Addr.store(0);
      // FUTEX_WAKE val is int; kernel accepts INT_MAX as wake-all. ~0ULL silently truncates to -1
      // which the kernel treats the same way, but INT_MAX is the documented spelling.
      syscall(SYSCALL_DEF(futex), ThreadObject->ThreadInfo.clear_child_tid, FUTEX_WAKE, INT_MAX, 0, 0, 0);
    }

    ThreadObject->StatusCode = status;

    FEX::HLE::_SyscallHandler->UninstallTLSState(ThreadObject);

    if (ThreadObject->ExecutionThread) {
      // If this is a pthread based execution thread, then there is more work to be done.
      // Delegate final deletion and cleanup to the pthreads Thread management.
      FEX::LinuxEmulation::Threads::LongjumpDeallocateAndExit(ThreadObject, status);
    } else {
      FEX::HLE::_SyscallHandler->TM.DestroyThread(ThreadObject, true);
      FEXCore::Allocator::FinalizeThread();
      FEX::LinuxEmulation::Threads::DeallocateStackObjectAndExit(nullptr, status);
    }
    // This will never be reached
    std::terminate();
  });

  REGISTER_SYSCALL_IMPL(prctl,
                        [](FEXCore::Core::CpuStateFrame* Frame, int option, unsigned long arg2, unsigned long arg3, unsigned long arg4,
                           unsigned long arg5) -> uint64_t {
                          uint64_t Result {};
#ifndef PR_GET_AUXV
#define PR_GET_AUXV 0x41555856
#endif
                          switch (option) {
                          case PR_SET_SECCOMP: {
                            uint32_t Operation {};
                            if (arg2 == SECCOMP_MODE_STRICT) Operation = SECCOMP_SET_MODE_STRICT;
                            if (arg2 == SECCOMP_MODE_FILTER) Operation = SECCOMP_SET_MODE_FILTER;

                            return FEX::HLE::_SyscallHandler->SeccompEmulator.Handle(Frame, Operation, 0, reinterpret_cast<void*>(arg3));
                          }
                          case PR_GET_SECCOMP: return FEX::HLE::_SyscallHandler->SeccompEmulator.GetSeccomp(Frame);
                          case PR_GET_AUXV: {
                            if (arg4 || arg5) {
                              return -EINVAL;
                            }

                            void* addr = reinterpret_cast<void*>(arg2);
                            size_t UserSize = reinterpret_cast<size_t>(arg3);

                            const auto auxv = FEX::HLE::_SyscallHandler->GetCodeLoader()->GetAuxv();
                            const auto auxvBase = auxv.address;
                            const auto auxvSize = auxv.size;
                            size_t MinSize = std::min(auxvSize, UserSize);

                            memcpy(addr, reinterpret_cast<void*>(auxvBase), MinSize);

                            // Returns the size of auxv without truncation.
                            return auxvSize;
                          }
                          default: Result = ::prctl(option, arg2, arg3, arg4, arg5); break;
                          }

                          // Census: PR_SET_NAME always names the calling
                          // thread. Recorded only after the host prctl
                          // succeeded, which proves the guest's name buffer
                          // was readable -- a bogus pointer keeps returning
                          // EFAULT from the kernel instead of faulting here.
                          // This handler runs in normal thread context (the
                          // JIT calls it on the guest thread's host stack),
                          // not from a signal handler.
                          if (option == PR_SET_NAME && Result == 0 && FEX::HLE::ThreadCensus::Enabled()) {
                            FEX::HLE::ThreadCensus::OnSetName(reinterpret_cast<const char*>(arg2));
                          }

                          SYSCALL_ERRNO();
                        });

  REGISTER_SYSCALL_IMPL(arch_prctl, [](FEXCore::Core::CpuStateFrame* Frame, int code, unsigned long addr) -> uint64_t {
    uint64_t Result {};
    switch (code) {
    case 0x1001: // ARCH_SET_GS
      if (addr >= SyscallHandler::TASK_MAX_64BIT) {
        // Ignore a non-canonical address
        return -EPERM;
      }
      Frame->State.gs_cached = addr;
      Result = 0;
      break;
    case 0x1002: // ARCH_SET_FS
      if (addr >= SyscallHandler::TASK_MAX_64BIT) {
        // Ignore a non-canonical address
        return -EPERM;
      }
      Frame->State.fs_cached = addr;
      Result = 0;
      break;
    case 0x1003: // ARCH_GET_FS
      *reinterpret_cast<uint64_t*>(addr) = Frame->State.fs_cached;
      Result = 0;
      break;
    case 0x1004: // ARCH_GET_GS
      *reinterpret_cast<uint64_t*>(addr) = Frame->State.gs_cached;
      Result = 0;
      break;
    case 0x3001:        // ARCH_CET_STATUS
      Result = -EINVAL; // We don't support CET, return EINVAL
      break;
    case 0x1011: // ARCH_GET_CPUID
      return 1;
      break;
    case 0x1012:      // ARCH_SET_CPUID
      return -ENODEV; // Claim we don't support faulting on CPUID
      break;
    default:
      LogMan::Msg::EFmt("Unknown prctl: 0x{:x}", code);
      Result = -EINVAL;
      break;
    }
    SYSCALL_ERRNO();
  });

  REGISTER_SYSCALL_IMPL(set_tid_address, [](FEXCore::Core::CpuStateFrame* Frame, int* tidptr) -> uint64_t {
    auto ThreadObject = FEX::HLE::ThreadManager::GetStateObjectFromCPUState(Frame);
    ThreadObject->ThreadInfo.clear_child_tid = tidptr;
    return ThreadObject->ThreadInfo.TID;
  });

  REGISTER_SYSCALL_IMPL(exit_group, [](FEXCore::Core::CpuStateFrame* Frame, int status) -> uint64_t {
    FEX::HLE::VForkChildSync();
    {
      auto ThreadObject = FEX::HLE::ThreadManager::GetStateObjectFromCPUState(Frame);
      if (!FEX::HLE::_SyscallHandler->TM.ClaimProcessExit()) {
        FEX::HLE::_SyscallHandler->TM.YieldProcessExit(ThreadObject, status);
      }
      ThreadObject->ExitingProcess.store(true, std::memory_order_release);
    }
    if ((status & 0xff) != 0 && FEX::HLE::GuestErrorExitHook) {
      FEX::HLE::GuestErrorExitHook();
    }
    // Release this thread's shared-lock holdings before the kernel kills it
    // and every sibling thread.  Sibling threads can't sweep their own TLS
    // from here, but if this thread happened to be the one holding the
    // CodeInvalidationMutex reader slot, the cleanup recovers it for any
    // diagnostics tooling that inspects the dump after exit_group.
    FEXCore::ReleaseAllPendingSharedLocks();

    Frame->Thread->CTX->FlushAndCloseCodeMap();

    // Save telemetry if we're exiting.
    FEX::HLE::_SyscallHandler->GetSignalDelegator()->SaveTelemetry();
    FEX::HLE::_SyscallHandler->TM.CleanupForExit();
    // FEX_THPLOG: the guest's exit_group never runs the host's atexit chain.
    FEXCore::Allocator::THP::Report("exit_group");

    syscall(SYSCALL_DEF(exit_group), status);
    // This will never be reached
    std::terminate();
  });
}
} // namespace FEX::HLE
