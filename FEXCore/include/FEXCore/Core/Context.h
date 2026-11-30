// SPDX-License-Identifier: MIT
#pragma once
#include <cstddef>
#include <functional>
#include <stdint.h>

#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Core/CodeCache.h>
#include <FEXCore/Core/CPUID.h>
#include <FEXCore/IR/IR.h>
#include <FEXCore/Utils/CompilerDefs.h>
#include <FEXCore/Utils/IntervalList.h>
#include <FEXCore/fextl/memory.h>
#include <FEXCore/fextl/set.h>
#include <FEXCore/fextl/string.h>
#include <FEXCore/fextl/vector.h>
#include <FEXCore/Utils/WritePriorityMutex.h>

namespace FEXCore {
struct HostFeatures;
class ThunkHandler;
} // namespace FEXCore

namespace FEXCore::Core {
struct CPUState;
struct InternalThreadState;
} // namespace FEXCore::Core

namespace FEXCore::HLE {
class SyscallHandler;
} // namespace FEXCore::HLE

namespace FEXCore::IR {
class IREmitter;
struct SHA256Sum;
} // namespace FEXCore::IR

namespace FEXCore::Context {

enum OperatingMode {
  MODE_32BIT,
  MODE_64BIT,
};

using CodeRangeInvalidationFn = std::function<void(uint64_t start, uint64_t Length)>;

using CustomIREntrypointHandler = std::function<void(uintptr_t Entrypoint, IR::IREmitter*)>;

using ExitHandler = std::function<void(Core::InternalThreadState* Thread)>;

/**
 * Result of Context::AllocateJITAuxMemory: a chunk carved out of the JIT's own
 * code buffer. See that method for the contract.
 */
struct JITAuxAllocation {
  ///< Start of the chunk, or nullptr when the request could not be served.
  uint8_t* Ptr {};
  ///< Base address of the CodeBuffer the chunk was carved from.
  uint64_t BufferBase {};
  ///< Generation of that CodeBuffer; see Context::GetJITCodeBufferGeneration.
  uint64_t Generation {};
};

class Context {
public:
  virtual ~Context() = default;
  /**
   * @brief [[threadsafe]] Create a new FEXCore context object
   *
   * This is necessary to do when running threaded contexts
   *
   * @return a new context object
   */
  FEX_DEFAULT_VISIBILITY static fextl::unique_ptr<FEXCore::Context::Context> CreateNewContext(const FEXCore::HostFeatures& Features);

  /**
   * @brief Allows setting up in memory code and other things prior to launchign code execution
   *
   * @param CTX The context that we created
   * @param Loader The loader that will be doing all the code loading
   *
   * @return true if we loaded code
   */
  FEX_DEFAULT_VISIBILITY virtual bool InitCore() = 0;

  /**
   * @brief Executes the supplied thread context on the current thread until a return is requested
   */
  FEX_DEFAULT_VISIBILITY virtual void ExecuteThread(FEXCore::Core::InternalThreadState* Thread) = 0;

  FEX_DEFAULT_VISIBILITY virtual bool CheckIfBlockIsCacheable(FEXCore::Core::InternalThreadState& Thread, uint64_t GuestRIP, uint64_t MaxInst) = 0;
  FEX_DEFAULT_VISIBILITY virtual void CompileRIP(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestRIP) = 0;
  FEX_DEFAULT_VISIBILITY virtual void CompileRIPCount(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestRIP, uint64_t MaxInst) = 0;

  FEX_DEFAULT_VISIBILITY virtual void HandleCallback(FEXCore::Core::InternalThreadState* Thread, uint64_t RIP) = 0;

  ///< "The current block" is the JIT block containing HostPC, resolved through the per-CodeBuffer block index
  ///< (Interface/Core/CPUBackend.h). HostPC is explicit because nothing in guest state names the running block any
  ///< more: the JIT no longer stores its header address into CpuStateFrame::State.InlineJITBlockHeader on entry.
  ///< Callers already have the host PC in hand (ArchHelpers::Context::GetPc on a ucontext, or the fault PC).
  FEX_DEFAULT_VISIBILITY virtual bool
  IsAddressInCurrentBlock(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC, uint64_t Address, uint64_t Size) = 0;
  FEX_DEFAULT_VISIBILITY virtual bool IsCurrentBlockSingleInst(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC) = 0;
  FEX_DEFAULT_VISIBILITY virtual uint64_t GetGuestBlockEntry(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC) = 0;

  ///< State reconstruction helpers
  ///< Reconstructs the guest RIP from the passed in thread context and related Host PC.
  FEX_DEFAULT_VISIBILITY virtual uint64_t RestoreRIPFromHostPC(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC) = 0;
  /**
   * @brief Reconstructs a compacted EFLAGS from FEX's internal EFLAG representation.
   *
   * @param Thread The thread getting the state reconstructed
   * @param WasInJIT If the code was in the JIT at the time.
   * @param HostGPRs The host Arm64 GPRs at the point of state inside the JIT.
   * @param PSTATE The Arm64 PState value.
   *
   * If WasInJIT is false then HostGPRs and PSTATE is ignored, with the assumption that the FEX JIT has already stored all state in to the
   * ThreadState object.
   *
   * @return x86 EFLAGS reconstructed
   */
  FEX_DEFAULT_VISIBILITY virtual uint32_t
  ReconstructCompactedEFLAGS(FEXCore::Core::InternalThreadState* Thread, bool WasInJIT, const uint64_t* HostGPRs, uint64_t PSTATE) = 0;
  ///< Sets FEX's internal EFLAGS representation to the passed in compacted form.
  FEX_DEFAULT_VISIBILITY virtual void SetFlagsFromCompactedEFLAGS(FEXCore::Core::InternalThreadState* Thread, uint32_t EFLAGS) = 0;

  FEX_DEFAULT_VISIBILITY virtual void
  ReconstructXMMRegisters(const FEXCore::Core::InternalThreadState* Thread, __uint128_t* XMM_Low, __uint128_t* YMM_High) = 0;
  FEX_DEFAULT_VISIBILITY virtual void
  SetXMMRegistersFromState(FEXCore::Core::InternalThreadState* Thread, const __uint128_t* XMM_Low, const __uint128_t* YMM_High) = 0;

  /**
   * @brief Create a new thread object that doesn't inherit any state.
   * Used to create FEX thread objects in preparation for creating a true OS thread.
   *
   * @param InitialRIP The starting RIP of this thread
   * @param StackPointer The starting RSP of this thread
   * @param NewThreadState The thread state to inherit from if not nullptr.
   *
   * @return A new InternalThreadState object for using with a new guest thread.
   */

  FEX_DEFAULT_VISIBILITY virtual FEXCore::Core::InternalThreadState*
  CreateThread(uint64_t InitialRIP, uint64_t StackPointer, const FEXCore::Core::CPUState* NewThreadState = nullptr) = 0;

  FEX_DEFAULT_VISIBILITY virtual void DestroyThread(FEXCore::Core::InternalThreadState* Thread) = 0;
  FEX_DEFAULT_VISIBILITY virtual void ReleaseDeadThreadResources(FEXCore::Core::InternalThreadState* Thread) = 0;
#ifndef _WIN32
  FEX_DEFAULT_VISIBILITY virtual void LockBeforeFork(FEXCore::Core::InternalThreadState* Thread) {}
  FEX_DEFAULT_VISIBILITY virtual void UnlockAfterFork(FEXCore::Core::InternalThreadState* Thread, bool Child) {}
#endif
  FEX_DEFAULT_VISIBILITY virtual void SetSignalDelegator(FEXCore::SignalDelegator* SignalDelegation) = 0;
  FEX_DEFAULT_VISIBILITY virtual void SetSyscallHandler(FEXCore::HLE::SyscallHandler* Handler) = 0;
  FEX_DEFAULT_VISIBILITY virtual void SetThunkHandler(FEXCore::ThunkHandler* Handler) = 0;

  /**
   * @brief EC targets (fexbridge ABI 7 / PPC64EC): compile Entrypoint as a
   * direct host call instead of decoding the bytes there.
   *
   * Emits, at compile time for that RIP: store Entrypoint to State.rip, an
   * IROp_Thunk whose callee resolves through the installed ThunkHandler for
   * ThunkNameHash (the backend passes the descriptor in the first C argument
   * and the CpuStateFrame in the second -- see DEF_OP(Thunk)), then an
   * indirect ExitFunction on the reloaded State.rip, exactly the
   * OS_GENERIC-syscall block-end pattern.  The registration is consulted
   * BEFORE the frontend decoder, so invalidation drops compiled blocks but
   * never the registration.
   *
   * Returns true if the registration stands (newly added, or an identical
   * one already present); false if the Entrypoint is claimed by a different
   * registration or another custom-IR owner.
   */
  FEX_DEFAULT_VISIBILITY virtual bool
  AddECTargetIRHandler(uintptr_t Entrypoint, const FEXCore::IR::SHA256Sum& ThunkNameHash, void* Descriptor,
                       void* DirectCell = nullptr) = 0;

  /**
   * @brief Remove an EC-target registration added by AddECTargetIRHandler.
   * Erases only registrations that handler created (a foreign custom-IR
   * entrypoint at the same address is left alone).  Does NOT invalidate
   * compiled code: the caller owns invalidation, under its own lock
   * discipline.
   */
  FEX_DEFAULT_VISIBILITY virtual void RemoveECTargetIRHandler(uintptr_t Entrypoint) = 0;

  /**
   * @brief Declare ONE thunk name whose callee edits the guest register file
   * through the spilled CpuStateFrame (the fexbridge ABI 7 EC trampoline).
   *
   * A thunk crossing normally elides the non-volatile SRA refill after the
   * host call -- sound for Linux library thunks, whose callees never touch
   * guest state.  An EC callee's whole JOB is writing guest state (results,
   * RIP, and on a fiber switch or an unwind the entire file), so a Thunk op
   * carrying this name must take the FULL refill road inside its own emitted
   * sequence -- the only race-free point: the sentinel still stands there,
   * so a signal landing mid-window still treats the frame as the truth.
   * Set before the first block compiles (beside SetThunkHandler).
   */
  FEX_DEFAULT_VISIBILITY virtual void SetFullFillThunkTag(const FEXCore::IR::SHA256Sum& ThunkNameHash) = 0;

  FEX_DEFAULT_VISIBILITY virtual FEXCore::CPUID::FunctionResults RunCPUIDFunction(uint32_t Function, uint32_t Leaf) = 0;
  FEX_DEFAULT_VISIBILITY virtual FEXCore::CPUID::XCRResults RunXCRFunction(uint32_t Function) = 0;
  FEX_DEFAULT_VISIBILITY virtual FEXCore::CPUID::FunctionResults RunCPUIDFunctionName(uint32_t Function, uint32_t Leaf, uint32_t CPU) = 0;

  virtual AbstractCodeCache& GetCodeCache() = 0;
  virtual void SetCodeMapWriter(fextl::unique_ptr<CodeMapWriter>) = 0;
  virtual void FlushAndCloseCodeMap() = 0;

  FEX_DEFAULT_VISIBILITY virtual void ClearCodeCache(FEXCore::Core::InternalThreadState* Thread, bool NewCodeBuffer = true) = 0;
  FEX_DEFAULT_VISIBILITY virtual void InvalidateCodeBuffersCodeRange(uint64_t Start, uint64_t Length) = 0;
  // SMC v3 (FEX_SMCSOFTINVALIDATE): like InvalidateCodeBuffersCodeRange, but
  // retains the compiled code and its guest-content hash so that a later
  // dispatch can revalidate and relink it instead of recompiling. See
  // FEXCore/Source/Interface/Core/SMCSoftInvalidate.h.
  FEX_DEFAULT_VISIBILITY virtual void SoftInvalidateCodeBuffersCodeRange(uint64_t Start, uint64_t Length) = 0;
  FEX_DEFAULT_VISIBILITY virtual void
  InvalidateThreadCachedCodeRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Start, uint64_t Length) = 0;

  /**
   * @brief FEX_SMCLAZYSCRUB: make this thread's next dispatch take the lookup
   *        slow path, and record that it owes a lazy-SMC drain.
   *
   * Called from the SMC write-fault signal handler, on the faulting thread and
   * only for that thread, when FEX_SMCLAZYINVAL defers the invalidation.  It
   * zeroes the thread's L1 block-lookup table and sets a per-thread flag that
   * the lookup slow path consumes (draining the deferred invalidations before
   * it consults the shared L2/L3 caches).  That pair is what makes lazy
   * invalidation sound for same-thread self-modifying code.
   *
   * Takes no lock and issues no allocation; safe from a signal handler.  See
   * Source/Tools/LinuxEmulation/LinuxSyscalls/SMCLazyInvalidate.h.
   */
  FEX_DEFAULT_VISIBILITY virtual void ScrubThreadLookupCacheForLazySMC(FEXCore::Core::InternalThreadState* Thread) = 0;

  /**
   * @brief FEX_SMCLAZYCROSSPOKE: record a pending lazy-SMC drain debt on a
   * thread that is NOT the caller, without touching its lookup caches.
   *
   * The caller pairs this with an mprotect(PROT_NONE) of that thread's
   * InterruptFaultPage: the flag is what SettleLazySMCDrainIfPending consumes
   * once the fault-page poke at the thread's next block entry traps. Set the
   * flag BEFORE the mprotect so a thread that races the mprotect still owes
   * (and settles) the debt at its next ExitFunctionLink/CompileBlock.
   *
   * A single relaxed store; safe from a signal handler and safe to run against
   * a thread executing concurrently.
   */
  FEX_DEFAULT_VISIBILITY virtual void ArmLazySMCDrainPending(FEXCore::Core::InternalThreadState* Thread) = 0;

  /**
   * @brief FEX_SMCLAZYLINK: consume this thread's pending lazy-SMC drain debt,
   * if any, and run the drain. Called from the frontend's InterruptFaultPage
   * SIGSEGV branch — with block linking live under lazy invalidation, the
   * fault page is the only trap a linked chain cannot skip, so the drain must
   * be settled here before translated code resumes. Takes the same locks the
   * ExitFunctionLink drain does; only call at a block-entry fault boundary.
   */
  FEX_DEFAULT_VISIBILITY virtual void SettleLazySMCDrainIfPending(FEXCore::Core::InternalThreadState* Thread) = 0;
  FEX_DEFAULT_VISIBILITY virtual FEXCore::Utils::WritePriorityMutex::Mutex& GetCodeInvalidationMutex() = 0;

  FEX_DEFAULT_VISIBILITY virtual void
  ConfigureAOTGen(FEXCore::Core::InternalThreadState* Thread, fextl::set<uint64_t>* ExternalBranches, uint64_t SectionMaxAddress) = 0;

  /**
   * @brief Checks if a PC is inside any code buffer used by the thread's JIT.
   *
   * @param Thread Which thread's code buffers to check inside of.
   * @param Address The PC to check against.
   *
   * @return true if PC is inside the thread's code buffers.
   */
  FEX_DEFAULT_VISIBILITY virtual bool IsAddressInCodeBuffer(FEXCore::Core::InternalThreadState* Thread, uintptr_t Address) const = 0;

  /**
   * @brief SMC store backpatching (FEX_SMCSTOREBACKPATCH, ppc64le): carve a
   *        chunk of scratch space out of the JIT's own code buffer.
   *
   * The ppc64le backpatcher needs executable memory within the reach of a
   * PowerISA `b` (+-32MiB) from a host PC that lives inside a CodeBuffer.
   * Independent mmap()s cannot satisfy that: the JIT code buffer is a single
   * large RWX mapping and any address hint inside it is ignored by the kernel,
   * which then returns memory far outside branch reach. The only memory
   * reliably near JIT code is the code buffer itself, so hand out its free
   * tail -- the same bytes and the same cursor that block emission advances.
   *
   * Carving a gap is invisible to the emitters: every compile re-bases its
   * cursor from the shared write offset, so a hole simply becomes bytes no
   * block occupies.
   *
   * LOCKING: this is callable from a SIGSEGV handler. It NEVER blocks -- it
   * try-locks the code buffer write mutex and refuses on contention, and it
   * refuses outright if the calling thread already owns that (non-recursive)
   * mutex. It also never rotates or allocates a code buffer.
   *
   * @param Thread The faulting thread.
   * @param Bytes Size of the requested chunk.
   * @param Alignment Power-of-two alignment for the returned pointer.
   * @param NearHostPC Host PC the chunk must be reachable from.
   * @param MaxDelta Maximum |chunk - NearHostPC| in bytes, applied to both ends
   *        of the chunk. Zero disables the check.
   *
   * @return The carved chunk, or a JITAuxAllocation with a null Ptr if the
   *         request could not be served. Nothing is modified on failure.
   */
  FEX_DEFAULT_VISIBILITY virtual JITAuxAllocation AllocateJITAuxMemory(FEXCore::Core::InternalThreadState* Thread, size_t Bytes,
                                                                       size_t Alignment, uint64_t NearHostPC, uint64_t MaxDelta) = 0;

  /**
   * @brief Monotonic id of the code buffer new code is currently emitted into.
   *
   * Bumped every time a new CodeBuffer is allocated, i.e. every time previously
   * handed-out JITAuxAllocations may be freed underneath their holder. Callers
   * that cache anything derived from a code buffer address must drop that cache
   * when this changes.
   */
  FEX_DEFAULT_VISIBILITY virtual uint64_t GetJITCodeBufferGeneration() const = 0;
  // SMC store-emulation support: true if [Start, Start+Length) of guest
  // address space intersects any compiled block's guest bytes for this
  // thread's (shared) lookup cache.
  FEX_DEFAULT_VISIBILITY virtual bool GuestRangeOverlapsCompiledCode(FEXCore::Core::InternalThreadState* Thread, uint64_t Start, uint64_t Length) = 0;

  /**
   * @brief SMC Idea 4: try to service a guest code write by patching translated
   *        code instead of invalidating it.
   *
   * Succeeds only when [Start, Start+Length) is exactly one recognised
   * patchable immediate -- the rel32 field of a direct branch, or the immediate
   * of a mov-immediate -- in every compiled block that covers it, and the
   * resulting value change is publishable as a single atomic host-word store in
   * each. On success the caller must still perform the guest store itself (the
   * page stays write-protected); on failure nothing has been modified and the
   * caller falls back to (soft-)invalidation.
   *
   * MUST be called with the exclusive CodeInvalidationMutex held -- it writes
   * into live code buffers. See Interface/Core/SMCSemanticPatch.h.
   *
   * @param NewBytes The Length bytes the guest store is about to write.
   * @param Reason   Receives a static audit tag: the decline reason when false
   *                 is returned, the patched shape ("rel32", "movimm" or
   *                 "mixed") when true is.
   */
  FEX_DEFAULT_VISIBILITY virtual bool TrySemanticPatchCodeRange(uint64_t Start, uint64_t Length, const void* NewBytes, const char** Reason) = 0;

  /**
   * @brief Informs the context if hardware TSO is supported.
   * Once hardware TSO is enabled, then TSO emulation through atomics is disabled and relies on the hardware.
   *
   * @param HardwareTSOSupported If the hardware supports the TSO memory model or not.
   */
  FEX_DEFAULT_VISIBILITY virtual void SetHardwareTSOSupport(bool HardwareTSOSupported) = 0;

  /**
   * @brief Enable exiting the JIT when HLT is hit.
   *
   * This is to workaround a bug in Wine's longjump function which breaks our unittests.
   *
   */
  FEX_DEFAULT_VISIBILITY virtual void EnableExitOnHLT() = 0;

  /**
   * @brief Adds a new Thunk trampoline handler
   *
   * @param Entrypoint The guest PC that the custom thunk trampoline IR handler will be installed at.
   * @param GuestThunkEntrypoint The thunk entrypoint that the IR handler will redirect to.
   */
  FEX_DEFAULT_VISIBILITY virtual void AddThunkTrampolineIRHandler(uintptr_t Entrypoint, uintptr_t GuestThunkEntrypoint) = 0;

  /**
   * @brief Adds additional per-instruction granularity TSO enable/disable information for the given range.
   *
   * @param ValidRanges The set of address ranges covered by this information
   * @param Instructions The set of instruction addresses within the given ranges for which TSO should be enabled
   */
  FEX_DEFAULT_VISIBILITY virtual void AddForceTSOInformation(const IntervalList<uint64_t>& ValidRanges, fextl::set<uint64_t>&& Instructions) = 0;

  FEX_DEFAULT_VISIBILITY virtual void RemoveForceTSOInformation(uint64_t Address, uint64_t Size) = 0;

  FEX_DEFAULT_VISIBILITY virtual void MarkMonoDetected() = 0;

  FEX_DEFAULT_VISIBILITY virtual void MarkMonoBackpatcherBlock(uint64_t BlockEntry) = 0;
private:
};
} // namespace FEXCore::Context
