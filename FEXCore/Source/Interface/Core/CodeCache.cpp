// SPDX-License-Identifier: MIT
#include <FEXCore/Utils/SpinWaitLock.h>

#include <Interface/Context/Context.h>
#ifndef ARCHITECTURE_ppc64le
#include <Interface/Core/ArchHelpers/Arm64Emitter.h>
#include <Interface/Core/Dispatcher/Dispatcher.h>
#endif
#include <Interface/Core/JIT/DebugData.h>
#include <Interface/Core/JIT/Relocations.h>
#include <Interface/Core/LookupCache.h>
#include <Interface/Core/OpcodeDispatcher.h>
#include <Interface/IR/PassManager.h>

#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/Core/Thunks.h>
#include <FEXCore/HLE/SourcecodeResolver.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/ArchHelpers/PPC64CacheFlush.h>

#include <FEXHeaderUtils/Filesystem.h>

#include <git_version.h>

#include <cstdlib>
#include <cstring>
#include <xxhash.h>

// ComputeCodeMapId streams the mapped file to derive a content-based cache
// identity. close() was already used unguarded in this file, so POSIX is
// assumed here rather than newly introduced.
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <fstream>
#include <limits>
#include <mutex>
#include <optional>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace FEXCore {

#if __clang_major__ < 16
ExecutableFileInfo::ExecutableFileInfo(fextl::unique_ptr<HLE::SourcecodeMap> Map, uint64_t FileId, fextl::string Filename)
  : SourcecodeMap(std::move(Map))
  , FileId(FileId)
  , Filename(Filename) {}
#endif
ExecutableFileInfo::~ExecutableFileInfo() = default;

fextl::string CodeMap::GetBaseFilename(const ExecutableFileInfo& MainExecutable, bool AddNombSuffix) {
  auto FileId = MainExecutable.FileId;

  std::string_view base_filename = FHU::Filesystem::GetFilename(std::string_view {MainExecutable.Filename});
  if (FileId != 0xffff'ffff'ffff'ffff) {
    return fextl::fmt::format("{}-{:016x}{}", base_filename, MainExecutable.FileId, AddNombSuffix ? "-nomb" : "");
  }

  return "";
}

fextl::map<CodeMapFileId, CodeMap::ParsedContents> CodeMap::ParseCodeMap(std::ifstream& File) {
  fextl::map<CodeMapFileId, CodeMap::ParsedContents> Ret;
  while (true) {
    Entry Entry;
    File.read(reinterpret_cast<char*>(&Entry), sizeof(Entry));
    if (!File) {
      break;
    }

    if (Entry.FileId == LoadExternalLibrary.FileId && Entry.BlockOffset == LoadExternalLibrary.BlockOffset) {
      ExternalLibraryInfo Info;
      File.read(reinterpret_cast<char*>(&Info), sizeof(Info));

      fextl::string Filename;
      std::getline(File, Filename, '\0');

      // Align to 4-byte boundary
      char Null[4];
      File.read(Null, AlignUp(Filename.size() + 1, 4) - Filename.size() - 1);
      if (!File) {
        break;
      }
      Ret[Info.ExternalFileId].Filename = std::move(Filename);
    } else if (Entry.FileId == SetExecutableFileId {}.Marker.FileId && Entry.BlockOffset == SetExecutableFileId {}.Marker.BlockOffset) {
      CodeMapFileId ExecutableFileId;
      File.read(reinterpret_cast<char*>(&ExecutableFileId), sizeof(ExecutableFileId));
      if (!File) {
        break;
      }
      Ret[ExecutableFileId].IsExecutable = true;
    } else {
      if (!Ret.contains(Entry.FileId)) {
        LogMan::Msg::EFmt("Code map referenced unknown file id {:016x}", Entry.FileId);
      } else {
        Ret[Entry.FileId].Blocks.insert(Entry.BlockOffset);
      }
    }

    if (!File) {
      break;
    }
  }
  return Ret;
}

CodeMapWriter::CodeMapWriter(CodeMapOpener& Opener, bool OpenEagerly)
  : Buffer(4096)
  , FileOpener(Opener) {
  if (OpenEagerly) {
    CodeMapFD = FileOpener.OpenCodeMapFile();
  }
}

CodeMapWriter::~CodeMapWriter() {
  if (CodeMapFD.value_or(-1) != -1) {
    Flush(BufferOffset);
    close(*CodeMapFD);
  }
}

bool CodeMapWriter::IsWriteEnabled(const ExecutableFileSectionInfo& Section) {
  if (CodeMapFD == -1) {
    return false;
  }

  // PV libraries can't yet be read by FEXServer, so skip dumping them
  if (Section.FileInfo.Filename.starts_with("/run/pressure-vessel")) {
    return false;
  }

  if (CodeMapFD) {
    return true;
  }

  // Acquire mutex and re-check CodeMapFD to avoid race conditions
  auto lk = std::unique_lock {Mutex};
  if (!CodeMapFD) {
    CodeMapFD = FileOpener.OpenCodeMapFile();
  }

  return CodeMapFD != -1;
}

void CodeMapWriter::Flush(size_t Offset) {
  // Acquire exclusive lock and flush circular buffer
  std::unique_lock Lock {Mutex};
  Flush(Offset, Lock);
}

void CodeMapWriter::Flush(size_t Offset, std::unique_lock<std::shared_mutex>&) {
  write(*CodeMapFD, Buffer.data(), Offset);
  BufferOffset = 0;
}

void CodeMapWriter::AppendBlock(const FEXCore::ExecutableFileSectionInfo& SectionInfo, uint64_t BlockEntry) {
  if (!IsWriteEnabled(SectionInfo)) {
    return;
  }

  // A block outside the 4 GiB window above the section's FileStartVA has no
  // code-map representation. That used to be fatal, which killed every
  // fexproton title on the 64K host: wine maps a PE image in several views
  // and FirstVMA is not always the lowest one, so a block from a view below
  // it went negative here. The code map is an optimisation; skip the block.
  const uint64_t Offset = BlockEntry - SectionInfo.FileStartVA;
  if (Offset > std::numeric_limits<uint32_t>::max()) {
    static std::atomic<bool> Logged {false};
    if (!Logged.exchange(true)) {
      LogMan::Msg::EFmt("Code map: block {:#x} lies outside the 4 GiB window of {} (FileStartVA {:#x}); not recorded (reported once)",
                        BlockEntry, SectionInfo.FileInfo.Filename, SectionInfo.FileStartVA);
    }
    return;
  }
  BlockEntry = Offset;

  // Register new library if not already known
  bool NewLibraryLoad = false;
  {
    // Check prior registration with shared lock
    std::shared_lock Lock {Mutex};
    NewLibraryLoad = !KnownFileIds.contains(SectionInfo.FileInfo.FileId);
  }
  if (NewLibraryLoad) {
    // Register to map with exclusive lock
    std::unique_lock Lock {Mutex};
    NewLibraryLoad &= KnownFileIds.insert(SectionInfo.FileInfo.FileId).second;
  }
  if (NewLibraryLoad) {
    // Add entry to code map
    AppendLibraryLoad(SectionInfo.FileInfo);
  }

  // Register the actual code block
  CodeMap::Entry DataEntry {SectionInfo.FileInfo.FileId, static_cast<uint32_t>(BlockEntry)};
  AppendData(std::as_bytes(std::span {&DataEntry, 1}));
}

void CodeMapWriter::AppendLibraryLoad(const FEXCore::ExecutableFileInfo& FileInfo) {
  // See CodeMap::ExternalLibraryInfo
  auto ExternalFileId = FileInfo.FileId;
  auto TotalSize = AlignUp(sizeof(CodeMap::LoadExternalLibrary) + sizeof(ExternalFileId) + FileInfo.Filename.size() + 1, 4);
  const auto Data = reinterpret_cast<char*>(alloca(TotalSize));
  auto WritePtr = std::copy_n(reinterpret_cast<const char*>(&CodeMap::LoadExternalLibrary), sizeof(CodeMap::LoadExternalLibrary), Data);
  WritePtr = std::copy_n(reinterpret_cast<const char*>(&ExternalFileId), sizeof(ExternalFileId), WritePtr);
  WritePtr = std::copy(FileInfo.Filename.begin(), FileInfo.Filename.end(), WritePtr);
  std::fill(WritePtr, Data + TotalSize, 0);
  AppendData(std::as_bytes(std::span {Data, TotalSize}));
}

void CodeMapWriter::AppendSetMainExecutable(const FEXCore::ExecutableFileInfo& FileInfo) {
  CodeMap::SetExecutableFileId Data {.ExecutableFileId = FileInfo.FileId};
  AppendData(std::span {reinterpret_cast<const std::byte*>(&Data), sizeof(Data)});
}

void CodeMapWriter::AppendData(std::span<const std::byte> Data) {
  std::shared_lock Lock {Mutex};
  auto Offset = BufferOffset.fetch_add(Data.size_bytes());
  if (Offset + Data.size_bytes() > Buffer.size()) {
    // Acquire exclusive lock and flush the buffer.
    // Under heavy pressure, multiple threads may observe an exhausted buffer simultaneously.
    // The thread with the last in-bounds Offset is responsible for flushing the buffer.
    Lock.unlock();
    bool IsResponsibleForFlush = false;
    {
      std::unique_lock ExclusiveLock {Mutex};
      IsResponsibleForFlush = (Offset <= Buffer.size());
      if (IsResponsibleForFlush) {
        Flush(Offset, ExclusiveLock);
      }
    }
    if (!IsResponsibleForFlush) {
      // Wait for the buffer to be flushed on the responsible thread
      Utils::SpinWaitLock::WaitPred<std::less_equal<>, size_t>(reinterpret_cast<size_t*>(&BufferOffset), Buffer.size());
    }
    AppendData(Data);
    return;
  }

  memcpy(&Buffer.at(Offset), Data.data(), Data.size_bytes());
}

namespace {
// Streaming xxhash helper. Length-prefixes strings so that concatenating two
// values can never collide with a single longer one.
struct StreamHasher {
  XXH3_state_t* State;

  void Add(uint64_t Value) {
    XXH3_64bits_update(State, &Value, sizeof(Value));
  }
  void Add(std::string_view Value) {
    Add(Value.size());
    if (!Value.empty()) {
      XXH3_64bits_update(State, Value.data(), Value.size());
    }
  }
};

// Reserved / sentinel FileId values that must never be produced by a hash.
constexpr uint64_t InvalidFileId = 0xffff'ffff'ffff'ffff;

uint64_t SanitizeId(uint64_t Id) {
  // 0 means "unset" to FEXOfflineCompiler's code-map parser and
  // InvalidFileId means "no file"; nudge rather than collide.
  if (Id == 0 || Id == InvalidFileId) {
    return 1;
  }
  return Id;
}

// Detected host features, registered by the context before the id is first
// computed. See SetCodeCacheHostFeatures.
std::atomic<const HostFeatures*> CodeCacheHostFeatures {nullptr};
} // namespace

void SetCodeCacheHostFeatures(const HostFeatures& Features) {
  // The first context's features win; later contexts in the process are built
  // from the same detection.
  static std::once_flag Once;
  std::call_once(Once, [&Features] {
    static const HostFeatures Copy = Features;
    CodeCacheHostFeatures.store(&Copy, std::memory_order_release);
  });
}

uint64_t ComputeCodeCacheConfigId() {
  // Computed once: config is loaded before any mapping is tracked and does not
  // change afterwards, and every cache filename in the process must agree.
  static const uint64_t Id = []() -> uint64_t {
    XXH3_state_t* State = XXH3_createState();
    if (!State) {
      // Without a hash we cannot distinguish configurations, and silently
      // sharing one cache namespace across configurations is the failure this
      // whole mechanism exists to prevent. Use a value that no real
      // configuration can produce so nothing loads.
      return InvalidFileId;
    }
    XXH3_64bits_reset(State);
    StreamHasher Hasher {State};

    // 1. The FEX build. CodeCacheHeader::FEXVersion carries this too, but
    //    hashing it into the *filename* means caches from different builds
    //    coexist instead of one rejecting and deleting the other's file.
    XXH3_64bits_update(State, GIT_HASH.data(), GIT_HASH.size());

    // 2. Every option that changes emitted host code. When adding a codegen
    //    option, add it here: an option missing from this list means a cache
    //    generated with it set is loaded into a process without it, and the
    //    difference is *executed*.
#define HASH_OPT(NAME) Hasher.Add(static_cast<uint64_t>(FEXCore::Config::Get_##NAME()()))
#define HASH_STR_OPT(NAME) Hasher.Add(std::string_view {FEXCore::Config::Get_##NAME()()})

    // Block shape and mode.
    HASH_OPT(IS64BIT_MODE);
    HASH_OPT(MULTIBLOCK);
    HASH_OPT(MAXINST);
    HASH_OPT(O0);
    HASH_OPT(SINGLESTEP);
    // HOSTFEATURES is load-bearing on ppc64le beyond CPUID: host detection
    // hardcodes SupportsAVX off (Source/Common/HostFeatures.cpp), so
    // FEX_HOSTFEATURES=enableavx is the ONLY way it flips — and it changes
    // emitted block bytes, not just what the guest sees. SpillStaticRegs /
    // FillStaticRegs emit the AVX-high VSX bank sync only when it is set, and
    // the context load/store lowerings redirect avx_high[] accesses into that
    // register bank (JIT/PPC64LE/MemoryOps.cpp). Code cached with it on is
    // unsound in a session with it off, and vice versa.
    HASH_OPT(HOSTFEATURES);
    HASH_OPT(FORCESVEWIDTH);
    HASH_OPT(X87REDUCEDPRECISION);
    HASH_OPT(MONOHACKS);

    // Memory model. These change the instructions emitted for essentially every
    // guest load and store.
    HASH_OPT(TSOENABLED);
    HASH_OPT(LOCKONLYTSO);
    HASH_OPT(VECTORTSOENABLED);
    HASH_OPT(MEMCPYSETTSOENABLED);
    // Advertised CPUID bits: the RA pass constant-folds CPUID for constant
    // leaves, so a block can bake leaf-7 results. Hash the overrides.
    HASH_OPT(ERMS);
    HASH_OPT(FSRM);
    HASH_OPT(HALFBARRIERTSOENABLED);
    // HWTSO compiles with NO TSO barriers at all (hardware SAO pages carry the
    // ordering); a cache built with it on is unsound in any session with it off.
    //
    // Hash the EFFECTIVE state, never HASH_OPT(HWTSO). The requested option and
    // what the JIT actually did diverge on any machine that cannot do SAO, and
    // hashing the request produced the SAME id for two incompatible code images:
    //
    //   Box A, POWER8 + hash MMU: FEX_HWTSO=1, probe succeeds, zero barriers
    //     emitted, cache written under id(HWTSO=1).
    //   Box B, POWER9/POWER10 radix or an LPAR without
    //     CONFIG_PPC_PROT_SAO_LPAR: FEX_HWTSO=1, probe FAILS, full barriers
    //     emitted -- and it computed id(HWTSO=1) too.
    //
    // Same filename, and Box A's barrier-free blocks then execute on Box B over
    // pages with no hardware ordering at all. EffectiveHardwareTSO is what
    // SetHardwareTSOSupport installed, so the two boxes now land in different
    // namespaces and Box B simply misses.
    //
    // Ordering: FEX::Kernel::Init runs SetupTSOEmulation (FEXInterpreter.cpp
    // :403) long before the SyscallHandler member initialiser that forces this
    // function-local static (:614), so the value is already final here.
    //
    // What this CANNOT cover, and must not be mistaken for covering: a mid-run
    // revocation. The id is memoised above; by the time HardwareTSOState goes
    // Active -> Revoked it can no longer change, so this always observes Active
    // in the frontend. That case is handled where it has to be, by the
    // LoadCodeCache/SaveCodeCaches gates in SyscallsSMCTracking.cpp. Revoked is
    // still hashed distinctly rather than folded into Active, so that if this
    // computation is ever moved later the failure mode is a cache MISS (cold,
    // correct) rather than a hit on blocks compiled under the other model.
    Hasher.Add(static_cast<uint64_t>(Context::EffectiveHardwareTSO.load(std::memory_order_acquire)));
    // NONTSORBP drops barriers from RBP-addressed accesses the same way.
    HASH_OPT(NONTSORBP);
    HASH_OPT(STRICTINPROCESSSPLITLOCKS);
    HASH_OPT(SPLITLOCKINLINECONTAINED);
    HASH_OPT(KERNELUNALIGNEDATOMICBACKPATCHING);
    HASH_OPT(VOLATILEMETADATA);
    // The DFCE toggles change emitted flag code wholesale (and DISABLEDFCE
    // also disables the pipeline's only dead-code elimination).
    HASH_OPT(DISABLEDFCE);
    HASH_OPT(DISABLEDFCESTOREELIM);
    HASH_STR_OPT(EXTENDEDVOLATILEMETADATA);

    // SMC. SMCSemanticPatch in particular changes constant materialisation
    // (fixed-width windows instead of the shortest sequence), and the cheap tier
    // changes the block shape outright.
    HASH_OPT(SMCCHECKS);
    HASH_OPT(SMCSOFTINVALIDATE);
    HASH_OPT(SMCFILEIMMUTABLE);
    HASH_OPT(SMCLAZYINVAL);
    HASH_OPT(SMCLAZYSCRUB);
    HASH_OPT(SMCSTOREEMULATION);
    HASH_OPT(SMCSEMANTICPATCH);
    HASH_OPT(SMCSTOREBACKPATCH);
    HASH_OPT(SMCCHEAPTIER);
    HASH_OPT(SMCCHEAPTIERTHRESHOLD);
    HASH_OPT(SMCCHEAPTIERMAXINST);
    HASH_OPT(SMCMPROTECTDEFER);

    // Vector-scan fusion changes block *shape* (it swallows three guest
    // instructions and grows an extra IR block on the match edge), so cached
    // code produced with it on must not be reused with it off, or vice versa.
    HASH_OPT(VCMPFUSION);

    // Lookup-cache shape: the dispatcher's inlined L1 probe is emitted into
    // every block exit on this backend.
    HASH_OPT(DISABLEL2CACHE);
    HASH_OPT(DYNAMICL1CACHE);

    // Exit shape: the shadow call/ret stack adds push/pop sequences to every
    // CALL/RET-hinted exit.
    HASH_OPT(SHADOWRETSTACK);

    // Host page size (4K vs 64K kernel on the same machine). Nothing the JIT
    // emits depends on it today, and the on-disk format does not either (the
    // code buffer is memcpy'd out of the mapped file, see LoadData), so caches
    // are portable in principle. Hashed anyway, as design section 7 asked: the
    // two kernels then never share a cache namespace, and a host-page-dependent
    // emitter change that lands later can only cause a cold miss, not a hit on
    // code compiled for the other granule. Costs one cold run per kernel.
    Hasher.Add(static_cast<uint64_t>(FEXCore::HostPage::Size()));

    // Backend env toggles that change emitted block bytes. Raw getenv switches
    // with no config plumbing, so hash their EFFECTIVE values exactly as the
    // emitters parse them (JIT.cpp Compute32MaskElision / ComputeTSOPairElision
    // / the fallthrough gate; BranchOps.cpp DEF_OP(Thunk)). FALLTHROUGH is
    // presence-enabled and NO_THUNK_PARTIAL_FILL presence-disabled — mirror,
    // don't normalize.
    {
      Hasher.Add(static_cast<uint64_t>(getenv("FEX_NOCONSTCACHE") != nullptr));
      Hasher.Add(static_cast<uint64_t>(getenv("FEX_NOSPLATFUSION") != nullptr));
      const char* ZExtEnv = getenv("FEX_ZEXTOPT");
      Hasher.Add(static_cast<uint64_t>(!(ZExtEnv && ZExtEnv[0] == '0')));
      // Per-pass halves of the same switch. Hashed separately: each one changes
      // emitted code on its own, so a cache built with one off is unsound in a
      // session with it on.
      const char* ZExtConsumerEnv = getenv("FEX_ZEXTOPT_CONSUMER");
      Hasher.Add(static_cast<uint64_t>(!(ZExtConsumerEnv && ZExtConsumerEnv[0] == '0')));
      const char* ZExtProducerEnv = getenv("FEX_ZEXTOPT_PRODUCER");
      Hasher.Add(static_cast<uint64_t>(!(ZExtProducerEnv && ZExtProducerEnv[0] == '0')));
      // FEX_GUESTTRACE / FEX_GUESTSERIALIZE / FEX_GUESTANCHOR family (JIT.cpp
      // instrumentation): the target lists change the emitted prologue of any
      // matched block, so hash the raw strings (FNV-1a) rather than presence.
      // MOREOVER, instrumented prologues bake per-process pointers into host
      // code (the trace ring mmap, the serialize lock word) and, in anchor
      // mode, per-LAUNCH module bases -- a cached instrumented block served in
      // a later process would poke another process's addresses. While any of
      // these is armed, fold in a per-process random salt so the cache never
      // matches across runs; disarming the envs restores normal caching.
      {
        bool Armed = false;
        uint64_t H = 0xcbf29ce484222325ull;
        for (const char* Env : {getenv("FEX_GUESTTRACE"), getenv("FEX_GUESTTRACE_DEREF"), getenv("FEX_GUESTSERIALIZE"),
                                getenv("FEX_GUESTTRACE_RVA"), getenv("FEX_GUESTSERIALIZE_RVA"), getenv("FEX_GUESTANCHOR")}) {
          Armed |= (Env && *Env);
          for (; Env && *Env; ++Env) {
            H = (H ^ static_cast<uint8_t>(*Env)) * 0x100000001b3ull;
          }
          H = (H ^ 0xff) * 0x100000001b3ull; // separator so "a",""/"","a" differ
        }
        if (Armed) {
          static const uint64_t ProcessSalt = (static_cast<uint64_t>(::getpid()) << 32) ^ static_cast<uint64_t>(::time(nullptr));
          H ^= ProcessSalt;
        }
        Hasher.Add(H);
      }
      Hasher.Add(static_cast<uint64_t>(getenv("FEX_FALLTHROUGH") != nullptr));
      const char* PairEnv = getenv("FEX_TSOPAIRELIDE");
      Hasher.Add(static_cast<uint64_t>(!(PairEnv && PairEnv[0] == '0')));
      Hasher.Add(static_cast<uint64_t>(getenv("FEX_NO_THUNK_PARTIAL_FILL") != nullptr));
      // DFCE ReplacementNoWrite arm (RedundantFlagCalculationElimination.cpp):
      // presence-DISABLED, 64-bit-guest-only; rewrites value-dead flag ops to
      // their flags-only forms pre-RA, so it changes emitted block bytes.
      // (IS64BIT_MODE itself is hashed above.)
      Hasher.Add(static_cast<uint64_t>(getenv("FEX_NO_DFCE_NOWRITE") != nullptr));
      // Linked-exit RIP sink (BranchOps.cpp): now default-ON, with
      // FEX_NOSINKEXITRIP as the kill switch. Presence-DISABLED; the switch
      // moves the destination-RIP constant and its `std State.rip` from below
      // the block-link patch site back to above it, so the emitted exit differs.
      Hasher.Add(static_cast<uint64_t>(getenv("FEX_NOSINKEXITRIP") != nullptr));
      // P5.0.2 re-zero policy at block exits (BranchOps.cpp R0ZeroMode).
      // Three-way: elide (default) / always emit `li r0,0` / emit `tdnei r0,0`.
      // All three differ in emitted bytes, and the trap arm differs in
      // behaviour, so hash the resolved mode rather than either flag alone.
      Hasher.Add(static_cast<uint64_t>(getenv("FEX_R0TRAP")   != nullptr ? 2 :
                                       getenv("FEX_NOR0ELIDE") != nullptr ? 1 : 0));
      // Entry-point prologue shape (JIT.cpp EmitStoreBlockBeginToInlineHeader):
      // presence-DISABLED; picks between the addi/addis delta fold and the
      // legacy LoadImm32+subf, which differ in instruction count. Only has an
      // effect when the store is emitted at all, i.e. under FEX_NOBLOCKHEADER=0
      // (audit P1 elides the whole 5-instruction store by default).
      Hasher.Add(static_cast<uint64_t>(getenv("FEX_NOHDRADDI") != nullptr));
      // Audit P1 InlineJITBlockHeader store (JIT.cpp EmitEntryPoint): resolved
      // bool, true = elided (the default). Unset or "1" elides the whole
      // bcl/mflr/addi/std prologue store; "0" emits it as before. Five
      // instructions at the head of every entry point, so it changes the
      // emitted bytes of essentially every block.
      {
        const char* NoBlockHeaderEnv = getenv("FEX_NOBLOCKHEADER");
        Hasher.Add(static_cast<uint64_t>(!(NoBlockHeaderEnv && NoBlockHeaderEnv[0] == '0')));
      }
      // Shifted-32 rule in LoadImm64 (CodeEmitter/PPC64LE/Emitter.h
      // DisableShiftedImm32): presence-DISABLED; changes how wide the constant
      // load is at every 64-bit guest-RIP materialisation, so it changes
      // emitted block bytes and every downstream branch displacement.
      Hasher.Add(static_cast<uint64_t>(getenv("FEX_NOSHIFTIMM32") != nullptr));
      // XER arithmetic-write kill switch (PPC64Emitter.h XERArithDisabled):
      // presence-DISABLED; flips every CA/OV write helper between the addic/
      // addo arithmetic forms and the legacy mfspr/rlwimi/mtspr RMW shapes.
      Hasher.Add(static_cast<uint64_t>(getenv("FEX_NOXERARITH") != nullptr));
      // Spin-loop SMT priority hints emit `or 31,31,31` / `or 6,6,6` into
      // backedges and region exits, so both the feature switch and the
      // stationary-poll bisect switch change emitted block bytes. Presence-'1'
      // enabled for ANYLOOP, mirroring JIT.cpp's parse.
      HASH_OPT(DISABLESPINLOOPHINT);
      const char* HintAnyEnv = getenv("FEX_SPINHINT_ANYLOOP");
      Hasher.Add(static_cast<uint64_t>(HintAnyEnv && HintAnyEnv[0] == '1'));
      // FEX_SPINHINT_MODE / FEX_SPINHINT_DELAY change the bytes emitted on
      // hinted backedges and exits; hash the raw strings (GIT_HASH above
      // covers a change of the built-in default).
      const char* HintModeEnv = getenv("FEX_SPINHINT_MODE");
      Hasher.Add(std::string_view {HintModeEnv ? HintModeEnv : ""});
      const char* HintDelayEnv = getenv("FEX_SPINHINT_DELAY");
      Hasher.Add(std::string_view {HintDelayEnv ? HintDelayEnv : ""});
      // The last three block-transfer-era switches that change emitted code and
      // were missing from this list (same gap class as the four below).
      // FEX_DEADPROLOGUE is a three-way mode (off / "trap" / "emit"), resolved
      // here exactly as JIT.cpp's DeadPrologueMode resolves it — unknown values
      // fall back to Off there, so they hash as Off here too.
      const char* DeadProEnv = getenv("FEX_DEADPROLOGUE");
      Hasher.Add(static_cast<uint64_t>(!DeadProEnv                          ? 0 :
                                       ::strcmp(DeadProEnv, "trap") == 0 ? 1 :
                                       ::strcmp(DeadProEnv, "emit") == 0 ? 2 :
                                                                           0));
      // FEX_ENTRYWATCH is a guest-RIP range whose VALUE picks which entry
      // points get the watch instrumentation, so the string itself is hashed.
      const char* EntryWatchEnv = getenv("FEX_ENTRYWATCH");
      Hasher.Add(std::string_view {EntryWatchEnv ? EntryWatchEnv : ""});
      // FEX_NO_ABI_LIVEMASK reverts the syscall mini-frame FPR saves to the
      // full set; presence-DISABLED.
      Hasher.Add(static_cast<uint64_t>(getenv("FEX_NO_ABI_LIVEMASK") != nullptr));
      // These four also change emitted code and were simply missing from this
      // list. Unlike BlockLinking below — which is excluded deliberately and
      // says so — nothing documented their absence, so a cache built with any
      // of them flipped would have been reused by a session with it unflipped.
      // Latent rather than live, since EnableCodeCachingWIP is off by default,
      // but it is exactly the shape of bug that costs a week when it does bite.
      // Mind the types: SpinLoopClamp and ForceTSODisplacements are `str`,
      // SpinLoopClampAuto is `uint32`, the other two are `bool`.
      HASH_OPT(DISABLECMPBRANCHFUSION);
      HASH_OPT(DISABLESCALARSPLATCHAIN);
      // Aligned 128-bit vector lowering: with it on, an $Align-certified
      // LoadMem/StoreMem is one lvx/stvx; with it off it is the two-instruction
      // lxvd2x+xxpermdi / xxpermdi+stxvd2x pair. Different bytes for the same
      // guest instruction, so the two are not interchangeable in a cache.
      HASH_OPT(DISABLEALIGNEDVECTORLDST);
      HASH_STR_OPT(SPINLOOPCLAMP);
      HASH_OPT(SPINLOOPCLAMPAUTO);
      HASH_STR_OPT(FORCETSODISPLACEMENTS);

      // Spin collapse changes the emitted Sub and CondJump inside every matched
      // spin region, so the raw option value is part of the block identity.
      // This used to re-parse getenv here and substitute a sentinel 8 for
      // "enabled but out of range", where the JIT ran K=32 — consistent, but
      // only by accident, and it read like a bug. Now that SpinCollapse is a
      // real config option there is one value and no second parse to drift.
      HASH_OPT(SPINCOLLAPSE);
      // FEX_MEMCPYDCBZ adds a dcbz cache-line tier to the REP MOVSB fast path,
      // so MemCpy blocks differ byte-for-byte with it on. Mirrors JIT.cpp's
      // parse (any non-empty, non-"0" value enables).
      const char* DcbzEnv = getenv("FEX_MEMCPYDCBZ");
      Hasher.Add(static_cast<uint64_t>(DcbzEnv && DcbzEnv[0] != '\0' && DcbzEnv[0] != '0'));
      // FEX_MEMSETDCBZ=0 removes the dcbz block-zero path from every rep-stos
      // block. Only an explicit "0" disables, mirroring JIT.cpp's parse.
      const char* SetDcbzEnv = getenv("FEX_MEMSETDCBZ");
      Hasher.Add(static_cast<uint64_t>(!(SetDcbzEnv && SetDcbzEnv[0] == '0')));
      // FEX_PPCINLINECONST=0 reverts IREmitter's inline-constant predicates to
      // the AArch64 ones (Interface/IR/PPC64Immediates.h). It decides which
      // operands are folded into an instruction and which occupy a register, so
      // it changes the operands, the instruction count AND the allocation of
      // essentially every arithmetic and logical op in a block. Only an
      // explicit "0" disables, mirroring InlineConstEnabled().
      const char* InlineConstEnv = getenv("FEX_PPCINLINECONST");
      Hasher.Add(static_cast<uint64_t>(!(InlineConstEnv && InlineConstEnv[0] == '0')));
      // FEX_PPCLOGICALIMM=0 reverts the logical-immediate lowering in
      // JIT/PPC64LE/ALUOps.cpp — the rotate-and-mask AND forms, andis. for the
      // flag-setting ANDs, and the oris+ori pair in Or/Xor — back to
      // LoadConstant plus a register-form op. Only an explicit "0" disables,
      // mirroring LogicalImmEnabled().
      const char* LogicalImmEnv = getenv("FEX_PPCLOGICALIMM");
      Hasher.Add(static_cast<uint64_t>(!(LogicalImmEnv && LogicalImmEnv[0] == '0')));
    }

    // The scope option itself, because it decides whether the process runs as a
    // cache generator (section-bounded decode, relocations retained).
    HASH_STR_OPT(CODECACHESCOPE);

    // NOT hashed: BlockLinking. JIT.cpp force-disables block linking whenever
    // EnableCodeCachingWIP is set (see the block comment there — link thunks
    // hold absolute host addresses with no relocation records), so the knob
    // provably cannot change the bytes of a cache-mode compile. Do not "fix"
    // this by enabling linking under caching.

    // 3. Detected host capabilities. Several decide which instructions are
    //    emitted: SupportsISA30 gates lxvx / stxvx / lxsibzx / lxsihzx / mcrxrx
    //    (a POWER9 cache on POWER8 is a SIGILL), and DCacheLineSize is baked
    //    into the dcbz block shift. Every field is hashed; the size assert
    //    catches a new one. MIDRs as distinct values, since their count follows
    //    the CPU affinity.
    {
      const auto* Features = CodeCacheHostFeatures.load(std::memory_order_acquire);
      if (!Features) {
        XXH3_freeState(State);
        return InvalidFileId;
      }
      static_assert(sizeof(HostFeatures) == 72, "HostFeatures changed: hash the new field below");
      const auto& F = *Features;
      for (uint64_t V : {uint64_t {F.DCacheLineSize}, uint64_t {F.ICacheLineSize}}) {
        Hasher.Add(V);
      }
      for (bool B : {F.SupportsCacheMaintenanceOps, F.SupportsAES, F.SupportsCRC, F.SupportsCLZERO, F.SupportsAtomics, F.SupportsRCPC,
                     F.SupportsTSOImm9, F.SupportsTSODisp16, F.SupportsRAND, F.SupportsAVX, F.SupportsAVX2, F.SupportsSVE128, F.SupportsSVE256,
                     F.SupportsSHA, F.SupportsPMULL_128Bit, F.SupportsCSSC, F.SupportsFCMA, F.SupportsFlagM, F.SupportsFlagM2, F.SupportsFCmpX86,
                     F.SupportsRPRES, F.SupportsPreserveAllABI, F.SupportsAES256, F.SupportsSVEBitPerm, F.SupportsCPUIndexInTPIDRRO,
                     F.SupportsFRINTTS, F.SupportsECV, F.SupportsWFXT, F.Supports3DNow, F.SupportsSSE4a, F.SupportsMOPS, F.SupportsISA30,
                     F.SupportsVCmpFlagBranch, F.SupportsFlagTransparentSelect, F.SupportsAFP, F.SupportsFloatExceptions, F.IsInstCountCI}) {
        Hasher.Add(uint64_t {B});
      }
      fextl::vector<uint32_t> MIDRs = F.CPUMIDRs;
      std::sort(MIDRs.begin(), MIDRs.end());
      MIDRs.erase(std::unique(MIDRs.begin(), MIDRs.end()), MIDRs.end());
      Hasher.Add(uint64_t {MIDRs.size()});
      for (uint32_t MIDR : MIDRs) {
        Hasher.Add(uint64_t {MIDR});
      }
    }

#undef HASH_OPT
#undef HASH_STR_OPT

    const uint64_t Result = XXH3_64bits_digest(State);
    XXH3_freeState(State);
    return SanitizeId(Result);
  }();

  return Id;
}

} // namespace FEXCore

namespace FEXCore::Context {

namespace {
// ::write is allowed to write fewer bytes than requested and to fail with
// EINTR. The original code ignored both, which turns a full disk or a signal
// into a silently truncated cache file.
bool WriteAll(int FD, const void* Data, size_t Size) {
  const auto* Ptr = reinterpret_cast<const uint8_t*>(Data);
  while (Size) {
    const ssize_t Written = ::write(FD, Ptr, Size);
    if (Written < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (Written == 0) {
      return false;
    }
    Ptr += Written;
    Size -= static_cast<size_t>(Written);
  }
  return true;
}

uint64_t MonotonicSeconds() {
  struct timespec TS {};
  if (::clock_gettime(CLOCK_MONOTONIC, &TS) != 0) {
    return 0;
  }
  return static_cast<uint64_t>(TS.tv_sec);
}
} // namespace

CodeCache::CodeCache(ContextImpl& CTX_)
  : CTX(CTX_) {
  // B5: two properties of EnableCodeCacheValidation that no amount of code can
  // fix, and that both cost time to rediscover from a confusing result.
  //
  // Once per process, not once per section: LoadData runs per executable
  // section, and a validation context constructs a second CodeCache of its own.
  if (EnableCodeCacheValidation) {
    static std::once_flag WarnOnce;
    std::call_once(WarnOnce, []() {
      LogMan::Msg::EFmt("EnableCodeCacheValidation is set. Two things it does NOT mean:");
      LogMan::Msg::EFmt("  1. A pass does not say the cached code matches what a production run emits. The reference compile decodes with "
                        "the same section bounds and guest relocations the cache was generated with, so it compares cache-mode bytes "
                        "against cache-mode bytes. It catches JIT-config drift and missing FEX relocations, not differences between "
                        "cached and uncached codegen.");
      LogMan::Msg::EFmt("  2. It is not observation-only. This flag also puts the main thread's own decoding on the section-bounded, "
                        "relocation-aware path (Frontend.cpp), so it changes the code under test. A bug that reproduces only with it on, "
                        "or only with it off, is the flag doing its job, not a paradox.");
    });
  }
}
CodeCache::~CodeCache() = default;

uint64_t CodeCache::ComputeCodeMapId(std::string_view Filename, int FD) {
  if (Filename.empty()) {
    return InvalidFileId;
  }

  // Identity is derived from the file's CONTENT, never from its path.
  //
  // Keying on the path was a silent stale-code bug once the cache is enabled:
  // rebuild a binary, or let a game updater replace it, and the new file at the
  // same path loads the OLD file's cached translations — executing host code
  // compiled from guest bytes that no longer exist, persisted across restarts.
  // It also failed in the other direction, giving one binary two unrelated
  // caches when installed at two paths, which is what the original TODO here
  // asked to avoid ("independent of the installation location").
  //
  // The Windows path already keys on image identity rather than the name
  // (Source/Windows/Common/ImageTracker.cpp folds in TimeDateStamp and
  // SizeOfImage); this brings the Linux path to the same standard.
  //
  // Cost is one streamed hash per mapped executable file, once, at mmap time.
  // pread() throughout: FD is the descriptor the caller is mapping from, so its
  // file offset must not move.
  auto FallbackId = [&]() -> uint64_t {
    // Degrade to path+size+mtime rather than bare path. Strictly stronger than
    // the old behaviour, and any disagreement with the content hash costs a
    // cache miss (safe) rather than a stale hit (not).
    XXH3_state_t* S = XXH3_createState();
    if (!S) {
      return XXH3_64bits(Filename.data(), Filename.size());
    }
    XXH3_64bits_reset(S);
    XXH3_64bits_update(S, Filename.data(), Filename.size());
    struct stat St;
    if (FD >= 0 && ::fstat(FD, &St) == 0) {
      const uint64_t Size = static_cast<uint64_t>(St.st_size);
      const uint64_t MTime = static_cast<uint64_t>(St.st_mtime);
      XXH3_64bits_update(S, &Size, sizeof(Size));
      XXH3_64bits_update(S, &MTime, sizeof(MTime));
    }
    const uint64_t R = XXH3_64bits_digest(S);
    XXH3_freeState(S);
    return R;
  };

  struct stat Stat;
  if (FD < 0 || ::fstat(FD, &Stat) != 0 || !S_ISREG(Stat.st_mode)) {
    return FallbackId();
  }

  XXH3_state_t* State = XXH3_createState();
  if (!State) {
    return FallbackId();
  }
  XXH3_64bits_reset(State);

  // Fold the length in first so a truncated file can never hash equal to the
  // longer original that shares its prefix.
  const uint64_t FileSize = static_cast<uint64_t>(Stat.st_size);
  XXH3_64bits_update(State, &FileSize, sizeof(FileSize));

  std::array<uint8_t, 64 * 1024> Buffer;
  off_t Offset = 0;
  while (Offset < Stat.st_size) {
    const ssize_t BytesRead = ::pread(FD, Buffer.data(), Buffer.size(), Offset);
    if (BytesRead > 0) {
      XXH3_64bits_update(State, Buffer.data(), static_cast<size_t>(BytesRead));
      Offset += BytesRead;
      continue;
    }
    if (BytesRead < 0 && errno == EINTR) {
      continue;
    }
    // Short read or hard error: the content hash would be over a partial file
    // and is not trustworthy as an identity. Degrade rather than guess.
    XXH3_freeState(State);
    return FallbackId();
  }

  const uint64_t Result = XXH3_64bits_digest(State);
  XXH3_freeState(State);
  return Result;
}

struct CodeCacheHeader {
  std::array<char, 4> Magic = ExpectedMagic;
  // Bump on any on-disk layout change so stale caches are rejected rather
  // than misread. Bumped from 1 -> 2 by S3 (BlockBegin added to each
  // BlockList entry between HostCode and NumGuestPages). Bumped 2 -> 3 when
  // SaveData stopped serializing the whole code buffer and started packing
  // only the host blocks belonging to the file being written: the field layout
  // is unchanged, but every HostCode/BlockBegin/relocation offset in a v3 file
  // is relative to the *packed image*, not to the generating process's code
  // buffer, so reading a v2 file as v3 would index the wrong bytes.
  uint32_t FormatVersion = 3;
  uint8_t FEXVersion[20] = {};
  uint32_t NumBlocks;
  uint32_t NumCodePages;
  uint32_t CodeBufferSize;
  uint32_t NumRelocations;
  uint32_t padding;
  // Guest base address the code buffer was relocated to before being written.
  // SaveData applies relocations against this value, so LoadData's own
  // relocation pass is only correct if it matches what LoadData assumes, which
  // is 0. The only producer (FEXOfflineCompiler) passes 0, but nothing enforced
  // it: a non-zero value would have been written, ignored on load, and produced
  // code relocated against the wrong base. T8: LoadData now rejects anything
  // else. See the check there for why the field is kept rather than deleted.
  uint64_t SerializedBaseAddress;
  // TODO: Consider including information from LookupCache.BlockLinks

  static constexpr std::array<char, 4> ExpectedMagic = {'F', 'X', 'C', 'C'};
};

template<typename T>
concept OrderedContainer = requires { typename T::key_compare; };

void CodeCache::AbsorbRelocations(Core::InternalThreadState& Thread) {
  // Pass 0 as the base: the sink stores absolute guest RIPs and each SaveData
  // rebases its own copy. TakeRelocations subtracts the base in place and is
  // therefore not idempotent, which is fine exactly once but wrong for a process
  // that saves repeatedly and for more than one file.
  auto New = Thread.CPUBackend->TakeRelocations(0);
  if (New.empty()) {
    return;
  }

  std::lock_guard lk {RelocationSinkMutex};
  RelocationSink.insert(RelocationSink.end(), New.begin(), New.end());
}

void CodeCache::ResetRelocations() {
  std::lock_guard lk {RelocationSinkMutex};
  RelocationSink.clear();
}

bool CodeCache::WantsSave(bool IgnoreInterval) {
  // Two independent triggers so neither a burst of compilation nor a long quiet
  // stretch can leave an unbounded amount of work unsaved.
  constexpr uint64_t BlocksPerSave = 2000;
  constexpr uint64_t SecondsPerSave = 60;

  if (!IsGeneratingCache) {
    return false;
  }
  const uint64_t Blocks = BlocksSinceSave.load(std::memory_order_relaxed);
  if (Blocks == 0) {
    // Nothing new: never rewrite an identical file.
    return false;
  }
  if (IgnoreInterval || Blocks >= BlocksPerSave) {
    return true;
  }

  const uint64_t Now = MonotonicSeconds();
  uint64_t Last = LastSaveTimeSeconds.load(std::memory_order_relaxed);
  if (Last == 0) {
    // First poll of the process: start the clock rather than treating "never
    // saved" as "infinitely overdue".
    LastSaveTimeSeconds.compare_exchange_strong(Last, Now, std::memory_order_relaxed);
    return false;
  }
  return Now >= Last + SecondsPerSave;
}

void CodeCache::NotifyCachesSaved() {
  BlocksSinceSave.store(0, std::memory_order_relaxed);
  LastSaveTimeSeconds.store(MonotonicSeconds(), std::memory_order_relaxed);
}

bool CodeCache::SaveData(Core::InternalThreadState&, int fd, const ExecutableFileSectionInfo& SourceBinary, uint64_t SerializedBaseAddress,
                         std::span<const GuestAddressRange> GuestRanges) {
  auto InSelectedRanges = [&](uint64_t GuestAddress) {
    if (GuestRanges.empty()) {
      return true;
    }
    for (const auto& [Begin, End] : GuestRanges) {
      if (GuestAddress >= Begin && GuestAddress < End) {
        return true;
      }
    }
    return false;
  };

  // Snapshot the code buffer and the block table under the same locks, taken in
  // the same order, that LoadData uses. Without this a save issued from one
  // guest thread races every other thread's compiler.
  auto CodeBufferLock = std::unique_lock {CTX.CodeBufferWriteMutex};
  auto CodeBuffer = CTX.GetLatest();
  auto& LookupCache = *CodeBuffer->LookupCache;
  auto ReadLock = LookupCache.AcquireReadLock();

  const uint64_t BufferBase = reinterpret_cast<uintptr_t>(CodeBuffer->Ptr);
  const size_t CodeSize = CTX.LatestOffset;
  if (CodeSize == 0) {
    return false;
  }

  // Collect the block table first: an empty selection means there is nothing
  // worth writing, and LoadData rejects NumBlocks == 0 anyway.
  //
  // Cache contents must be deterministic, so copy the unordered block list and then sort by key.
  static_assert(!OrderedContainer<decltype(LookupCache.BlockList)>, "Already deterministic; drop temporary container");
  fextl::vector<std::pair<uint64_t, const GuestToHostMap::BlockEntry*>> BlockList;
  BlockList.reserve(LookupCache.BlockList.size());
  for (auto& [Guest, BlockEntry] : LookupCache.BlockList) {
    static_assert(sizeof(Guest) == 8, "Breaking change in code cache data layout");
    if (!InSelectedRanges(Guest)) {
      continue;
    }
    BlockList.emplace_back(Guest, &BlockEntry);
  }
  if (BlockList.empty()) {
    return false;
  }
  std::ranges::sort(BlockList);

  // Same filter for the guest code page table.
  static_assert(OrderedContainer<decltype(LookupCache.CodePages)>, "Non-deterministic data source");
  fextl::vector<const std::pair<const uint64_t, fextl::vector<uint64_t>>*> CodePages;
  for (const auto& Entry : LookupCache.CodePages) {
    if (!InSelectedRanges(Entry.first << 12)) {
      continue;
    }
    CodePages.push_back(&Entry);
  }

  // ---------------------------------------------------------------------
  // Pack the host code belonging to *this file* (format v3).
  //
  // This used to serialize the entire live code buffer and let the loader
  // filter the block table afterwards. Two consequences, both fatal:
  //
  //  - Size. Every library's cache file carried every other library's code,
  //    so a Ziggurat run wrote ~30 files of ~134 MB each (4.7 GB) whose
  //    contents were almost entirely duplicates.
  //  - Load. header.CodeBufferSize was the whole generating buffer, so the
  //    second cache loaded into a process could not fit beside the first:
  //    LoadData grew the code buffer, hit MAX_CODE_SIZE, and took the
  //    "Refusing to spin re-allocating it" ERROR_AND_DIE. That is the SIGTRAP
  //    at ~0.2s into a cache-loading run.
  //
  // Instead, walk the selected blocks, take each one's exact host extent from
  // its JITCodeTail ([BlockBegin, BlockBegin + Tail->Size), which the JIT
  // already 16-byte aligns and sizes to include the tail and its RIP entries),
  // merge those extents, and emit only them. Every offset written below —
  // HostCode, BlockBegin and each relocation site — is then relative to that
  // packed image rather than to the generating code buffer.
  //
  // Correctness rests on cached host blocks being position-independent apart
  // from their recorded relocations, which is already required for the cache
  // to work at all and is why block linking is force-disabled while caching.
  struct PackRegion {
    uint64_t Begin;    // offset in the live code buffer
    uint64_t End;      // exclusive
    uint64_t NewBegin; // offset in the packed image
  };
  constexpr uint64_t kBlockAlignment = 16;
  constexpr uint64_t HeaderSize = sizeof(CPU::CPUBackend::JITCodeHeader);
  constexpr uint64_t TailSize = sizeof(CPU::CPUBackend::JITCodeTail);

  // Host extent of one block, or nullopt when the block does not describe
  // itself consistently. Reading the live buffer is safe here: the code buffer
  // write lock is held, so no compiler is moving these bytes.
  auto BlockExtent = [&](uint64_t BlockBeginAbs) -> std::optional<std::pair<uint64_t, uint64_t>> {
    if (BlockBeginAbs < BufferBase) {
      return std::nullopt;
    }
    const uint64_t Begin = BlockBeginAbs - BufferBase;
    if (Begin >= CodeSize || CodeSize - Begin < HeaderSize) {
      return std::nullopt;
    }
    const auto* BlockHeader = reinterpret_cast<const CPU::CPUBackend::JITCodeHeader*>(BufferBase + Begin);
    const uint64_t TailOffset = Begin + BlockHeader->OffsetToBlockTail;
    if (TailOffset < Begin || CodeSize < TailSize || TailOffset > CodeSize - TailSize) {
      return std::nullopt;
    }
    const auto* Tail = reinterpret_cast<const CPU::CPUBackend::JITCodeTail*>(BufferBase + TailOffset);
    const uint64_t Size = Tail->Size;
    if (Size < HeaderSize || Size > CodeSize - Begin) {
      return std::nullopt;
    }
    // Tail (and its trailing RIP entries) must be inside the extent, otherwise
    // the packed copy would drop bytes the loader's own validation reads.
    if (TailOffset + TailSize > Begin + Size) {
      return std::nullopt;
    }
    return std::pair {Begin, Begin + Size};
  };

  // Offsets of every named-thunk move in the buffer, sorted.
  //
  // A block containing one is not cacheable. The relocation materializes the
  // *host* address of a thunk, which ApplyCodeRelocations resolves through
  // ThunkHandler::LookupThunk when the cache is loaded — and a cache is loaded
  // the moment its library is mapped, which for the thunk libraries themselves
  // is long before the guest side has registered anything. LookupThunk then
  // returns nullptr, the site is patched with 0, and the first execution of
  // that block calls address 0. (Observed as a SIGSEGV at pc=0 with the
  // preceding `lis/ori/sldi/oris/ori` window all zeroes.) Compiling the block
  // instead costs one compile and is always correct, because at compile time
  // the guest is by definition already running the thunked call.
  fextl::vector<uint64_t> ThunkRelocOffsets;
  {
    std::lock_guard lk {RelocationSinkMutex};
    for (const auto& Reloc : RelocationSink) {
      if (Reloc.Header.Type == FEXCore::CPU::RelocationTypes::RELOC_NAMED_THUNK_MOVE) {
        ThunkRelocOffsets.push_back(Reloc.Header.Offset);
      }
    }
  }
  std::ranges::sort(ThunkRelocOffsets);
  auto ContainsThunkReloc = [&](uint64_t Begin, uint64_t End) {
    auto It = std::ranges::lower_bound(ThunkRelocOffsets, Begin);
    return It != ThunkRelocOffsets.end() && *It < End;
  };

  fextl::vector<PackRegion> Regions;
  fextl::vector<uint64_t> UncacheableBlockBegins;
  for (auto [Guest, Host] : BlockList) {
    auto Extent = BlockExtent(Host->BlockBegin);
    if (!Extent) {
      continue;
    }
    if (ContainsThunkReloc(Extent->first, Extent->second)) {
      UncacheableBlockBegins.push_back(Extent->first);
      continue;
    }
    Regions.push_back({.Begin = Extent->first, .End = Extent->second, .NewBegin = 0});
  }
  std::ranges::sort(UncacheableBlockBegins);
  if (Regions.empty()) {
    return false;
  }
  std::ranges::sort(Regions, {}, &PackRegion::Begin);
  {
    // Merge overlapping/duplicate extents. Distinct entry points of one
    // multiblock compile share a BlockBegin, so duplicates are the common case.
    fextl::vector<PackRegion> Merged;
    for (const auto& R : Regions) {
      if (!Merged.empty() && R.Begin <= Merged.back().End) {
        Merged.back().End = std::max(Merged.back().End, R.End);
      } else {
        Merged.push_back(R);
      }
    }
    Regions = std::move(Merged);
  }

  // Build the packed image, assigning each region its offset within it. Region
  // starts stay 16-byte aligned because the loader always places the image at a
  // page-aligned offset, and the JIT requires 16-byte aligned blocks.
  fextl::vector<std::byte> CodeCopy;
  {
    uint64_t Total = 0;
    for (const auto& R : Regions) {
      Total = AlignUp(Total, kBlockAlignment) + (R.End - R.Begin);
    }
    CodeCopy.reserve(Total);
  }
  for (auto& R : Regions) {
    CodeCopy.resize(AlignUp(CodeCopy.size(), kBlockAlignment));
    R.NewBegin = CodeCopy.size();
    const auto* Src = reinterpret_cast<const std::byte*>(BufferBase + R.Begin);
    CodeCopy.insert(CodeCopy.end(), Src, Src + (R.End - R.Begin));
  }
  if (CodeCopy.empty() || CodeCopy.size() > std::numeric_limits<uint32_t>::max()) {
    return false;
  }

  // Live code buffer offset -> packed image offset. nullopt when the offset is
  // not part of any emitted region, which is the signal to drop whatever
  // referenced it rather than to write a dangling offset.
  auto Remap = [&](uint64_t Offset) -> std::optional<uint64_t> {
    auto It = std::ranges::upper_bound(Regions, Offset, std::less {}, &PackRegion::Begin);
    if (It == Regions.begin()) {
      return std::nullopt;
    }
    --It;
    if (Offset >= It->End) {
      return std::nullopt;
    }
    return It->NewBegin + (Offset - It->Begin);
  };

  // Rewrite the block table into packed-image coordinates. A block whose
  // BlockBegin or HostCode did not survive packing is dropped; it is better to
  // ship one fewer cached block than an offset that indexes the wrong bytes.
  struct PackedBlock {
    uint64_t Guest;
    uint64_t HostCode;
    uint64_t BlockBegin;
    const fextl::vector<uint64_t>* CodePages;
  };
  fextl::vector<PackedBlock> PackedBlocks;
  PackedBlocks.reserve(BlockList.size());
  for (auto [Guest, Host] : BlockList) {
    if (Host->BlockBegin < BufferBase || Host->HostCode < BufferBase) {
      continue;
    }
    if (std::ranges::binary_search(UncacheableBlockBegins, Host->BlockBegin - BufferBase)) {
      // Thunk-carrying block, see above. Remap would reject it anyway (its
      // extent was never emitted); rejecting it by name keeps that an explicit
      // decision rather than a consequence of region adjacency.
      continue;
    }
    auto NewBlockBegin = Remap(Host->BlockBegin - BufferBase);
    auto NewHostCode = Remap(Host->HostCode - BufferBase);
    if (!NewBlockBegin || !NewHostCode) {
      continue;
    }
    PackedBlocks.push_back({
      .Guest = Guest,
      .HostCode = *NewHostCode,
      .BlockBegin = *NewBlockBegin,
      .CodePages = &Host->CodePages,
    });
  }
  if (PackedBlocks.empty()) {
    return false;
  }

  // Copy (never take) the context-wide relocation sink, keep only the sites
  // that landed inside the packed regions, and rebase those against the file
  // being written.
  //
  // The filter is load-bearing in both directions: it drops relocations
  // belonging to other files (which used to be written out and then applied
  // with *this* file's base) and it guarantees every surviving Header.Offset
  // addresses bytes this file actually ships.
  fextl::vector<FEXCore::CPU::Relocation> Relocations;
  {
    // Width of the patch window each relocation type rewrites; the whole window
    // has to be inside one region or the patch would run off the end of the
    // copied block. Mirrors the widths ApplyCodeRelocations writes.
    auto RelocWidth = [](FEXCore::CPU::RelocationTypes Type) -> uint64_t {
      switch (Type) {
      case FEXCore::CPU::RelocationTypes::RELOC_NAMED_SYMBOL_LITERAL:
      case FEXCore::CPU::RelocationTypes::RELOC_GUEST_RIP_LITERAL: return sizeof(uint64_t);
      default:
#ifdef ARCHITECTURE_ppc64le
        return PPC64Emitter::Emitter::LoadConstantFixedBytes;
#else
        // Arm64Emitter::LoadConstant with DOPAD emits a fixed 4-instruction move.
        return 4 * sizeof(uint32_t);
#endif
      }
    };

    std::lock_guard lk {RelocationSinkMutex};
    Relocations.reserve(RelocationSink.size());
    uint64_t DroppedByType[4] {};
    for (const auto& Reloc : RelocationSink) {
      const uint64_t Width = RelocWidth(Reloc.Header.Type);
      auto NewOffset = Remap(Reloc.Header.Offset);
      auto NewLast = Remap(Reloc.Header.Offset + Width - 1);
      if (!NewOffset || !NewLast || *NewLast - *NewOffset != Width - 1) {
        ++DroppedByType[std::min<uint32_t>(ToUnderlying(Reloc.Header.Type), 3)];
        continue;
      }
      auto Copy = Reloc;
      Copy.Header.Offset = *NewOffset;
      switch (Copy.Header.Type) {
      case FEXCore::CPU::RelocationTypes::RELOC_GUEST_RIP_MOVE:
      case FEXCore::CPU::RelocationTypes::RELOC_GUEST_RIP_LITERAL: Copy.GuestRIP.GuestRIP -= SourceBinary.FileStartVA; break;
      default: break;
      }
      Relocations.push_back(Copy);
    }
    LogMan::Msg::DFmt("Cache save {}: {} blocks ({} skipped for thunks), {} regions, {:#x} bytes; {} of {} relocs kept "
                      "(dropped symlit={} thunk={} riplit={} ripmove={})",
                      SourceBinary.FileInfo.Filename, PackedBlocks.size(), UncacheableBlockBegins.size(), Regions.size(), CodeCopy.size(),
                      Relocations.size(), RelocationSink.size(), DroppedByType[0], DroppedByType[1], DroppedByType[2], DroppedByType[3]);
  }

  // Write file header
  CodeCacheHeader header {};
  static_assert(GIT_HASH.size() == sizeof(header.FEXVersion));
  std::ranges::copy(GIT_HASH, header.FEXVersion);
  header.NumBlocks = PackedBlocks.size();
  header.NumCodePages = CodePages.size();
  header.CodeBufferSize = CodeCopy.size();
  header.NumRelocations = Relocations.size();
  header.SerializedBaseAddress = SerializedBaseAddress;
  if (!WriteAll(fd, &header, sizeof(header))) {
    return false;
  }

  // Dump guest<->host block mappings
  for (const auto& Block : PackedBlocks) {
    static_assert(sizeof((*Block.CodePages)[0]) == 8, "Breaking change in code cache data layout");

    uint64_t Guest = Block.Guest - SourceBinary.FileStartVA;
    uint64_t HostCode = Block.HostCode;
    // S3: write BlockBegin (packed-image relative in v3) alongside HostCode.
    uint64_t BlockBegin = Block.BlockBegin;
    uint64_t NumCodePages = Block.CodePages->size();
    if (!WriteAll(fd, &Guest, sizeof(Guest)) || !WriteAll(fd, &HostCode, sizeof(HostCode)) ||
        !WriteAll(fd, &BlockBegin, sizeof(BlockBegin)) || !WriteAll(fd, &NumCodePages, sizeof(NumCodePages))) {
      return false;
    }
    LOGMAN_THROW_A_FMT(std::ranges::is_sorted(*Block.CodePages), "Code pages aren't sorted");
    for (auto CodePage : *Block.CodePages) {
      CodePage -= SourceBinary.FileStartVA;
      if (!WriteAll(fd, &CodePage, sizeof(CodePage))) {
        return false;
      }
    }
  }

  // Dump relocations
  static_assert(sizeof(Relocations[0]) == 48, "Breaking change in code cache data layout");
  if (!Relocations.empty() && !WriteAll(fd, Relocations.data(), Relocations.size() * sizeof(Relocations[0]))) {
    return false;
  }

  // Pad to the next 4K boundary in the file before the code buffer. Historical:
  // the pad exists so the code buffer COULD be mmap'ed straight out of the file,
  // but LoadData memcpy's it into the live code buffer instead, so this is only
  // a cursor alignment that the loader mirrors. GUEST (a fixed 4096)
  // deliberately: it is an ON-DISK FORMAT quantity and must not vary with the
  // host page size. It needs no widening for a 64K host for the same reason;
  // the host page size is part of the cache identity hash instead (see
  // CodeCacheConfigId above), which keeps the two kernels' caches apart.
  char Zero[64] {};
  auto Off = lseek(fd, 0, SEEK_CUR);
  if (Off < 0) {
    return false;
  }
  while (Off != AlignUp(Off, Utils::FEX_GUEST_PAGE_SIZE)) {
    auto BytesToWrite = std::min(AlignUp(Off, Utils::FEX_GUEST_PAGE_SIZE) - Off, sizeof(Zero));
    if (!WriteAll(fd, Zero, BytesToWrite)) {
      return false;
    }
    Off += BytesToWrite;
  }

  // Dump the host code (relocated for position-independent serialization)
  std::span<std::byte> CodeBufferData {CodeCopy};
  if (!ApplyCodeRelocations(SerializedBaseAddress, CodeBufferData, Relocations, true)) {
    LogMan::Msg::EFmt("Refusing to write code cache for {}: failed to apply storage relocations", SourceBinary.FileInfo.Filename);
    return false;
  }
  if (!WriteAll(fd, CodeBufferData.data(), CodeBufferData.size())) {
    return false;
  }

  // Dump code pages
  for (const auto* Entry : CodePages) {
    const auto& [PageIndex, Entrypoints] = *Entry;
    uint64_t PageAddr = (PageIndex << 12) - SourceBinary.FileStartVA;
    uint64_t NumEntrypoints = Entrypoints.size();
    if (!WriteAll(fd, &PageAddr, sizeof(PageAddr)) || !WriteAll(fd, &NumEntrypoints, sizeof(NumEntrypoints))) {
      return false;
    }
    for (uint64_t Entrypoint : Entrypoints) {
      Entrypoint -= SourceBinary.FileStartVA;
      if (!WriteAll(fd, &Entrypoint, sizeof(Entrypoint))) {
        return false;
      }
    }
  }

  return true;
}

bool CodeCache::LoadData(Core::InternalThreadState* Thread, std::byte* MappedCacheFile, size_t MappedCacheFileSize,
                         const ExecutableFileSectionInfo& BinarySection) {
  if (!EnableCodeCaching) {
    return true;
  }

  namespace ranges = std::ranges;

  // F2: every offset and count consumed below comes straight out of a file FEX
  // does not control, and several of them turn into executable jump targets or
  // allocation sizes. MappedCacheFileSize is the length of the mapping the
  // caller handed us, and it is the only thing that bounds the reads; without
  // it a header that overstates its own contents walks off the end of the
  // mapping.
  const std::byte* const FileBegin = MappedCacheFile;
  const uint64_t FileSize = MappedCacheFileSize;

  // Bytes between the read cursor and the end of the mapping. Every read below
  // is checked against this before it happens, so the cursor always stays
  // within [FileBegin, FileBegin + FileSize] and this subtraction never wraps.
  auto Remaining = [&]() -> uint64_t {
    return FileSize - static_cast<uint64_t>(MappedCacheFile - FileBegin);
  };

  // Counts are file-controlled uint64_t/uint32_t values, so every bound below is
  // written as `Count > Remaining() / ElementSize` or `Bytes > Remaining()`,
  // never `Offset + Size > Limit`: a bounds check that itself wraps is worse
  // than none.
  auto RejectTruncated = [&](std::string_view What, uint64_t Needed) {
    LogMan::Msg::EFmt("Rejecting code cache for {}: {} needs {:#x} bytes but only {:#x} of the {:#x} byte file are left",
                      BinarySection.FileInfo.Filename, What, Needed, Remaining(), FileSize);
    return false;
  };

  // Read file header. Bound it before a single field is touched.
  if (FileSize < sizeof(CodeCacheHeader)) {
    LogMan::Msg::EFmt("Rejecting code cache for {}: file is {:#x} bytes, too small to hold the {:#x} byte header",
                      BinarySection.FileInfo.Filename, FileSize, sizeof(CodeCacheHeader));
    return false;
  }
  CodeCacheHeader header {};
  ::memcpy(&header, MappedCacheFile, sizeof(header));
  MappedCacheFile += sizeof(header);

  LogMan::Msg::IFmt("Cache load: {:5} blocks; base={:#14x}; off={:#9x}-{:#09x}; {:016x} {}", header.NumBlocks, BinarySection.FileStartVA,
                    BinarySection.BeginVA - BinarySection.FileStartVA, BinarySection.EndVA - BinarySection.FileStartVA,
                    BinarySection.FileInfo.FileId, BinarySection.FileInfo.Filename);

  if (!ranges::equal(header.Magic, header.ExpectedMagic)) {
    LogMan::Msg::EFmt("Invalid cache file header");
    return false;
  }

  if (header.FormatVersion != CodeCacheHeader {}.FormatVersion) {
    LogMan::Msg::IFmt("Cache format version {} does not match expected {}, skipping", header.FormatVersion,
                      CodeCacheHeader {}.FormatVersion);
    return false;
  }

  if (!ranges::equal(header.FEXVersion, GIT_HASH)) {
    LogMan::Msg::IFmt("Cache generated from old FEX version {:02x}, current is {:02x}; skipping", fmt::join(header.FEXVersion, ""),
                      fmt::join(GIT_HASH, ""));
    return false;
  }

  // T8: SerializedBaseAddress was written by SaveData and never read here.
  // LoadData's relocation pass rebases the code buffer from 0 to the current
  // BinarySection.FileStartVA, so it is only correct if the data on disk really
  // was serialized against base 0. That happens to hold — the only producer
  // passes 0 — but nothing checked it, so a producer that ever passed a real
  // base would have silently produced code relocated against the wrong one.
  //
  // Kept rather than deleted: removing it is an on-disk layout change and would
  // cost a FormatVersion bump (invalidating every existing cache) to delete a
  // field that will be needed the moment relocations stop being re-emitted on
  // both sides. Validating it costs one compare and makes the current
  // "always 0" assumption explicit instead of implicit.
  if (header.SerializedBaseAddress != 0) {
    LogMan::Msg::EFmt("Cache for {} was serialized against base {:#x}, but only base 0 is supported; skipping",
                      BinarySection.FileInfo.Filename, header.SerializedBaseAddress);
    return false;
  }

  if (header.NumBlocks == 0) {
    // Valid caches are never empty
    LogMan::Msg::IFmt("Code cache empty, aborting");
    return false;
  }

  // Each block entry occupies at least four 8-byte fields in the file and each
  // code page entry at least two, so the counts can be bounded against the file
  // before either is used as an allocation size. The block table, the code page
  // table and the relocation array are disjoint regions that all follow the
  // header, so bounding each against the whole remainder is conservative but
  // sound. Without this, a 32-bit count out of a corrupt header turns into a
  // multi-gigabyte resize before a single element has been read.
  constexpr uint64_t MinBlockEntrySize = 4 * sizeof(uint64_t);
  constexpr uint64_t MinCodePageEntrySize = 2 * sizeof(uint64_t);
  if (header.NumBlocks > Remaining() / MinBlockEntrySize) {
    return RejectTruncated("the block table", header.NumBlocks * MinBlockEntrySize);
  }
  if (header.NumCodePages > Remaining() / MinCodePageEntrySize) {
    return RejectTruncated("the code page table", header.NumCodePages * MinCodePageEntrySize);
  }
  if (header.NumRelocations > Remaining() / sizeof(FEXCore::CPU::Relocation)) {
    return RejectTruncated("the relocation array", header.NumRelocations * sizeof(FEXCore::CPU::Relocation));
  }

  // Read guest<->host block mappings
  using BlockListEntry = decltype(GuestToHostMap::BlockList)::value_type;
  fextl::vector<BlockListEntry> BlockList(header.NumBlocks);
  {
    for (auto& BlockPtr : BlockList) {
      // Fixed part of one entry: guest address, HostCode, BlockBegin, NumGuestPages.
      if (Remaining() < MinBlockEntrySize) {
        return RejectTruncated("a block table entry", MinBlockEntrySize);
      }

      ::memcpy(&BlockPtr.first, MappedCacheFile, sizeof(BlockPtr.first));
      MappedCacheFile += sizeof(BlockPtr.first);
      ::memcpy(&BlockPtr.second.HostCode, MappedCacheFile, sizeof(BlockPtr.second.HostCode));
      MappedCacheFile += sizeof(BlockPtr.second.HostCode);
      // S3: BlockBegin follows HostCode in format v2. Still buffer-relative
      // at this point; converted to an absolute pointer alongside HostCode
      // in the register-blocks-to-LookupCache loop below.
      ::memcpy(&BlockPtr.second.BlockBegin, MappedCacheFile, sizeof(BlockPtr.second.BlockBegin));
      MappedCacheFile += sizeof(BlockPtr.second.BlockBegin);
      uint64_t NumGuestPages;
      ::memcpy(&NumGuestPages, MappedCacheFile, sizeof(NumGuestPages));
      MappedCacheFile += sizeof(NumGuestPages);

      // F2: none of the three values above has been validated, and all three are
      // about to be trusted — HostCode and BlockBegin become absolute host
      // pointers that the LookupCache hands to the dispatcher as jump targets,
      // and NumGuestPages drives the resize plus memcpy immediately below.
      //
      // Comparisons are written as `X >= Limit` / `X > Limit - sizeof(...)`
      // rather than `X + sizeof(...) > Limit`: these are file-controlled
      // uint64_t values, so a bounds check that itself wraps is worse than none.
      //
      // NumGuestPages is bounded twice, and the two bounds are independent.
      // header.NumCodePages is the count of distinct guest code pages in the
      // whole cache and is therefore an upper bound on any one block's page list
      // (a block's pages are always registered into that same global set at
      // compile time) — an internal-consistency check that catches a header
      // which is self-contradictory but not truncated. Remaining() is the real
      // file-length bound and is what stops the memcpy below reading past the
      // end of the mapping.
      if (BlockPtr.second.HostCode >= header.CodeBufferSize || BlockPtr.second.BlockBegin >= header.CodeBufferSize) {
        LogMan::Msg::EFmt("Rejecting code cache for {}: block {:#x} has HostCode {:#x} / BlockBegin {:#x} outside the {:#x} byte code buffer",
                          BinarySection.FileInfo.Filename, BlockPtr.first, BlockPtr.second.HostCode, BlockPtr.second.BlockBegin,
                          header.CodeBufferSize);
        return false;
      }

      if (NumGuestPages > header.NumCodePages) {
        LogMan::Msg::EFmt("Rejecting code cache for {}: block {:#x} claims {} guest code pages, more than the {} the whole cache holds",
                          BinarySection.FileInfo.Filename, BlockPtr.first, NumGuestPages, header.NumCodePages);
        return false;
      }

      using CodePageEntry = decltype(BlockPtr.second.CodePages)::value_type;
      if (NumGuestPages > Remaining() / sizeof(CodePageEntry)) {
        return RejectTruncated("a block's guest code page list", NumGuestPages * sizeof(CodePageEntry));
      }

      BlockPtr.second.CodePages.resize(NumGuestPages);
      ::memcpy(BlockPtr.second.CodePages.data(), MappedCacheFile, std::span {BlockPtr.second.CodePages}.size_bytes());
      MappedCacheFile += std::span {BlockPtr.second.CodePages}.size_bytes();
    }

    // Constrain BlockList to the given ExecutableFileSectionInfo.
    //
    // The lower_bound/upper_bound pair below only selects the right subset if
    // the table is sorted by guest address. SaveData sorts it, so a cache this
    // build wrote always is — but this used to be LOGMAN_THROW_A_FMT, which
    // compiles to `(void)(pred)` in Release, so in a release build the ordering
    // was simply assumed of a file nothing had validated. An unsorted table is
    // not memory-unsafe (both bounds stay inside the vector), it silently loads
    // an arbitrary wrong subset of blocks, which is the harder failure to
    // notice. Same class as every other unvalidated field here: reject it.
    if (!ranges::is_sorted(BlockList, std::less {}, &BlockListEntry::first)) {
      LogMan::Msg::EFmt("Rejecting code cache for {}: block table is not sorted by guest address", BinarySection.FileInfo.Filename);
      return false;
    }
    auto begin = ranges::lower_bound(BlockList, BinarySection.BeginVA - BinarySection.FileStartVA, std::less {}, &BlockListEntry::first);
    auto end =
      ranges::upper_bound(begin, BlockList.end(), BinarySection.EndVA - BinarySection.FileStartVA - 1, std::less {}, &BlockListEntry::first);
    if (begin == end) {
      // Not an error since there is just no data to load
      LogMan::Msg::IFmt("No blocks cached in this range, aborting");
      return true;
    }
    BlockList.erase(end, BlockList.end());
    BlockList.erase(BlockList.begin(), begin);
  }

  // Read relocations. The up-front bound above was taken against the whole
  // post-header remainder; re-check against what the block table actually left.
  if (header.NumRelocations > Remaining() / sizeof(FEXCore::CPU::Relocation)) {
    return RejectTruncated("the relocation array", header.NumRelocations * sizeof(FEXCore::CPU::Relocation));
  }
  fextl::vector<FEXCore::CPU::Relocation> Relocations(header.NumRelocations, FEXCore::CPU::Relocation::Default());
  ::memcpy(Relocations.data(), MappedCacheFile, Relocations.size() * sizeof(Relocations[0]));
  MappedCacheFile += Relocations.size() * sizeof(Relocations[0]);

  // Pad to the next 4K boundary in the file, which is where the CodeBuffer data starts.
  // SaveData pads the file offset, and the caller maps the file from offset 0 at a
  // host-page-aligned address (a multiple of 4K on every host), so aligning the
  // cursor is the same thing as aligning the file offset. The padding itself has to be inside the file: a cache
  // truncated in the middle of that pad would otherwise put the cursor past the
  // end of the mapping before the code buffer read even gets a chance to check.
  // GUEST: must match the on-disk pad written by SaveData above, which is a fixed 4096.
  const uint64_t PageAlignPadding =
    AlignUp(reinterpret_cast<uintptr_t>(MappedCacheFile), Utils::FEX_GUEST_PAGE_SIZE) - reinterpret_cast<uintptr_t>(MappedCacheFile);
  if (PageAlignPadding > Remaining()) {
    return RejectTruncated("the page alignment padding before the code buffer", PageAlignPadding);
  }
  MappedCacheFile += PageAlignPadding;

  // The code buffer is memcpy'd out of the file wholesale further below, after
  // the destination has been sized. Bound it here, before anything is allocated
  // or any context state is touched, so a rejection at this point is free.
  if (header.CodeBufferSize > Remaining()) {
    return RejectTruncated("the code buffer", header.CodeBufferSize);
  }

  // Prepare CodeBuffer: Page aligned and big enough to hold all cached data
  auto Lock = std::unique_lock {CTX.CodeBufferWriteMutex};
  if (Thread) {
    if (auto Prev = Thread->CPUBackend->CheckCodeBufferUpdate()) {
      Allocator::VirtualDontNeed(Thread->CallRetStackBase, FEXCore::Core::InternalThreadState::CALLRET_STACK_SIZE);
      auto lk = Thread->LookupCache->AcquireWriteLock();
      Thread->LookupCache->ChangeGuestToHostMapping(*Prev, *CTX.GetLatest()->LookupCache, lk);
    }
  }

  auto CodeBuffer = CTX.GetLatest();
  // HOST: the code buffer comes from VirtualAlloc, so its base is host-page aligned.
  LOGMAN_THROW_A_FMT(reinterpret_cast<uintptr_t>(CodeBuffer->Ptr) % FEXCore::HostPage::Size() == 0,
                     "Expected CodeBuffer base to be host-page-aligned");
  // GUEST (fixed 4096): keeps the destination congruent with the 4K on-disk pad above.
  // Only congruence, not a host-page requirement: the bytes are memcpy'd below.
  const auto Delta = AlignUp(CTX.LatestOffset, Utils::FEX_GUEST_PAGE_SIZE) - CTX.LatestOffset;
  CTX.LatestOffset += Delta;

  while (CTX.LatestOffset + header.CodeBufferSize > CodeBuffer->UsableSize()) {
    if (!Thread) {
      ERROR_AND_DIE_FMT("Cannot extend codebuffer without thread!");
    }

    const size_t PrevUsableSize = CodeBuffer->UsableSize();
    CTX.ClearCodeCache(Thread);
    CodeBuffer = CTX.GetLatest();
    LogMan::Msg::IFmt("Increased code buffer size to {} MiB for cache load", CodeBuffer->AllocatedSize / 1024 / 1024);

    // F1: StartLargerCodeBuffer grows geometrically but saturates at
    // MAX_CODE_SIZE, so once the buffer stops growing this condition can never
    // become false: the loop would spin forever, mapping and unmapping a
    // 128 MiB region on every iteration. header.CodeBufferSize is read straight
    // out of the file and is not otherwise validated, so a corrupt or hostile
    // header reaches this. A cache this build generated cannot (the generator
    // is itself bounded by the same UsableSize), so this is hardening, not a
    // live hang. Same shape as the PPC64 JIT's rotation guard in
    // JIT/PPC64LE/JIT.cpp.
    if (CodeBuffer->UsableSize() <= PrevUsableSize) {
      ERROR_AND_DIE_FMT("Code cache for {} declares a {} byte code buffer, but the maximum code buffer only has {} usable bytes. "
                        "Refusing to spin re-allocating it.",
                        BinarySection.FileInfo.Filename, header.CodeBufferSize, CodeBuffer->UsableSize());
    }
  }

  // Read CodeBuffer data from file. Make sure the destination is page-aligned.
  // TODO: Only load the data needed for the selected section
  auto CodeBufferRange =
    std::as_writable_bytes(std::span {CodeBuffer->Ptr, CodeBuffer->UsableSize()}).subspan(CTX.LatestOffset, header.CodeBufferSize);
  ::memcpy(CodeBufferRange.data(), MappedCacheFile, header.CodeBufferSize);
  MappedCacheFile += header.CodeBufferSize;
  CTX.LatestOffset += header.CodeBufferSize;

  // Walk the trailing code page table without consuming it, purely to bound it
  // against the file. The loop that actually reads it runs with the LookupCache
  // write lock held and after blocks have already been registered, so bailing
  // out of it halfway would leave the lookup cache holding part of a cache file
  // we just rejected. Checking it here means that loop can only ever be entered
  // when every read it is about to make is known to be in bounds.
  {
    const std::byte* Cursor = MappedCacheFile;
    for (uint32_t i = 0; i < header.NumCodePages; ++i) {
      const uint64_t Left = FileSize - static_cast<uint64_t>(Cursor - FileBegin);
      if (Left < MinCodePageEntrySize) {
        LogMan::Msg::EFmt("Rejecting code cache for {}: code page entry {} of {} runs past the end of the {:#x} byte file",
                          BinarySection.FileInfo.Filename, i, header.NumCodePages, FileSize);
        CTX.LatestOffset -= header.CodeBufferSize;
        return false;
      }

      // FEX_SMCGRANULEMIXED (64K hosts): cached blocks carry no per-instruction
      // validation guards and the load's MarkGuestExecutableRange would not
      // arm a demoted granule, so a section touching one cannot be loaded
      // soundly. Rare by construction (the granule must have been demoted
      // while this image was mapped but before its cache loaded); the cost is
      // a recompile of the section, which then guards where it must.
      uint64_t CodePage;
      ::memcpy(&CodePage, Cursor, sizeof(CodePage));
      if (CTX.SyscallHandler && CTX.SyscallHandler->GuestCodePageValidateOnly(CodePage + BinarySection.FileStartVA)) {
        LogMan::Msg::IFmt("Rejecting code cache for {}: guest page {:#x} lies in a demoted mixed code/data granule (FEX_SMCGRANULEMIXED) "
                          "and cached blocks carry no validation guards",
                          BinarySection.FileInfo.Filename, CodePage + BinarySection.FileStartVA);
        CTX.LatestOffset -= header.CodeBufferSize;
        return false;
      }

      uint64_t NumEntrypoints;
      ::memcpy(&NumEntrypoints, Cursor + sizeof(uint64_t), sizeof(NumEntrypoints));
      Cursor += MinCodePageEntrySize;

      if (NumEntrypoints > (FileSize - static_cast<uint64_t>(Cursor - FileBegin)) / sizeof(uint64_t)) {
        LogMan::Msg::EFmt("Rejecting code cache for {}: code page entry {} of {} claims {} entrypoints, more than the {:#x} byte file holds",
                          BinarySection.FileInfo.Filename, i, header.NumCodePages, NumEntrypoints, FileSize);
        CTX.LatestOffset -= header.CodeBufferSize;
        return false;
      }
      Cursor += NumEntrypoints * sizeof(uint64_t);
    }
  }

  // Apply FEX relocations. B2 (S3-REVISED): must check the return value with a
  // real branch, not LOGMAN_THROW_A_FMT — the latter expands to `(void)(pred)`
  // in Release, so a mid-loop failure (e.g. a thunk symbol Lookup returns ~0ULL
  // at ApplyCodeRelocations :671) would silently skip every later relocation and
  // fall through to the block-registration loop below, which then marks a
  // partially-patched buffer executable. SaveData at :315-318 handles the same
  // call correctly; mirror its shape.
  if (!ApplyCodeRelocations(BinarySection.FileStartVA, CodeBufferRange, Relocations, false)) {
    LogMan::Msg::EFmt("Failed to apply code cache relocations for {} — rejecting cache", BinarySection.FileInfo.Filename);
    // B1: give the bytes back. CTX.LatestOffset was advanced by
    // header.CodeBufferSize just above, and nothing consumes the region we are
    // now abandoning, so leaving the offset advanced permanently burns that much
    // of the code buffer on every rejected cache.
    CTX.LatestOffset -= header.CodeBufferSize;
    return false;
  }

  // Publish the freshly written instructions to the fetch stream. The bytes
  // above arrived through a memcpy plus in-place relocation patching, i.e. as
  // *data* stores, and the region is about to be branched into. POWER8 has
  // split, non-coherent I/D caches, so without a dcbst/sync/icbi/isync pass the
  // dispatcher can fetch whatever the I-cache last held for those lines — the
  // exact hazard the JIT's own Finalise (JIT/PPC64LE/JIT.cpp) flushes for after
  // every compile. ARM64 needs the equivalent maintenance for the same reason.
  // (Was __builtin___clear_cache, which emits no cache maintenance at all on
  // ppc64le — see FEXCore/Utils/ArchHelpers/PPC64CacheFlush.h.)
  FEXCore::ArchHelpers::PPC64::FlushICacheRange(CodeBufferRange.data(), CodeBufferRange.size_bytes());

  // B1: structural check of the guest -> host block mapping, before anything is
  // registered as an executable entry point. Deliberately NOT gated on
  // EnableCodeCacheValidation: this is a correctness gate on data that is about
  // to be jumped into, not a debugging aid, so it runs on every load.
  //
  // For each entry, walk BlockBegin -> JITCodeHeader::OffsetToBlockTail ->
  // JITCodeTail and require that the guest address the entry claims lies inside
  // the guest range the tail records, and that the entry's host code lies inside
  // the host block the tail sizes.
  //
  // This is a RANGE test, not an equality test: one BlockBegin and one tail
  // serve every entry point of a multiblock compile, while Tail->RIP names only
  // the primary entry.
  //
  // Portability: ARM64 has emitted the tail-RIP relocation since this cache
  // format existed, so the check is immediately valid there. The ppc64le
  // relocation work was catch-up, not a portability gate — this is not a
  // ppc64le-specific check.
  {
    const uint64_t BufSize = CodeBufferRange.size_bytes();
    constexpr uint64_t HeaderSize = sizeof(CPU::CPUBackend::JITCodeHeader);
    constexpr uint64_t TailSize = sizeof(CPU::CPUBackend::JITCodeTail);
    bool Rejected = false;

    // Every bounds test below is written as `X > Limit - sizeof(...)` rather
    // than `X + sizeof(...) > Limit`. These are file-controlled uint64_t values
    // and this check is precisely the mitigation for that, so it must not itself
    // be wrappable.
    for (const auto& [Guest, Host] : BlockList) {
      if (BufSize < HeaderSize || Host.BlockBegin > BufSize - HeaderSize) {
        LogMan::Msg::EFmt("Rejecting code cache for {}: block {:#x} has out-of-range BlockBegin {:#x} (code buffer is {:#x} bytes)",
                          BinarySection.FileInfo.Filename, Guest, Host.BlockBegin, BufSize);
        Rejected = true;
        break;
      }

      const auto* Header = reinterpret_cast<const CPU::CPUBackend::JITCodeHeader*>(CodeBufferRange.data() + Host.BlockBegin);
      // BlockBegin is bounded by BufSize (<= 4 GiB, CodeBufferSize is uint32_t)
      // and OffsetToBlockTail is uint32_t, so this sum cannot wrap.
      const uint64_t TailOffset = Host.BlockBegin + Header->OffsetToBlockTail;
      if (BufSize < TailSize || TailOffset > BufSize - TailSize) {
        LogMan::Msg::EFmt("Rejecting code cache for {}: block {:#x} at {:#x} has out-of-range tail offset {:#x} (code buffer is {:#x} bytes)",
                          BinarySection.FileInfo.Filename, Guest, Host.BlockBegin, TailOffset, BufSize);
        Rejected = true;
        break;
      }

      const auto* Tail = reinterpret_cast<const CPU::CPUBackend::JITCodeTail*>(CodeBufferRange.data() + TailOffset);

      // MANDATORY skip, not a rejection. A block whose *entry* instruction fails
      // to decode gets InstSize = 0, hence DecodedMax == DecodedMin, hence
      // GuestSize == 0. It survives block erasure because it is the entry block,
      // and it is still cacheable because the cacheability filter only looks for
      // bad relocations. Its own guest address can never satisfy
      // `RIP <= addr < RIP + 0`, so range-checking it would reject the entire
      // file — on the main load path, on ARM64 as well. It is reachable in
      // practice because the offline compiler re-maps the ELF statically, so an
      // address that decoded at runtime can fail to decode offline.
      if (Tail->GuestSize == 0) {
        continue;
      }

      const uint64_t GuestAbs = Guest + BinarySection.FileStartVA;
      if (GuestAbs < Tail->RIP || GuestAbs - Tail->RIP >= Tail->GuestSize) {
        LogMan::Msg::EFmt("Rejecting code cache for {}: block entry {:#x} is outside the guest range [{:#x}, {:#x}) recorded by the block it "
                          "maps to",
                          BinarySection.FileInfo.Filename, GuestAbs, Tail->RIP, Tail->RIP + Tail->GuestSize);
        Rejected = true;
        break;
      }

      if (Host.HostCode < Host.BlockBegin || Host.HostCode - Host.BlockBegin >= Tail->Size) {
        LogMan::Msg::EFmt("Rejecting code cache for {}: block entry {:#x} has host code {:#x} outside its block [{:#x}, {:#x})",
                          BinarySection.FileInfo.Filename, GuestAbs, Host.HostCode, Host.BlockBegin, Host.BlockBegin + Tail->Size);
        Rejected = true;
        break;
      }
    }

    if (Rejected) {
      // See the rewind above: the file has already been memcpy'd into the code
      // buffer and CTX.LatestOffset advanced past it. Nothing else will use that
      // region, so hand it back rather than leaking it on every rejection.
      CTX.LatestOffset -= header.CodeBufferSize;
      return false;
    }
  }

  // Audit P1: register the loaded blocks in the code buffer's host-PC -> block
  // index. Blocks that arrive this way never pass through CompileCode, so
  // nothing called CodeBuffer::AppendBlock for them, and without this a signal
  // taken inside cache-loaded code would resolve to no block at all (a stale
  // Frame->State.rip in the reconstructed frame).
  //
  // The packed image is a contiguous chain of header/tail-delimited blocks:
  // SaveData concatenates merged block extents 16-byte aligned (kBlockAlignment)
  // and every block's Tail->Size is already a multiple of 16, so the alignment
  // padding between regions is always zero-width and the walk never hits a gap.
  //
  // Placed here, after the last rejection point: an index entry for a region
  // that is then handed back would be a stale offset that the next compile
  // reuses, and AppendBlock's monotonicity check would abort on it.
  //
  // The image sits at the (page-aligned) offset the memcpy targeted, which is
  // above every block already indexed, so this appends rather than resets.
  // Called with CTX.CodeBufferWriteMutex held (taken at the top of this
  // function), which is AppendBlock's single-writer requirement.
  CodeBuffer->RebuildBlockIndexByWalk(header.CodeBufferSize,
                                      static_cast<size_t>(reinterpret_cast<uintptr_t>(CodeBufferRange.data()) -
                                                          reinterpret_cast<uintptr_t>(CodeBuffer->Ptr)));

  {
    auto& LookupCache = *CodeBuffer->LookupCache;
    auto WriteLock = LookupCache.AcquireWriteLock();

    // Register blocks to LookupCache
    for (auto& [Guest, Host] : BlockList) {
      for (auto& CodePage : Host.CodePages) {
        CodePage += BinarySection.FileStartVA;
      }
      auto HostCode = reinterpret_cast<void*>(Host.HostCode + reinterpret_cast<uintptr_t>(CodeBufferRange.data()));
      // Convert BlockBegin to absolute alongside HostCode (S3).
      auto BlockBeginAbs = Host.BlockBegin + reinterpret_cast<uintptr_t>(CodeBufferRange.data());
      LookupCache.AddBlockMapping(Guest + BinarySection.FileStartVA, BlockBeginAbs, std::move(Host.CodePages), HostCode, WriteLock);
    }

    // Register loaded code ranges
    fextl::vector<uint64_t> Entrypoints;
    for (uint32_t i = 0; i < header.NumCodePages; ++i) {
      uint64_t CodePage;
      memcpy(&CodePage, MappedCacheFile, sizeof(CodePage));
      CodePage += BinarySection.FileStartVA;
      MappedCacheFile += sizeof(CodePage);

      uint64_t NumEntrypoints;
      memcpy(&NumEntrypoints, MappedCacheFile, sizeof(NumEntrypoints));
      MappedCacheFile += sizeof(NumEntrypoints);

      Entrypoints.resize(NumEntrypoints);
      memcpy(Entrypoints.data(), MappedCacheFile, NumEntrypoints * sizeof(Entrypoints[0]));
      MappedCacheFile += NumEntrypoints * sizeof(Entrypoints[0]);
      for (auto& Entrypoint : Entrypoints) {
        Entrypoint += BinarySection.FileStartVA;
      }

      // SMC Idea 3: no decoded guest extent survives serialization, so the
      // default (0, 0) extent is passed and the granule bitmap marks the whole
      // page as code. Conservative in the safe direction -- cache-loaded pages
      // simply never take the store-emulation fast path, exactly as they do
      // today.
      if (LookupCache.AddBlockExecutableRange(Entrypoints, CodePage, FEXCore::Utils::FEX_GUEST_PAGE_SIZE, WriteLock)) {
        CTX.SyscallHandler->MarkGuestExecutableRange(Thread, CodePage, FEXCore::Utils::FEX_GUEST_PAGE_SIZE);
      }
    }
  }

  if (EnableCodeCacheValidation) {
    // S3.6: hand Validate BlockBegin (buffer-relative) alongside the entry
    // offset, so its subspan lands at the start of the JITCodeHeader on every
    // arch. On ppc64le the entry point is ~200-270 bytes past BlockBegin
    // (FillStaticRegs + EmitEntryPoint sits between them), so the old
    // `HostBlocks.begin() - sizeof(JITCodeHeader)` arithmetic landed
    // mid-prologue and the byte-compare failed at offset 0x0 comparing
    // unrelated instructions. BlockBegin identifies the header directly.
    //
    // The whole mapping (not just the two key sets it used to get) is passed so
    // Validate can check the block table itself, not only the code it indexes.
    fextl::map<uint64_t, CachedBlockLocation> CachedBlocks;
    for (auto& [Guest, Host] : BlockList) {
      CachedBlocks.emplace(Guest + BinarySection.FileStartVA, CachedBlockLocation {.BlockBegin = Host.BlockBegin, .HostCode = Host.HostCode});
    }

    Validate(BinarySection, CachedBlocks, CodeBufferRange);
  }

  return true;
}

void CodeCache::Validate(const ExecutableFileSectionInfo& Section, const fextl::map<uint64_t, CachedBlockLocation>& CachedBlocks,
                         std::span<std::byte> CachedCode) {
  LOGMAN_THROW_A_FMT(!CachedBlocks.empty(), "Tried to validate without any host blocks");

  // Derived views of the block table, in the shapes the code below wants.
  fextl::set<uint64_t> GuestBlocks;
  fextl::set<uint64_t> BlockBegins;
  for (const auto& [Guest, Location] : CachedBlocks) {
    GuestBlocks.insert(Guest);
    BlockBegins.insert(Location.BlockBegin);
  }
  // Skip any cached data before the first block begin. BlockBegin points at
  // the JITCodeHeader on every arch (S3.6), so no per-arch arithmetic is
  // needed here — this used to be
  // `subspan(*HostBlocks.begin() - sizeof(JITCodeHeader))` which relied on
  // the ARM64 invariant that the entry point sits 4 bytes past BlockBegin.
  CachedCode = CachedCode.subspan(*BlockBegins.begin());

  if (!ValidationCTX) {
    ValidationCTX.reset(static_cast<ContextImpl*>(FEXCore::Context::Context::CreateNewContext(CTX.HostFeatures).release()));
    ValidationCTX->SetSignalDelegator(CTX.SignalDelegation);
    ValidationCTX->SetSyscallHandler(CTX.SyscallHandler);
    ValidationCTX->SetThunkHandler(CTX.ThunkHandler);
    if (!ValidationCTX->InitCore()) {
      ERROR_AND_DIE_FMT("Failed to create cache load validation context");
    }

    ValidationThread.reset(ValidationCTX->CreateThread(0, 0, nullptr));

    auto Frame = ValidationThread->CurrentFrame;
    Frame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_GDT] = &ValidationGDT[0];
    Frame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_LDT] = &ValidationGDT[0];
    Frame->State.cs_idx = 0;
    Frame->State.cs_cached = 0;

    if (ValidationCTX->Config.Is64BitMode()) {
      ValidationGDT[0].L = 1; // L = Long Mode = 64-bit
      ValidationGDT[0].D = 0; // D = Default Operand Size = Reserved
    } else {
      ValidationGDT[0].L = 0; // L = Long Mode = 32-bit
      ValidationGDT[0].D = 1; // D = Default Operand Size = 32-bit
    }
  }

  // Return the validation context to the state the next Validate call expects:
  // no reference blocks in the lookup cache and a write offset of 0. The
  // reference span below is always taken from offset 0, so leaving a non-zero
  // LatestOffset behind would make the next run compare bytes it never wrote.
  // Used by every path that abandons a validation run, and by the success path.
  auto ResetValidationState = [this]() {
    ValidationThread->LookupCache->ClearCache(ValidationThread->LookupCache->AcquireWriteLock());
    ValidationCTX->LatestOffset = 0;
  };

  // B3: both backends can rotate the code buffer in the middle of the compile
  // loop below — ppc64le pre-reserves at least 1 MiB of headroom per block
  // (JIT/PPC64LE/JIT.cpp), ARM64 does an exact-fit check before copying its
  // staged block into the shared buffer (JIT/JIT.cpp). This is not a ppc64le
  // peculiarity. Reserve the JIT's own headroom floor on top of the cached code
  // so the last block does not trip the rotation path; that only makes rotation
  // unlikely, and the post-loop check is what makes it safe.
  constexpr size_t JITBlockHeadroom = 1u << 20;

  auto NewCodeBuffer = ValidationCTX->GetLatest();
  while (CachedCode.size_bytes() + JITBlockHeadroom > NewCodeBuffer->UsableSize()) {
    const size_t PrevUsableSize = NewCodeBuffer->UsableSize();
    ValidationCTX->ClearCodeCache(ValidationThread.get());
    NewCodeBuffer = ValidationCTX->GetLatest();
    LogMan::Msg::IFmt("Increased cache validation code buffer size to {} MiB", NewCodeBuffer->AllocatedSize / 1024 / 1024);

    // F1: see the matching guard on the load path. Validation is optional, so
    // skip it rather than killing the process.
    if (NewCodeBuffer->UsableSize() <= PrevUsableSize) {
      LogMan::Msg::EFmt("Cache validation skipped for {}: {} bytes of cached code do not fit the maximum validation code buffer ({} usable "
                        "bytes)",
                        Section.FileInfo.Filename, CachedCode.size_bytes(), NewCodeBuffer->UsableSize());
      // Leave the validation context in the state the next call expects, like
      // every other abandonment path does.
      ResetValidationState();
      return;
    }
  }

  while (!GuestBlocks.empty()) {
    auto [CompiledBlocks, _, _2, _3, _4, _5, _6] = ValidationCTX->CompileCode(ValidationThread.get(), *GuestBlocks.begin(), 0 /* TODO: Set MaxInst? */);
    for (auto& Entry : CompiledBlocks.EntryPoints) {
      GuestBlocks.erase(Entry.first);
    }
  }

  // B3: if the buffer rotated during the compile, the reference bytes for every
  // block compiled before the rotation are in a buffer that has been abandoned,
  // and nothing in the new buffer can stand in for them. Report inconclusive
  // rather than comparing the cache against whatever the surviving fragment
  // happens to be. The pre-loop span capture this replaces silently compared
  // post-rotation bytes against pre-rotation cached code.
  if (ValidationCTX->GetLatest().get() != NewCodeBuffer.get()) {
    LogMan::Msg::EFmt("Cache validation INCONCLUSIVE for {}: the validation code buffer rotated during the reference compile, so the "
                      "reference bytes for the blocks compiled before the rotation are unrecoverable",
                      Section.FileInfo.Filename);
    ResetValidationState();
    return;
  }

  // C1: check the guest -> host BLOCK MAPPING TABLE, not just the code it points
  // into. Until now Validate compared bytes only, so a cache whose code was
  // byte-perfect but whose table pointed the wrong guest address at it passed,
  // and the mismatch was only ever discovered by executing it. LoadData's own
  // structural check (B1) bounds the table against the code buffer and the
  // block tails; this is the stronger statement, against a freshly compiled
  // reference.
  //
  // Compared here, before the byte compare, because a mapping divergence
  // explains a byte divergence and the reverse message reads like a codegen bug.
  //
  // NOTE on runtime-generated caches (CodeCacheScope != off): the reference
  // compile walks the cached blocks in ascending guest order, which is the order
  // FEXOfflineCompiler emitted them in but NOT the order a running guest hits
  // them. Validation therefore only makes sense against an offline-generated
  // cache; against a runtime-generated one the layout legitimately differs and
  // both this check and the byte compare below will report it.
  {
    auto& RefMap = *ValidationThread->LookupCache->Shared;
    const uint64_t RefBufferBase = reinterpret_cast<uintptr_t>(NewCodeBuffer->Ptr);
    const uint64_t CachedOrigin = *BlockBegins.begin();

    // The reference compile lays its blocks out from offset 0 of a fresh buffer;
    // the cached blocks start at CachedOrigin within the loaded region (which is
    // exactly where CachedCode was subspanned to). Normalise both to their own
    // first block so the two layouts are comparable.
    uint64_t RefOrigin = ~0ULL;
    for (const auto& [Guest, Entry] : RefMap.BlockList) {
      RefOrigin = std::min(RefOrigin, Entry.BlockBegin - RefBufferBase);
    }

    bool LayoutDiverged = false;
    for (const auto& [Guest, Location] : CachedBlocks) {
      auto RefIt = RefMap.BlockList.find(Guest);
      if (RefIt == RefMap.BlockList.end()) {
        // The compile loop above runs until every cached guest address has been
        // compiled, so an absent entry means the reference compile produced no
        // mapping for an address the cache claims to hold code for.
        ERROR_AND_DIE_FMT("Cache validation failed for {}: cached block table claims guest {:#x}, which the reference compile never mapped",
                          Section.FileInfo.Filename, Guest);
      }

      // Entry offset within its own block. Layout-order independent, so this is
      // a statement about the table alone.
      const uint64_t CachedEntryOffset = Location.HostCode - Location.BlockBegin;
      const uint64_t RefEntryOffset = RefIt->second.HostCode - RefIt->second.BlockBegin;
      if (CachedEntryOffset != RefEntryOffset) {
        ERROR_AND_DIE_FMT("Cache validation failed for {}: guest block {:#x} enters its host block at {:#x}, but a fresh compile of the same "
                          "block enters at {:#x}",
                          Section.FileInfo.Filename, Guest, CachedEntryOffset, RefEntryOffset);
      }

      // Position of the block within the buffer. Order-dependent, and the byte
      // compare below already assumes the two layouts agree — so report it here
      // (where it is diagnosable) and let the byte compare be the thing that
      // fails.
      const uint64_t CachedRel = Location.BlockBegin - CachedOrigin;
      const uint64_t RefRel = (RefIt->second.BlockBegin - RefBufferBase) - RefOrigin;
      if (CachedRel != RefRel && !LayoutDiverged) {
        LayoutDiverged = true;
        LogMan::Msg::EFmt("Cache validation for {}: block layout diverges at guest {:#x} — cached at buffer offset {:#x}, reference at {:#x}. "
                          "The byte comparison below is comparing unrelated blocks from this point on.",
                          Section.FileInfo.Filename, Guest, CachedRel, RefRel);
      }
    }
  }

  // Size the reference span to what the reference compile actually emitted, not
  // to the size of the cache. B3: this capture has to happen after the compile
  // loop, because NewCodeBuffer is only known to still be the live buffer once
  // the rotation check above has passed.
  std::span<std::byte> CodeBufferRangeRef =
    std::as_writable_bytes(std::span {NewCodeBuffer->Ptr, NewCodeBuffer->Ptr + NewCodeBuffer->UsableSize()}).subspan(0, ValidationCTX->LatestOffset);

  // Patch FEX-internal function addresses with values from the main Context to ensure the code blocks are comparable
  auto NewRelocations = ValidationThread->CPUBackend->TakeRelocations(Section.FileStartVA);
  NewRelocations.erase(std::remove_if(NewRelocations.begin(), NewRelocations.end(),
                                      [](const CPU::Relocation& Reloc) {
                                        return Reloc.Header.Type != CPU::RelocationTypes::RELOC_NAMED_SYMBOL_LITERAL &&
                                               Reloc.Header.Type != CPU::RelocationTypes::RELOC_NAMED_THUNK_MOVE;
                                      }),
                       NewRelocations.end());
  // F3: do not discard this result. ApplyCodeRelocations bails out mid-loop
  // when a thunk symbol lookup returns ~0ULL, which leaves the reference buffer
  // patched up to that relocation and unpatched after it. Comparing that against
  // the cache reports a byte mismatch at whatever offset the first unpatched
  // relocation happens to sit at, which reads exactly like a codegen bug and
  // sends the reader hunting one that does not exist. Mirror the load path's
  // handling of the same call: log and return, validation inconclusive. Not
  // ERROR_AND_DIE — a missing thunk says nothing about whether the cached code
  // is correct.
  if (!ApplyCodeRelocations(Section.FileStartVA, CodeBufferRangeRef, NewRelocations, false)) {
    LogMan::Msg::EFmt("Cache validation INCONCLUSIVE for {}: failed to apply relocations to the reference compile", Section.FileInfo.Filename);
    ResetValidationState();
    return;
  }

  // ApplyCodeRelocations re-emits real host instruction words in place
  // (LoadConstantFixed), and CodeBufferRangeRef spans the validation context's
  // live PROT_EXEC code buffer. Today nothing branches into it — this path
  // compiles a reference copy only so the bytes can be compared — so this flush
  // is defensive rather than load-bearing, and it is on a debug-gated
  // (EnableCodeCacheValidation) path where its cost is irrelevant.
  //
  // It is here so the rule holds without exception: every in-place rewrite of
  // host instructions in this tree publishes the range it rewrote. The
  // exception is what the reader has to notice, and the two sibling call sites
  // of ApplyCodeRelocations both flush. An unexplained asymmetry here is how
  // the next person concludes the flush is optional.
  FEXCore::ArchHelpers::PPC64::FlushICacheRange(CodeBufferRangeRef.data(), CodeBufferRangeRef.size_bytes());

  const size_t RefSize = CodeBufferRangeRef.size_bytes();
  const size_t CachedSize = CachedCode.size_bytes();
  const size_t CommonSize = std::min(RefSize, CachedSize);

  // B2: report what was actually compared on every run, not only on failure.
  // Without this the check can only ever speak by failing, and a passing run is
  // indistinguishable from one that compared almost nothing.
  LogMan::Msg::IFmt("\tCache validation for {}: reference compile emitted {:#x} bytes, cache holds {:#x} bytes, comparing {:#x}",
                    Section.FileInfo.Filename, RefSize, CachedSize, CommonSize);

  // B2: compare the common prefix first, so a genuine content divergence is
  // still reported at its first differing byte rather than being hidden behind
  // the length report below. The previous code truncated the reference span to
  // the cached length and then declared success, so a cache holding more bytes
  // than the reference compiles had the excess never examined at all.
  auto RefCommon = CodeBufferRangeRef.first(CommonSize);
  auto [Mismatch, _] = std::mismatch(RefCommon.begin(), RefCommon.end(), CachedCode.begin());
  if (Mismatch != RefCommon.end()) {
    // Align down to instruction size, then clamp so the 4-byte context windows
    // reported below stay inside both spans. CommonSize derives from a
    // file-supplied size and is not guaranteed to be 4-aligned, so
    // `subspan(Idx, 4)` on an aligned-down Idx can run off the end.
    const size_t ContextSize = std::min<size_t>(4, CommonSize);
    auto Idx = AlignDown(std::distance(RefCommon.begin(), Mismatch), 4);
    Idx = std::min<uint64_t>(Idx, CommonSize - ContextSize);

    // S3.6: find the owning block by its BlockBegin (the greatest BlockBegin
    // <= Idx-in-buffer). The prior form combined `HostBlocks.lower_bound` with
    // an AArch64 ADR-immediate decode to hop from entry-point back to header;
    // now that BlockBegin points directly at the header on every arch, the
    // decode is gone.
    auto BlockIt = std::prev(BlockBegins.lower_bound(*BlockBegins.begin() + Idx + 1));
    std::optional<uint64_t> GuestBlockAddr;
    std::optional<uint64_t> GuestBlockAddrRef;
    if (BlockIt != BlockBegins.end()) {
      for (int i : {0, 1}) {
        std::span Buffer = (i == 0 ? CachedCode : CodeBufferRangeRef);

        auto header = reinterpret_cast<CPU::CPUBackend::JITCodeHeader*>(&Buffer[*BlockIt - *BlockBegins.begin()]);
        auto tail = reinterpret_cast<CPU::CPUBackend::JITCodeTail*>(reinterpret_cast<uintptr_t>(header) + header->OffsetToBlockTail);
        (i == 0 ? GuestBlockAddr : GuestBlockAddrRef) = tail->RIP - Section.FileStartVA;
        LogMan::Msg::EFmt("Recorded rip {}: {:#x} (offset {:#x})", i, tail->RIP, tail->RIP - Section.FileStartVA);

        if (i == 1) {
          if (tail->RIP >= Section.BeginVA && tail->RIP < Section.EndVA) {
            auto [IRView, TotalInstructions, TotalInstructionsLength, StartAddr, Length, _, _2, _3] =
              ValidationCTX->GenerateIR(ValidationThread.get(), tail->RIP, false, FEXCore::Config::Get_MAXINST());
            fextl::stringstream ss;
            FEXCore::IR::Dump(&ss, &*IRView);
            LogMan::Msg::EFmt("IR:\n{}", ss.str());
          } else {
            LogMan::Msg::EFmt("Can't dump IR for out-of-range RIP {:#x}", tail->RIP);
          }
        }
      }
    }

    fextl::string GuestBlockInfo = "UNKNOWN";
    if (GuestBlockAddr) {
      GuestBlockInfo = fextl::fmt::format("{:#x}", GuestBlockAddr.value());
    }
    if (GuestBlockAddr != GuestBlockAddrRef) {
      GuestBlockInfo += " (MISMATCH)";
    }
    ERROR_AND_DIE_FMT("Cache validation failed at offset {:#x}: {:02x} <-> {:02x} (at {} <-> {}, guest block {})", Idx,
                      fmt::join(CachedCode.subspan(Idx, ContextSize), ""), fmt::join(CodeBufferRangeRef.subspan(Idx, ContextSize), ""),
                      fmt::ptr(CachedCode.data()), fmt::ptr(CodeBufferRangeRef.data()), GuestBlockInfo);
  }

  if (RefSize > CachedSize) {
    // C2: length equality, in the direction where a difference can only be a
    // defect. The reference compile of exactly the cached blocks emitted MORE
    // bytes than the cache holds, so the cache is short of code it needs: the
    // prefix matched only because the divergence lies past the end of the file.
    // Nothing legitimate produces this — the benign asymmetry documented below
    // is the cache being longer, never shorter. Fatal, like a byte mismatch.
    ERROR_AND_DIE_FMT("Cache validation failed for {}: the reference compile emitted {:#x} bytes for the cached blocks, but the cache only "
                      "holds {:#x}. The {:#x} byte common prefix matched, so the divergence is past the end of the cached code.",
                      Section.FileInfo.Filename, RefSize, CachedSize, CommonSize);
  }

  if (RefSize != CachedSize) {
    // B2: the common prefix matches but the two are not the same length, so
    // some bytes on one side were never examined. Deliberately NOT fatal: a
    // file with more than one block-bearing executable VMA legitimately makes
    // the reference compile a strict prefix of the cached buffer. LoadData
    // filters BlockList down to the section being loaded but memcpy's the whole
    // code buffer (see the "TODO: Only load the data needed for the selected
    // section" there), so the cache carries every section's code while the
    // reference only compiles this section's blocks. That case passes today and
    // killing the process on it would be a regression.
    LogMan::Msg::EFmt("Cache validation INCONCLUSIVE for {}: the common {:#x} byte prefix matches, but the reference compile emitted {:#x} "
                      "bytes against {:#x} cached bytes, leaving {:#x} bytes unexamined{}",
                      Section.FileInfo.Filename, CommonSize, RefSize, CachedSize, std::max(RefSize, CachedSize) - CommonSize,
                      RefSize < CachedSize ? " (expected when the cache covers more than one executable section of this file)" : "");
    ResetValidationState();
    return;
  }

  // Reset Context state for next validation
  ResetValidationState();

  LogMan::Msg::IFmt("\tSuccessfully validated cache ({:#x} bytes)", CachedSize);
}

bool CodeCache::ApplyCodeRelocations(uint64_t GuestEntry, std::span<std::byte> Code,
                                     std::span<const FEXCore::CPU::Relocation> EntryRelocations, bool ForStorage) {
#ifndef ARCHITECTURE_ppc64le
  CPU::Arm64Emitter Emitter(&CTX, Code.data(), Code.size_bytes());
  for (size_t j = 0; j < EntryRelocations.size(); ++j) {
    const FEXCore::CPU::Relocation& Reloc = EntryRelocations[j];
    Emitter.SetCursorOffset(Reloc.Header.Offset);

    switch (Reloc.Header.Type) {
    case FEXCore::CPU::RelocationTypes::RELOC_NAMED_SYMBOL_LITERAL: {
      // Generate a literal so we can place it
      uint64_t Pointer = ForStorage ? 0 : GetNamedSymbolLiteral(CTX, Reloc.NamedSymbolLiteral.Symbol);
      Emitter.dc64(Pointer);
      break;
    }
    case FEXCore::CPU::RelocationTypes::RELOC_NAMED_THUNK_MOVE: {
      uint64_t Pointer = ForStorage ? 0 : reinterpret_cast<uint64_t>(CTX.ThunkHandler->LookupThunk(Reloc.NamedThunkMove.Symbol));
      // See the ppc64le arm of this switch: an unregistered thunk resolves to
      // nullptr and would be patched in as a call to address 0.
      if (!ForStorage && (Pointer == 0 || Pointer == ~0ULL)) {
        LogMan::Msg::EFmt("Code cache relocation references unresolvable thunk; rejecting cache");
        return false;
      }
      // TODO: Pointers are required to fit within 48-bit VA space.
      // But forcing 6-byte broke relocations.
      Emitter.LoadConstant(ARMEmitter::Size::i64Bit, ARMEmitter::Register(Reloc.NamedThunkMove.RegisterIndex), Pointer,
                           CPU::Arm64Emitter::PadType::DOPAD);
      break;
    }
    case FEXCore::CPU::RelocationTypes::RELOC_GUEST_RIP_LITERAL: {
      Emitter.dc64(GuestEntry + Reloc.GuestRIP.GuestRIP);
      break;
    }
    case FEXCore::CPU::RelocationTypes::RELOC_GUEST_RIP_MOVE: {
      uint64_t Pointer = Reloc.GuestRIP.GuestRIP + GuestEntry;
      // TODO: Pointers are required to fit within 48-bit VA space.
      // But forcing 6-byte broke relocations.
      Emitter.LoadConstant(ARMEmitter::Size::i64Bit, ARMEmitter::Register(Reloc.GuestRIP.RegisterIndex), Pointer, CPU::Arm64Emitter::PadType::DOPAD);
      break;
    }

    default: ERROR_AND_DIE_FMT("Unknown relocation type {}", ToUnderlying(Reloc.Header.Type));
    }
  }

  return true;
#else
  // PPC64LE relocation patching
  for (size_t j = 0; j < EntryRelocations.size(); ++j) {
    const FEXCore::CPU::Relocation& Reloc = EntryRelocations[j];
    auto* Ptr = reinterpret_cast<uint8_t*>(Code.data()) + Reloc.Header.Offset;
    const size_t Remaining = Code.size() - Reloc.Header.Offset;

    switch (Reloc.Header.Type) {
    case FEXCore::CPU::RelocationTypes::RELOC_NAMED_SYMBOL_LITERAL: {
      uint64_t Pointer = ForStorage ? 0 : GetNamedSymbolLiteral(CTX, Reloc.NamedSymbolLiteral.Symbol);
      memcpy(Ptr, &Pointer, sizeof(Pointer));
      break;
    }
    case FEXCore::CPU::RelocationTypes::RELOC_NAMED_THUNK_MOVE: {
      uint64_t Pointer = ForStorage ? 0 : reinterpret_cast<uint64_t>(CTX.ThunkHandler->LookupThunk(Reloc.NamedThunkMove.Symbol));
      // Fail closed on an unresolved thunk. LookupThunk returns nullptr for a
      // thunk that is not registered yet, which is the normal state when a
      // cache is loaded at mmap time, and patching that in produces a block
      // that calls address 0 the first time it runs. SaveData refuses to cache
      // blocks carrying this relocation for exactly that reason, so reaching
      // here means the file predates that rule or came from elsewhere; reject
      // it rather than arm the crash. ~0ULL is the pre-existing "known bad"
      // sentinel and is kept.
      if (!ForStorage && (Pointer == 0 || Pointer == ~0ULL)) {
        LogMan::Msg::EFmt("Code cache relocation references unresolvable thunk; rejecting cache");
        return false;
      }
      // S3.7-C1: hard bounds check + fixed-width patch. The emitter's own
      // width assert is in LOGMAN_THROW which is (void)pred in Release, so
      // an under-sized Remaining would silently overrun. This is executable
      // code being patched — Reloc.Header.Offset comes from a file at load
      // time and from JIT emission at validation time.
      if (Reloc.Header.Offset + PPC64Emitter::Emitter::LoadConstantFixedBytes > Code.size()) {
        LogMan::Msg::EFmt("NamedThunkMove reloc @{:#x} would overrun buffer size {:#x}", Reloc.Header.Offset, Code.size());
        return false;
      }
      FEXCore::CPU::PPC64EmitterBase PatchEmitter(&CTX, Ptr, Remaining);
      PatchEmitter.LoadConstantFixed(PPC64Emitter::r(Reloc.NamedThunkMove.RegisterIndex), Pointer);
      break;
    }
    case FEXCore::CPU::RelocationTypes::RELOC_GUEST_RIP_LITERAL: {
      uint64_t Val = GuestEntry + Reloc.GuestRIP.GuestRIP;
      memcpy(Ptr, &Val, sizeof(Val));
      break;
    }
    case FEXCore::CPU::RelocationTypes::RELOC_GUEST_RIP_MOVE: {
      uint64_t Pointer = Reloc.GuestRIP.GuestRIP + GuestEntry;
      // S3.7-C1: same bounds guard as above.
      if (Reloc.Header.Offset + PPC64Emitter::Emitter::LoadConstantFixedBytes > Code.size()) {
        LogMan::Msg::EFmt("GuestRIP MOVE reloc @{:#x} would overrun buffer size {:#x}", Reloc.Header.Offset, Code.size());
        return false;
      }
      FEXCore::CPU::PPC64EmitterBase PatchEmitter(&CTX, Ptr, Remaining);
      PatchEmitter.LoadConstantFixed(PPC64Emitter::r(Reloc.GuestRIP.RegisterIndex), Pointer);
      break;
    }
    default: ERROR_AND_DIE_FMT("Unknown relocation type {}", ToUnderlying(Reloc.Header.Type));
    }
  }
  return true;
#endif
}

} // namespace FEXCore::Context
