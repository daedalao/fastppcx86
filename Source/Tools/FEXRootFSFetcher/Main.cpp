// SPDX-License-Identifier: MIT
//
// FEXRootFSFetcher: build and select fastppcx86's x86_64 + multilib (i686) guest rootfs.
//
// Drives Scripts/fastppcx86/rootfs/x86_sysroot.py to fetch, PGP-verify (against the pinned
// Arch Linux Master Keys Web-of-Trust), sha256-verify, and extract a deterministic
// Arch Linux x86_64 + multilib sysroot (ArchLinux-x86_64-vk) plus a writable per-user
// "<base>-overlay" with guest pacman bootstrapped for turnkey package installs (e.g. Steam).
#include <FEXCore/fextl/fmt.h>
#include <FEXCore/fextl/string.h>
#include <FEXCore/fextl/vector.h>

#include "Common/cpp-optparse/OptionParser.h"
#include "Common/Config.h"
#include "Common/RootFSCheck.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {

struct Options {
  fextl::string Manifest {"vk"};
  fextl::string Dest {};
  fextl::string Cache {};
  fextl::string Scripts {};
  fextl::string Emulator {};
  fextl::vector<fextl::string> Mirrors {};
  bool AssumeYes {false};
  bool Force {false};
  bool VerifySignatures {true};
  bool SetDefault {true};
  bool DryRun {false};
  bool Verbose {false};
  std::optional<bool> Overlay {};
  bool PacmanInit {true};
};

Options Opts;

constexpr const char* ARCH_FAST_MIRROR = "https://geo.mirror.pkgbuild.com";

struct KnownManifest {
  const char* Alias;
  const char* File;
  const char* RootFSName;
  const char* Summary;
  bool OverlayByDefault;
};

constexpr std::array<KnownManifest, 1> KnownManifests {{
  {"vk", "arch-x86-vk.manifest", "ArchLinux-x86_64-vk",
   "64-bit + multilib (lib32) toolchain, Vulkan/RADV, Mesa, Wayland/X11, audio, and Steam runtime deps -- the default", true},
}};

bool Exists(const fextl::string& Path) {
  struct stat Buffer {};
  return ::stat(Path.c_str(), &Buffer) == 0;
}

bool IsDirectory(const fextl::string& Path) {
  struct stat Buffer {};
  return ::stat(Path.c_str(), &Buffer) == 0 && S_ISDIR(Buffer.st_mode);
}

bool DirectoryIsEmpty(const fextl::string& Path) {
  DIR* Dir = ::opendir(Path.c_str());
  if (!Dir) {
    return true;
  }
  bool Empty = true;
  while (const auto* Entry = ::readdir(Dir)) {
    if (std::strcmp(Entry->d_name, ".") == 0 || std::strcmp(Entry->d_name, "..") == 0) {
      continue;
    }
    Empty = false;
    break;
  }
  ::closedir(Dir);
  return Empty;
}

fextl::string ParentOf(const fextl::string& Path) {
  const auto Slash = Path.find_last_of('/');
  if (Slash == fextl::string::npos) {
    return ".";
  }
  return Slash == 0 ? fextl::string {"/"} : Path.substr(0, Slash);
}

fextl::string BaseNameOf(const fextl::string& Path) {
  auto Trimmed = Path;
  while (Trimmed.size() > 1 && Trimmed.back() == '/') {
    Trimmed.pop_back();
  }
  const auto Slash = Trimmed.find_last_of('/');
  return Slash == fextl::string::npos ? Trimmed : Trimmed.substr(Slash + 1);
}

fextl::string EnvOr(const char* Name, const fextl::string& Fallback) {
  const char* Value = ::getenv(Name);
  return (Value && Value[0]) ? fextl::string {Value} : Fallback;
}

fextl::string HomeDirectory() {
  return FEX::Config::GetHomeDirectory();
}

bool MakeDirectories(const fextl::string& Path) {
  if (Path.empty() || Path == "/") {
    return true;
  }
  if (IsDirectory(Path)) {
    return true;
  }
  if (!MakeDirectories(ParentOf(Path))) {
    return false;
  }
  return ::mkdir(Path.c_str(), 0755) == 0 || errno == EEXIST;
}

fextl::string HumanBytes(uint64_t Bytes) {
  if (Bytes >= 1024ULL * 1024 * 1024) {
    return fextl::fmt::format("{:.2f} GB", static_cast<double>(Bytes) / (1024.0 * 1024 * 1024));
  }
  if (Bytes >= 1024ULL * 1024) {
    return fextl::fmt::format("{:.0f} MB", static_cast<double>(Bytes) / (1024.0 * 1024));
  }
  if (Bytes >= 1024) {
    return fextl::fmt::format("{:.0f} KB", static_cast<double>(Bytes) / 1024.0);
  }
  return fextl::fmt::format("{} B", Bytes);
}

bool AskYesNo(const fextl::string& Question) {
  if (Opts.AssumeYes) {
    return true;
  }
  if (!::isatty(STDIN_FILENO)) {
    fextl::fmt::print(stderr, "{} -- stdin is not a terminal; pass -y to proceed.\n", Question);
    return false;
  }
  for (;;) {
    fextl::fmt::print("{} [y/N] ", Question);
    std::fflush(stdout);
    std::string Line;
    if (!std::getline(std::cin, Line)) {
      fextl::fmt::print("\n");
      return false;
    }
    if (Line.empty() || Line == "n" || Line == "N" || Line == "no") {
      return false;
    }
    if (Line == "y" || Line == "Y" || Line == "yes") {
      return true;
    }
  }
}

int RunCommand(const fextl::vector<fextl::string>& Args,
               const fextl::vector<std::pair<fextl::string, fextl::string>>& Env = {},
               const fextl::string& CaptureLogPath = {}) {
  fextl::vector<const char*> Argv;
  Argv.reserve(Args.size() + 1);
  for (const auto& Arg : Args) {
    Argv.emplace_back(Arg.c_str());
  }
  Argv.emplace_back(nullptr);

  const pid_t Pid = ::fork();
  if (Pid == -1) {
    fextl::fmt::print(stderr, "FEXRootFSFetcher: fork failed: {}\n", std::strerror(errno));
    return -1;
  }
  if (Pid == 0) {
    for (const auto& [Name, Value] : Env) {
      ::setenv(Name.c_str(), Value.c_str(), 1);
    }
    if (!CaptureLogPath.empty()) {
      const int LogFd = ::open(CaptureLogPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
      if (LogFd >= 0) {
        ::dup2(LogFd, STDOUT_FILENO);
        ::dup2(LogFd, STDERR_FILENO);
        if (LogFd > STDERR_FILENO) {
          ::close(LogFd);
        }
      }
    }
    ::execvp(Argv[0], const_cast<char* const*>(Argv.data()));
    fextl::fmt::print(stderr, "FEXRootFSFetcher: cannot run {}: {}\n", Argv[0], std::strerror(errno));
    ::_exit(127);
  }

  int Status {};
  while (::waitpid(Pid, &Status, 0) == -1) {
    if (errno != EINTR) {
      return -1;
    }
  }
  if (WIFEXITED(Status)) {
    return WEXITSTATUS(Status);
  }
  if (WIFSIGNALED(Status)) {
    return 128 + WTERMSIG(Status);
  }
  return -1;
}

fextl::string Quoted(const fextl::string& Arg) {
  if (Arg.find_first_of(" \t\"'$") == fextl::string::npos) {
    return Arg;
  }
  return "'" + Arg + "'";
}

void PrintCommand(const fextl::vector<fextl::string>& Args, const fextl::vector<std::pair<fextl::string, fextl::string>>& Env = {}) {
  if (!Opts.Verbose) {
    return;
  }
  fextl::string Line;
  auto Append = [&Line](const fextl::string& Text) {
    if (!Line.empty()) {
      Line += " ";
    }
    Line += Text;
  };
  for (const auto& [Name, Value] : Env) {
    Append(Name + "=" + Quoted(Value));
  }
  for (const auto& Arg : Args) {
    Append(Quoted(Arg));
  }
  fextl::fmt::print("+ {}\n", Line);
}

fextl::string SelfDirectory() {
  fextl::string Buffer;
  Buffer.resize(PATH_MAX);
  const auto Read = ::readlink("/proc/self/exe", Buffer.data(), Buffer.size());
  if (Read <= 0) {
    return {};
  }
  Buffer.resize(Read);
  return ParentOf(Buffer);
}

std::optional<fextl::string> FindScriptsDirectory() {
  fextl::vector<fextl::string> Candidates;

  if (!Opts.Scripts.empty()) {
    if (Exists(Opts.Scripts + "/x86_sysroot.py")) {
      return Opts.Scripts;
    }
    fextl::fmt::print(stderr, "FEXRootFSFetcher: no x86_sysroot.py under '{}'.\n", Opts.Scripts);
    return std::nullopt;
  }

  const auto SelfDir = SelfDirectory();
  if (!SelfDir.empty()) {
    Candidates.emplace_back(SelfDir + "/../../Scripts/fastppcx86/rootfs");
    Candidates.emplace_back(SelfDir + "/../share/fex-emu/rootfs");
    Candidates.emplace_back(SelfDir + "/../Scripts/fastppcx86/rootfs");
  }
  Candidates.emplace_back(GLOBAL_DATA_DIRECTORY "rootfs");
  Candidates.emplace_back("/usr/share/fex-emu/rootfs");
  Candidates.emplace_back(FEX_SOURCE_DIR "/Scripts/fastppcx86/rootfs");

  for (const auto& Candidate : Candidates) {
    if (Exists(Candidate + "/x86_sysroot.py")) {
      return Candidate;
    }
  }

  fextl::fmt::print(stderr, "FEXRootFSFetcher: could not find x86_sysroot.py. Looked in:\n");
  for (const auto& Candidate : Candidates) {
    fextl::fmt::print(stderr, "  {}\n", Candidate);
  }
  fextl::fmt::print(stderr, "Point --scripts (or FEX_ROOTFS_SCRIPTS) at Scripts/fastppcx86/rootfs.\n");
  return std::nullopt;
}

struct PickedManifest {
  fextl::string Path;
  fextl::string DefaultRootFSName;
  fextl::string Summary;
  fextl::string Alias {};
  bool OverlayByDefault {true};
};

std::optional<PickedManifest> PickManifest(const fextl::string& ScriptsDir) {
  for (const auto& Known : KnownManifests) {
    if (Opts.Manifest == Known.Alias) {
      PickedManifest Picked;
      Picked.Path = ScriptsDir + "/" + Known.File;
      Picked.DefaultRootFSName = Known.RootFSName;
      Picked.Summary = Known.Summary;
      Picked.OverlayByDefault = Known.OverlayByDefault;
      Picked.Alias = Known.Alias;
      if (!Exists(Picked.Path)) {
        fextl::fmt::print(stderr, "FEXRootFSFetcher: manifest '{}' is missing from '{}'.\n", Known.File, ScriptsDir);
        return std::nullopt;
      }
      return Picked;
    }
  }

  if (!Exists(Opts.Manifest)) {
    fextl::fmt::print(stderr, "FEXRootFSFetcher: unknown manifest '{}'. Known names:", Opts.Manifest);
    for (const auto& Known : KnownManifests) {
      fextl::fmt::print(stderr, " {}", Known.Alias);
    }
    fextl::fmt::print(stderr, "; or pass a path to a manifest file.\n");
    return std::nullopt;
  }

  PickedManifest Picked;
  Picked.Path = Opts.Manifest;
  auto Stem = BaseNameOf(Opts.Manifest);
  if (Stem.size() > 9 && Stem.compare(Stem.size() - 9, 9, ".manifest") == 0) {
    Stem.resize(Stem.size() - 9);
  }
  if (Stem.compare(0, 9, "arch-x86-") == 0) {
    Stem = Stem.substr(9);
  }
  Picked.DefaultRootFSName = "ArchLinux-x86_64-" + Stem;
  Picked.Summary = "custom manifest";
  return Picked;
}

struct ManifestSummary {
  size_t Packages {0};
  uint64_t Download {0};
  uint64_t Installed {0};
  fextl::string Mirror {};
  fextl::string Arch {};
};

ManifestSummary SummariseManifest(const fextl::string& Path) {
  ManifestSummary Summary;
  std::ifstream File(Path.c_str());
  std::string Line;
  while (std::getline(File, Line)) {
    std::istringstream Stream(Line);
    std::string Key;
    if (!(Stream >> Key) || Key.empty() || Key[0] == '#') {
      continue;
    }
    if (Key == "mirror") {
      std::string Value;
      Stream >> Value;
      Summary.Mirror = Value.c_str();
    } else if (Key == "arch") {
      std::string Value;
      Stream >> Value;
      Summary.Arch = Value.c_str();
    } else if (Key == "pkg" || Key == "keyring") {
      std::string Name, Version, Repo, FileName, Sha;
      uint64_t CSize {}, ISize {};
      if (Stream >> Name >> Version >> Repo >> FileName >> Sha >> CSize >> ISize) {
        if (Key == "pkg") {
          ++Summary.Packages;
        }
        Summary.Download += CSize;
        Summary.Installed += ISize;
      }
    }
  }
  return Summary;
}

fextl::vector<fextl::string> EffectiveMirrors(const ManifestSummary& Summary) {
  if (!Opts.Mirrors.empty()) {
    return Opts.Mirrors;
  }
  fextl::vector<fextl::string> Result;
  Result.emplace_back(ARCH_FAST_MIRROR);
  if (!Summary.Mirror.empty() && Summary.Mirror != ARCH_FAST_MIRROR) {
    Result.emplace_back(Summary.Mirror);
  }
  return Result;
}

fextl::string GlobalRootFSSetting() {
  auto Global = FEX::Config::CreateGlobalMainLayer();
  Global->Load();
  auto Value = Global->Get(FEXCore::Config::ConfigOption::CONFIG_ROOTFS);
  if (Value && *Value) {
    return **Value;
  }
  return {};
}

bool SetUserDefaultRootFS(const fextl::string& Value) {
  const fextl::string Filename = FEXCore::Config::GetConfigFileLocation(false);
  const auto Directory = ParentOf(Filename);
  if (!MakeDirectories(Directory)) {
    fextl::fmt::print(stderr, "FEXRootFSFetcher: cannot create config directory '{}': {}\n", Directory, std::strerror(errno));
    return false;
  }

  auto Layer = FEX::Config::CreateMainLayer(&Filename);
  Layer->Load();
  Layer->Set(FEXCore::Config::ConfigOption::CONFIG_ROOTFS, Value);
  FEX::Config::SaveLayerToJSON(Filename, Layer.get());

  std::ifstream Check(Filename.c_str());
  if (!Check.is_open()) {
    fextl::fmt::print(stderr, "FEXRootFSFetcher: failed to write '{}'.\n", Filename);
    return false;
  }
  if (::isatty(STDERR_FILENO) != 0 && !Opts.Verbose) {
    fextl::fmt::print(stderr, "  \033[32m✓\033[0m Selected default RootFS \"{}\"\n", Value);
  } else {
    fextl::fmt::print("  ✓ Selected default RootFS \"{}\" ({})\n", Value, Filename);
  }

  const auto Global = GlobalRootFSSetting();
  if (Opts.Verbose && !Global.empty() && Global != Value) {
    fextl::fmt::print("note: the global config ({}) sets RootFS \"{}\"; the user file above is the higher layer and wins.\n",
                      FEXCore::Config::GetConfigFileLocation(true), Global);
  }
  if (::getenv("FEX_ROOTFS")) {
    fextl::fmt::print("note: FEX_ROOTFS is set in this environment and overrides both config files.\n");
  }
  return true;
}

fextl::string ConfigValueFor(const fextl::string& Dest, const fextl::string& Name) {
  const bool Portable = ::getenv("FEX_PORTABLE") != nullptr;
  const fextl::string NamedPath = FEXCore::Config::GetDataDirectory(false) + "RootFS/" + Name;
  if (!Portable && Dest == NamedPath) {
    return Name;
  }
  return Dest;
}

const char* VerdictWord(FEX::RootFSCheck::Verdict V) {
  switch (V) {
  case FEX::RootFSCheck::Verdict::OK: return "ok";
  case FEX::RootFSCheck::Verdict::UNVERIFIED: return "unverified";
  case FEX::RootFSCheck::Verdict::MISSING: return "missing";
  case FEX::RootFSCheck::Verdict::EMPTY: return "empty";
  case FEX::RootFSCheck::Verdict::WRONG_MACHINE: return "wrong-architecture";
  case FEX::RootFSCheck::Verdict::NOT_A_DIRECTORY: return "not-a-directory";
  }
  return "?";
}

std::optional<fextl::string> FindEmulator() {
  if (!Opts.Emulator.empty()) {
    if (Exists(Opts.Emulator)) {
      return Opts.Emulator;
    }
    fextl::fmt::print(stderr, "FEXRootFSFetcher: no emulator at '{}'.\n", Opts.Emulator);
    return std::nullopt;
  }
  const auto SelfDir = SelfDirectory();
  if (!SelfDir.empty()) {
    if (Exists(SelfDir + "/FEX")) {
      return SelfDir + "/FEX";
    }
    if (Exists(SelfDir + "/FEXInterpreter")) {
      return SelfDir + "/FEXInterpreter";
    }
  }
  return fextl::string {"FEX"};
}

bool BuildLdconfigCache(const fextl::string& Base) {
  const auto Emulator = FindEmulator();
  if (!Emulator) {
    return false;
  }

  char RuntimeTemplate[] = "/tmp/fex-ldconfig-XXXXXX";
  const char* RuntimeDir = ::mkdtemp(RuntimeTemplate);
  if (!RuntimeDir) {
    fextl::fmt::print(stderr, "FEXRootFSFetcher: cannot create a temporary runtime directory: {}\n", std::strerror(errno));
    return false;
  }

  const fextl::string NoThunksPath = fextl::string {RuntimeDir} + "/no-thunks.json";
  {
    std::ofstream NoThunksOut(NoThunksPath.c_str());
    NoThunksOut << "{\"ThunksDB\":{\"Vulkan\":0,\"GL\":0,\"EGL\":0,\"WaylandClient\":0,\"drm\":0,\"xshmfence\":0,\"asound\":0}}\n";
  }

  const fextl::string TempCache = fextl::string {RuntimeDir} + "/ld.so.cache";
  const fextl::string StepLogPath = Opts.Verbose ? fextl::string {} : (fextl::string {RuntimeDir} + "/ldconfig.log");
  const bool IsTty = ::isatty(STDERR_FILENO) != 0 && !Opts.Verbose;

  fextl::vector<std::pair<fextl::string, fextl::string>> Env {
    {"XDG_RUNTIME_DIR", RuntimeDir},
    {"FEX_PORTABLE", "1"},
    {"FEX_ROOTFS", Base},
    {"FEX_ROOTFSOVERLAY", "off"},
    {"FEX_APP_CONFIG", NoThunksPath},
    {"FEX_SILENTLOG", "1"},
  };
  const fextl::vector<fextl::string> Cmd {"unshare", "-r", *Emulator, "/usr/bin/ldconfig", "-X", "-C", TempCache};

  auto CleanupRuntime = [&]() {
    std::error_code Ec;
    std::filesystem::remove_all(RuntimeDir, Ec);
  };

  if (IsTty) {
    fextl::fmt::print(stderr, "\r\033[K  \033[32m●\033[0m Building base dynamic linker cache...");
    std::fflush(stderr);
  } else if (!Opts.Verbose) {
    fextl::fmt::print(stderr, "  • Building base dynamic linker cache...\n");
    std::fflush(stderr);
  }

  PrintCommand(Cmd, Env);
  const int Result = RunCommand(Cmd, Env, StepLogPath);
  if (Result != 0 || !Exists(TempCache)) {
    if (IsTty) {
      fextl::fmt::print(stderr, "\r\033[K  \033[31m✗\033[0m Building base dynamic linker cache (exit {})\n", Result);
    }
    if (!StepLogPath.empty()) {
      std::ifstream LogIn(StepLogPath.c_str());
      std::string Line;
      while (std::getline(LogIn, Line)) {
        fextl::fmt::print(stderr, "    {}\n", Line);
      }
    }
    CleanupRuntime();
    return false;
  }

  const fextl::string DestEtc = Base + "/etc";
  const fextl::string DestCacheTmp = DestEtc + "/.ld.so.cache.tmp";
  const fextl::string DestCache = DestEtc + "/ld.so.cache";
  std::error_code Ec;
  std::filesystem::create_directories(DestEtc, Ec);
  std::filesystem::copy_file(TempCache, DestCacheTmp, std::filesystem::copy_options::overwrite_existing, Ec);
  if (!Ec) {
    ::chmod(DestCacheTmp.c_str(), 0644);
    std::filesystem::rename(DestCacheTmp, DestCache, Ec);
  }
  CleanupRuntime();
  if (Ec) {
    fextl::fmt::print(stderr, "FEXRootFSFetcher: failed to write '{}': {}\n", DestCache, Ec.message());
    return false;
  }

  if (IsTty) {
    fextl::fmt::print(stderr, "\r\033[K  \033[32m✓\033[0m Built base dynamic linker cache (etc/ld.so.cache)\n");
    std::fflush(stderr);
  } else if (!Opts.Verbose) {
    fextl::fmt::print(stderr, "  ✓ Built base dynamic linker cache (etc/ld.so.cache)\n");
    std::fflush(stderr);
  }
  return true;
}

bool BuildOverlay(const fextl::string& ScriptsDir, const fextl::string& ManifestPath, const fextl::string& Base,
                  const fextl::string& Cache, const fextl::vector<fextl::string>& Mirrors, bool AssumeVerifiedCache) {
  const fextl::string Overlay = Base + "-overlay";

  if (Exists(Overlay) && !DirectoryIsEmpty(Overlay) && !Opts.Force) {
    fextl::fmt::print("\noverlay {} already exists and is not empty; leaving it alone.\n", Overlay);
    if (!Exists(Overlay + "/usr/bin/pacman")) {
      fextl::fmt::print("  ...but it has no /usr/bin/pacman, so it is incomplete: an earlier run stopped partway.\n");
      fextl::fmt::print("  Pass --force to rebuild the overlay over it.\n");
    }
    return true;
  }
  if (!MakeDirectories(Overlay)) {
    fextl::fmt::print(stderr, "FEXRootFSFetcher: cannot create '{}': {}\n", Overlay, std::strerror(errno));
    return false;
  }

  fextl::vector<fextl::string> Args {
    "python3", ScriptsDir + "/x86_sysroot.py", "overlay-init", "--dest", Overlay, "--base", Base, "--manifest", ManifestPath,
    "--cache", Cache, "--with-pacman", "--package", "pacman", "--package", "archlinux-keyring",
  };
  if (Opts.Verbose) {
    Args.emplace_back("--verbose");
  } else {
    Args.emplace_back("--quiet-summary");
  }
  if (AssumeVerifiedCache) {
    Args.emplace_back("--assume-verified-cache");
  }
  for (const auto& Mirror : Mirrors) {
    Args.emplace_back("--mirror");
    Args.emplace_back(Mirror);
  }
  if (!Opts.VerifySignatures) {
    Args.emplace_back("--no-verify-signatures");
  }

  PrintCommand(Args);
  const int Result = RunCommand(Args);
  if (Result != 0) {
    fextl::fmt::print(stderr, "\nFEXRootFSFetcher: overlay-init failed (exit {}). The base is fine; the overlay is not.\n", Result);
    return false;
  }
  return true;
}

bool InitGuestPacman(const fextl::string& Base) {
  const auto Emulator = FindEmulator();
  if (!Emulator) {
    return false;
  }

  char RuntimeTemplate[] = "/tmp/fex-pacman-XXXXXX";
  const char* RuntimeDir = ::mkdtemp(RuntimeTemplate);
  if (!RuntimeDir) {
    fextl::fmt::print(stderr, "FEXRootFSFetcher: cannot create a temporary runtime directory: {}\n", std::strerror(errno));
    return false;
  }

  // Write a valid JSON AppConfig override disabling ThunksDB during pacman-key / pacman -Sy
  // so uninstalled build trees never require /usr/share/fex-emu/GuestThunks just to bootstrap pacman.
  const fextl::string NoThunksPath = fextl::string {RuntimeDir} + "/no-thunks.json";
  {
    std::ofstream NoThunksOut(NoThunksPath.c_str());
    NoThunksOut << "{\"ThunksDB\":{\"Vulkan\":0,\"GL\":0,\"EGL\":0,\"WaylandClient\":0,\"drm\":0,\"xshmfence\":0,\"asound\":0}}\n";
  }

  fextl::vector<std::pair<fextl::string, fextl::string>> Env {
    {"XDG_RUNTIME_DIR", RuntimeDir},
    {"FEX_PORTABLE", "1"},
    {"FEX_ROOTFS", Base},
    {"FEX_APP_CONFIG", NoThunksPath},
    {"FEX_SILENTLOG", "1"},
  };

  struct PacmanStep {
    const char* RunningLabel;
    const char* DoneLabel;
    fextl::vector<fextl::string> Cmd;
  };
  const std::array<PacmanStep, 3> Steps {{
    {"Initializing guest pacman keyring", "Initialized guest pacman keyring",
     {"unshare", "-r", *Emulator, "/usr/bin/pacman-key", "--init"}},
    {"Populating Arch Linux signing keys", "Populated Arch Linux signing keys",
     {"unshare", "-r", *Emulator, "/usr/bin/pacman-key", "--populate", "archlinux"}},
    {"Syncing core, extra, and multilib databases", "Synced core, extra, and multilib databases",
     {"unshare", "-r", *Emulator, "/usr/bin/pacman", "-Sy"}},
  }};

  const bool IsTty = ::isatty(STDERR_FILENO) != 0 && !Opts.Verbose;
  const fextl::string StepLogPath = Opts.Verbose ? fextl::string {} : (fextl::string {RuntimeDir} + "/pacman-step.log");

  auto CleanupRuntime = [&]() {
    const fextl::vector<fextl::string> KillGpg {"unshare", "-r", *Emulator, "/usr/bin/gpgconf", "--kill", "gpg-agent"};
    (void)RunCommand(KillGpg, Env, "/dev/null");
    std::error_code Ec;
    std::filesystem::remove_all(RuntimeDir, Ec);
  };

  for (const auto& Step : Steps) {
    if (IsTty) {
      fextl::fmt::print(stderr, "\r\033[K  \033[32m●\033[0m {}...", Step.RunningLabel);
      std::fflush(stderr);
    } else if (!Opts.Verbose) {
      fextl::fmt::print(stderr, "  • {}...\n", Step.RunningLabel);
      std::fflush(stderr);
    }
    PrintCommand(Step.Cmd, Env);
    const int Result = RunCommand(Step.Cmd, Env, StepLogPath);
    if (Result != 0) {
      if (IsTty) {
        fextl::fmt::print(stderr, "\r\033[K  \033[31m✗\033[0m {} (exit {})\n", Step.RunningLabel, Result);
      }
      if (!StepLogPath.empty()) {
        std::ifstream LogIn(StepLogPath.c_str());
        std::string Line;
        while (std::getline(LogIn, Line)) {
          fextl::fmt::print(stderr, "    {}\n", Line);
        }
      }
      fextl::fmt::print(stderr,
                        "\nFEXRootFSFetcher: '{}' exited {}. The rootfs and overlay are in place; "
                        "to retry guest pacman setup manually:\n"
                        "  FEX_PORTABLE=1 FEX_ROOTFS={} unshare -r {} /usr/bin/pacman-key --init\n"
                        "  FEX_PORTABLE=1 FEX_ROOTFS={} unshare -r {} /usr/bin/pacman-key --populate archlinux\n"
                        "  FEX_PORTABLE=1 FEX_ROOTFS={} unshare -r {} /usr/bin/pacman -Sy\n",
                        Step.RunningLabel, Result, Base, *Emulator, Base, *Emulator, Base, *Emulator);
      CleanupRuntime();
      return false;
    }
    if (IsTty) {
      fextl::fmt::print(stderr, "\r\033[K  \033[32m✓\033[0m {}\n", Step.DoneLabel);
      std::fflush(stderr);
    } else if (!Opts.Verbose) {
      fextl::fmt::print(stderr, "  ✓ {}\n", Step.DoneLabel);
      std::fflush(stderr);
    }
  }
  CleanupRuntime();
  return true;
}

int CommandBuild(const fextl::string& NameArgument) {
  const auto ScriptsDir = FindScriptsDirectory();
  if (!ScriptsDir) {
    return 1;
  }
  const auto Picked = PickManifest(*ScriptsDir);
  if (!Picked) {
    return 1;
  }

  const fextl::string Name = NameArgument.empty() ? Picked->DefaultRootFSName : NameArgument;
  const bool WantOverlay = Opts.Overlay.value_or(Picked->OverlayByDefault);
  fextl::string Dest = Opts.Dest;
  if (Dest.empty()) {
    Dest = FEXCore::Config::GetDataDirectory(false) + "RootFS/" + Name;
  }

  fextl::string Cache = Opts.Cache;
  if (Cache.empty()) {
    Cache = EnvOr("XDG_CACHE_HOME", HomeDirectory() + "/.cache") + "/fex-emu/arch-x86-pkgs";
  }

  const auto Summary = SummariseManifest(Picked->Path);
  if (!Summary.Arch.empty() && Summary.Arch != "x86_64") {
    fextl::fmt::print(stderr, "FEXRootFSFetcher: manifest '{}' is for arch '{}'. Expected x86_64.\n", Picked->Path, Summary.Arch);
    return 1;
  }
  const auto Mirrors = EffectiveMirrors(Summary);

  fextl::fmt::print("Provisioning {} ({}, {} installed)\n", Name, HumanBytes(Summary.Download), HumanBytes(Summary.Installed));
  if (Opts.Verbose) {
    fextl::fmt::print("  manifest    {} ({})\n", Picked->Path, Picked->Summary);
    if (!Mirrors.empty()) {
      fextl::fmt::print("  mirror      {}\n", Mirrors.front());
      for (size_t i = 1; i < Mirrors.size(); ++i) {
        fextl::fmt::print("              {} (fallback {})\n", Mirrors[i], i);
      }
    }
    fextl::fmt::print("  signatures  {}\n", Opts.VerifySignatures ? "verified against pinned Arch Linux Master Keys" :
                                                                    "NOT VERIFIED (--no-verify-signatures): sha256 pins only");
    fextl::fmt::print("  cache       {}\n", Cache);
    fextl::fmt::print("  destination {}\n", Dest);
  }

  if (Exists(Dest) && !DirectoryIsEmpty(Dest) && !Opts.Force) {
    fextl::fmt::print(stderr,
                      "\nFEXRootFSFetcher: '{}' already exists and is not empty. Pass --force to replace it, "
                      "or --dest/NAME to build elsewhere.\n",
                      Dest);
    fextl::fmt::print(stderr, "Nothing was touched.\n");
    return 1;
  }

  if (Opts.DryRun) {
    fextl::fmt::print("\n(--dry-run: stopping here)\n");
    return 0;
  }

  if (!AskYesNo("\nBuild it?")) {
    fextl::fmt::print("Nothing was touched.\n");
    return 1;
  }

  if (!MakeDirectories(ParentOf(Dest)) || !MakeDirectories(Cache)) {
    fextl::fmt::print(stderr, "FEXRootFSFetcher: cannot create '{}' or '{}': {}\n", ParentOf(Dest), Cache, std::strerror(errno));
    return 1;
  }

  const fextl::string Contents = ParentOf(Cache) + "/" + BaseNameOf(Dest) + ".contents";

  fextl::vector<fextl::string> Args {
    "python3", *ScriptsDir + "/x86_sysroot.py", "extract", "--manifest", Picked->Path, "--cache", Cache, "--dest", Dest,
    "--contents-out", Contents,
  };
  if (Opts.Verbose) {
    Args.emplace_back("--verbose");
  } else {
    Args.emplace_back("--quiet-summary");
  }
  for (const auto& Mirror : Mirrors) {
    Args.emplace_back("--mirror");
    Args.emplace_back(Mirror);
  }
  if (!Opts.VerifySignatures) {
    Args.emplace_back("--no-verify-signatures");
  }
  if (Opts.Force) {
    Args.emplace_back("--force");
  }

  PrintCommand(Args);
  const int Result = RunCommand(Args);
  if (Result != 0) {
    fextl::fmt::print(stderr, "\nFEXRootFSFetcher: x86_sysroot.py extract failed (exit {}). RootFS not changed in the config.\n", Result);
    return Result == -1 ? 1 : Result;
  }

  const auto Verdict = FEX::RootFSCheck::Check(Dest);
  if (FEX::RootFSCheck::IsFatal(Verdict.Verdict)) {
    fextl::fmt::print(stderr, "\nFEXRootFSFetcher: the built tree is not usable: {}.\n", Verdict.Reason);
    fextl::fmt::print(stderr, "RootFS not changed in the config.\n");
    return 1;
  }
  if (Verdict.Verdict == FEX::RootFSCheck::Verdict::UNVERIFIED) {
    fextl::fmt::print("\nwarning: {}.\n", Verdict.Reason);
  } else if (Opts.Verbose) {
    const auto* MName = FEX::RootFSCheck::MachineName(Verdict.Machine);
    fextl::fmt::print("\nverified {} ({} is {})\n", MName ? MName : "x86", Verdict.Probe, MName ? MName : "x86");
    fextl::fmt::print("contents listing {}\n", Contents);
  }

  if (!BuildLdconfigCache(Dest)) {
    return 1;
  }

  if (Opts.SetDefault) {
    const auto Value = ConfigValueFor(Dest, Name);
    if (!SetUserDefaultRootFS(Value)) {
      return 1;
    }
  } else if (Opts.Verbose) {
    fextl::fmt::print("\n(--no-set-default) Select it with FEX_ROOTFS={} or 'FEXRootFSFetcher default {}'.\n", Name, Name);
  }

  bool OverlayOK = true;
  bool PacmanOK = true;
  if (WantOverlay) {
    OverlayOK = BuildOverlay(*ScriptsDir, Picked->Path, Dest, Cache, Mirrors, true);
    if (OverlayOK && Opts.PacmanInit) {
      PacmanOK = InitGuestPacman(Dest);
    }
  }

  if (Opts.Verbose) {
    fextl::fmt::print("\nDone. Run a guest program with: FEX /usr/bin/uname -m\n");
  }
  return (OverlayOK && PacmanOK) ? 0 : 1;
}

fextl::vector<fextl::string> RootFSSearchDirectories() {
  fextl::vector<fextl::string> Dirs;
  for (bool Global : {false, true}) {
    Dirs.emplace_back(FEXCore::Config::GetDataDirectory(Global) + "RootFS/");
    Dirs.emplace_back(FEXCore::Config::GetConfigDirectory(Global) + "RootFS/");
  }
  return Dirs;
}

int CommandList() {
  const auto Configured = FEXCore::Config::Get(FEXCore::Config::CONFIG_ROOTFS);
  const fextl::string ConfiguredPath = (Configured && *Configured) ? **Configured : fextl::string {};

  fextl::vector<fextl::string> Seen;
  size_t Count = 0;
  for (const auto& Dir : RootFSSearchDirectories()) {
    DIR* Handle = ::opendir(Dir.c_str());
    if (!Handle) {
      continue;
    }
    fextl::vector<fextl::string> Entries;
    while (const auto* Entry = ::readdir(Handle)) {
      if (Entry->d_name[0] == '.') {
        continue;
      }
      Entries.emplace_back(Entry->d_name);
    }
    ::closedir(Handle);
    std::sort(Entries.begin(), Entries.end());

    for (const auto& Entry : Entries) {
      if (Entry.size() > 8 && Entry.compare(Entry.size() - 8, 8, "-overlay") == 0) {
        continue;
      }
      const fextl::string Path = Dir + Entry;
      if (std::find(Seen.begin(), Seen.end(), Path) != Seen.end()) {
        continue;
      }
      Seen.emplace_back(Path);

      const auto Verdict = FEX::RootFSCheck::Check(Path);
      const bool Active = !ConfiguredPath.empty() && (ConfiguredPath == Path || ConfiguredPath == Entry);
      const auto* Machine = FEX::RootFSCheck::MachineName(Verdict.Machine);
      const fextl::string MachineText = Machine         ? fextl::string {Machine} :
                                        Verdict.Machine ? fextl::fmt::format("e_machine {}", Verdict.Machine) :
                                                          fextl::string {"-"};
      fextl::fmt::print("{} {:<24} {:<18} {}{}\n", Active ? "*" : " ", Entry.c_str(), VerdictWord(Verdict.Verdict),
                        MachineText.c_str(), IsDirectory(Path + "-overlay") ? "  +overlay" : "");
      if (FEX::RootFSCheck::IsFatal(Verdict.Verdict) || Verdict.Verdict == FEX::RootFSCheck::Verdict::UNVERIFIED) {
        fextl::fmt::print("    {}\n", Verdict.Reason);
      }
      ++Count;
    }
  }

  if (Count == 0) {
    fextl::fmt::print("No rootfs found under:\n");
    for (const auto& Dir : RootFSSearchDirectories()) {
      fextl::fmt::print("  {}\n", Dir);
    }
    fextl::fmt::print("Build one with 'FEXRootFSFetcher build'.\n");
    return 1;
  }

  fextl::fmt::print("\n'*' is the one the current configuration resolves to");
  if (!ConfiguredPath.empty()) {
    fextl::fmt::print(" ({})", ConfiguredPath);
  }
  fextl::fmt::print(".\n");
  return 0;
}

fextl::string ResolveNameOrPath(const fextl::string& NameOrPath) {
  if (NameOrPath.find('/') != fextl::string::npos) {
    return NameOrPath;
  }
  for (const auto& Dir : RootFSSearchDirectories()) {
    const fextl::string Candidate = Dir + NameOrPath;
    if (Exists(Candidate)) {
      return Candidate;
    }
  }
  return NameOrPath;
}

int CommandCheck(const fextl::string& NameArgument) {
  fextl::string Target = NameArgument;
  if (Target.empty()) {
    const auto Configured = FEXCore::Config::Get(FEXCore::Config::CONFIG_ROOTFS);
    if (!Configured || !*Configured || (*Configured)->empty()) {
      fextl::fmt::print(stderr, "FEXRootFSFetcher: no RootFS is configured and none was named.\n");
      fextl::fmt::print(stderr, "Build one with 'FEXRootFSFetcher build'.\n");
      return 1;
    }
    Target = **Configured;
  } else {
    Target = ResolveNameOrPath(Target);
  }

  const auto Verdict = FEX::RootFSCheck::Check(Target);
  fextl::fmt::print("{}\n", Target);
  fextl::fmt::print("  verdict  {}\n", VerdictWord(Verdict.Verdict));
  if (Verdict.Machine) {
    const auto* Machine = FEX::RootFSCheck::MachineName(Verdict.Machine);
    fextl::fmt::print("  machine  {} (from {})\n", Machine ? Machine : "unknown", Verdict.Probe);
  }
  if (IsDirectory(Target + "-overlay")) {
    fextl::fmt::print("  overlay  {}-overlay\n", Target);
  }
  if (!Verdict.Reason.empty()) {
    fextl::fmt::print("  {}\n", Verdict.Reason);
  }
  if (FEX::RootFSCheck::IsFatal(Verdict.Verdict)) {
    return 1;
  }
  return 0;
}

int CommandOverlay(const fextl::string& NameArgument) {
  const auto ScriptsDir = FindScriptsDirectory();
  if (!ScriptsDir) {
    return 1;
  }

  fextl::string Base = NameArgument;
  if (Base.empty()) {
    const auto Configured = FEXCore::Config::Get(FEXCore::Config::CONFIG_ROOTFS);
    if (!Configured || !*Configured || (*Configured)->empty()) {
      fextl::fmt::print(stderr, "FEXRootFSFetcher: no RootFS is configured and none was named.\n");
      return 1;
    }
    Base = **Configured;
  } else {
    Base = ResolveNameOrPath(Base);
  }

  const auto Verdict = FEX::RootFSCheck::Check(Base);
  if (FEX::RootFSCheck::IsFatal(Verdict.Verdict)) {
    fextl::fmt::print(stderr, "FEXRootFSFetcher: {}.\n", Verdict.Reason);
    return 1;
  }

  const auto Picked = PickManifest(*ScriptsDir);
  if (!Picked) {
    return 1;
  }
  const auto Summary = SummariseManifest(Picked->Path);
  const auto Mirrors = EffectiveMirrors(Summary);

  fextl::string Cache = Opts.Cache;
  if (Cache.empty()) {
    Cache = EnvOr("XDG_CACHE_HOME", HomeDirectory() + "/.cache") + "/fex-emu/arch-x86-pkgs";
  }

  fextl::fmt::print("base     {}\n", Base);
  fextl::fmt::print("overlay  {}-overlay\n", Base);
  fextl::fmt::print("manifest {} (must be the one that built the base)\n", Picked->Path);
  if (!Opts.DryRun && !AskYesNo("\nAn overlay changes what every guest using this rootfs sees. Create it?")) {
    fextl::fmt::print("Nothing was touched.\n");
    return 1;
  }
  if (Opts.DryRun) {
    fextl::fmt::print("\n(--dry-run: stopping here)\n");
    return 0;
  }

  if (!Exists(Base + "/etc/ld.so.cache") && !BuildLdconfigCache(Base)) {
    return 1;
  }
  if (!BuildOverlay(*ScriptsDir, Picked->Path, Base, Cache, Mirrors, false)) {
    return 1;
  }
  if (Opts.PacmanInit && !InitGuestPacman(Base)) {
    return 1;
  }
  fextl::fmt::print("\nDone.\n");
  return 0;
}

int CommandDefault(const fextl::string& NameArgument) {
  if (NameArgument.empty()) {
    fextl::fmt::print(stderr, "FEXRootFSFetcher: 'default' needs a rootfs name or path.\n");
    return 1;
  }

  const auto Resolved = ResolveNameOrPath(NameArgument);
  const auto Verdict = FEX::RootFSCheck::Check(Resolved);
  if (FEX::RootFSCheck::IsFatal(Verdict.Verdict)) {
    fextl::fmt::print(stderr, "FEXRootFSFetcher: refusing to set an unusable RootFS: {}.\n", Verdict.Reason);
    if (!Opts.Force) {
      fextl::fmt::print(stderr, "Pass --force to write it anyway.\n");
      return 1;
    }
    fextl::fmt::print(stderr, "--force given: writing it anyway.\n");
  } else if (Verdict.Verdict == FEX::RootFSCheck::Verdict::UNVERIFIED) {
    fextl::fmt::print("warning: {}.\n", Verdict.Reason);
  }

  const fextl::string Value = NameArgument.find('/') == fextl::string::npos ? NameArgument : Resolved;
  return SetUserDefaultRootFS(Value) ? 0 : 1;
}

const char* Usage = R"(FEXRootFSFetcher [options] [command]

Builds and selects the Arch Linux x86_64 + multilib (lib32) rootfs fastppcx86 runs guests against.

Commands:
  build [NAME]        build a rootfs, its per-user overlay and guest pacman, and select it
                      (this is the default command)
  list                list every rootfs FEX can find, with its verified architecture
  check [NAME|PATH]   check one rootfs (default: the configured one); non-zero if unusable
  default NAME|PATH   point the user's config at an existing rootfs
  overlay [NAME|PATH] add the per-user overlay and guest pacman to an existing base

Manifests (--manifest):
  vk     64-bit + multilib toolchain, Vulkan/RADV, Mesa, Wayland/X11, audio, and Steam deps (default)
  PATH   any x86_sysroot.py manifest file
)";

struct Command {
  fextl::string Name {"build"};
  fextl::string Argument {};
};

Command ParseArguments(int argc, char** argv) {
  optparse::OptionParser Parser =
    optparse::OptionParser().description("Build and select fastppcx86's x86_64 + multilib guest rootfs").usage(Usage).add_help_option(true);

  Parser.add_option("--manifest").help("vk (default) or a path to a manifest file");
  Parser.add_option("--dest").help("build into this directory instead of <datadir>/RootFS/<NAME>");
  Parser.add_option("--cache").help("package cache directory");
  Parser.add_option("--scripts").help("directory holding x86_sysroot.py and the manifests");
  Parser.add_option("--mirror").action("append").help("repo base URL (repeatable; tried in order)");
  Parser.add_option("--no-verify-signatures").action("store_true").help("trust sha256 pins alone (PGP signatures checked by default)");
  Parser.add_option("--force").action("store_true").help("replace a non-empty destination");
  Parser.add_option("--no-set-default").action("store_true").help("do not write the user's Config.json");
  Parser.add_option("--overlay").action("store_true").help("create the per-user overlay");
  Parser.add_option("--no-overlay").action("store_true").help("build the bare base only: no overlay, no guest pacman");
  Parser.add_option("--no-pacman-init").action("store_true").help("create the overlay but skip pacman-key/pacman -Sy");
  Parser.add_option("--emulator").help("the FEX binary guest pacman runs under (default: next to this tool)");
  Parser.add_option("--dry-run").action("store_true").help("print what would be built and stop");
  Parser.add_option("-v", "--verbose").action("store_true").help("print detailed commands and package extraction logs");
  Parser.add_option("-y", "--assume-yes").action("store_true").help("do not prompt");

  optparse::Values Options = Parser.parse_args(argc, argv);

  if (Options.is_set_by_user("manifest")) {
    Opts.Manifest = Options["manifest"].c_str();
  }
  if (Options.is_set_by_user("dest")) {
    Opts.Dest = Options["dest"].c_str();
  }
  if (Options.is_set_by_user("cache")) {
    Opts.Cache = Options["cache"].c_str();
  }
  if (Options.is_set_by_user("scripts")) {
    Opts.Scripts = Options["scripts"].c_str();
  }
  for (const auto& Mirror : Options.all("mirror")) {
    Opts.Mirrors.emplace_back(Mirror);
  }
  Opts.VerifySignatures = !Options.is_set_by_user("no_verify_signatures");
  Opts.Force = Options.is_set_by_user("force");
  Opts.SetDefault = !Options.is_set_by_user("no_set_default");
  Opts.DryRun = Options.is_set_by_user("dry_run");
  Opts.Verbose = Options.is_set_by_user("verbose");
  Opts.AssumeYes = Options.is_set_by_user("assume_yes");
  Opts.PacmanInit = !Options.is_set_by_user("no_pacman_init");
  if (Options.is_set_by_user("emulator")) {
    Opts.Emulator = Options["emulator"].c_str();
  }
  if (Options.is_set_by_user("no_overlay") && Options.is_set_by_user("overlay")) {
    fextl::fmt::print(stderr, "FEXRootFSFetcher: --overlay and --no-overlay are mutually exclusive.\n");
    std::exit(2);
  }
  if (Options.is_set_by_user("no_overlay")) {
    Opts.Overlay = false;
  } else if (Options.is_set_by_user("overlay")) {
    Opts.Overlay = true;
  }

  if (Opts.Scripts.empty()) {
    Opts.Scripts = EnvOr("FEX_ROOTFS_SCRIPTS", {});
  }

  Command Result;
  const auto Leftover = Parser.args();
  if (!Leftover.empty()) {
    Result.Name = Leftover[0];
    if (Leftover.size() > 1) {
      Result.Argument = Leftover[1];
    }
    if (Leftover.size() > 2) {
      fextl::fmt::print(stderr, "FEXRootFSFetcher: too many arguments.\n");
      std::exit(2);
    }
  }
  return Result;
}

} // namespace

int main(int argc, char** argv, char** const envp) {
  FEX::Config::LoadConfig({}, envp);
  FEXCore::Config::ReloadMetaLayer();

  const auto Cmd = ParseArguments(argc, argv);

  if (Cmd.Name == "build") {
    return CommandBuild(Cmd.Argument);
  }
  if (Cmd.Name == "list") {
    return CommandList();
  }
  if (Cmd.Name == "check") {
    return CommandCheck(Cmd.Argument);
  }
  if (Cmd.Name == "default") {
    return CommandDefault(Cmd.Argument);
  }
  if (Cmd.Name == "overlay") {
    return CommandOverlay(Cmd.Argument);
  }

  fextl::fmt::print(stderr, "FEXRootFSFetcher: unknown command '{}'.\n\n{}", Cmd.Name, Usage);
  return 2;
}
