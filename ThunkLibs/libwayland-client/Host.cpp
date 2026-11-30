/*
$info$
tags: thunklibs|wayland-client
$end_info$
*/

#include <string_view>
#include <unordered_map>
#include <wayland-client.h>

#include <stdio.h>

#include "common/Host.h"
#include <dlfcn.h>

#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <map>
#include <span>
#include <string>

#include <ranges>

#ifdef IS_32BIT_THUNK
#include <mutex>
#include <vector>

namespace {
// Unified 32-bit token registry for opaque Wayland client objects (wl_proxy*,
// wl_display*, wl_surface*, wl_event_queue*). Inline protocol wrappers in
// wayland-client-protocol.h cast wl_display* and wl_surface* directly to
// wl_proxy*, so all Wayland object pointers share a single token table.
struct WaylandHandleRegistry {
  static constexpr uint32_t TokenBase = 0xFC00'0000u;
  std::mutex Mutex;
  std::vector<void*> ByIndex {nullptr};
  std::unordered_map<void*, uint32_t> ToToken;

  uint32_t TokenFor(void* Host) {
    if (!Host) {
      return 0;
    }
    std::lock_guard lk {Mutex};
    if (auto It = ToToken.find(Host); It != ToToken.end()) {
      return It->second;
    }
    const uint32_t Token = TokenBase + static_cast<uint32_t>(ByIndex.size());
    ByIndex.push_back(Host);
    ToToken.emplace(Host, Token);
    return Token;
  }

  void* ForToken(uint32_t Token) {
    if (!Token) {
      return nullptr;
    }
    std::lock_guard lk {Mutex};
    const uint32_t Index = Token - TokenBase;
    if (Token < TokenBase || Index >= ByIndex.size()) {
      return reinterpret_cast<void*>(static_cast<uintptr_t>(Token));
    }
    return ByIndex[Index];
  }
};

WaylandHandleRegistry WaylandObjects;

// Low-4GB bump arena for guest-visible wl_interface / wl_message metadata and
// interned C strings. Host operator new / dlopen rodata on ppc64le live above
// 4 GiB and cannot be stored in 32-bit guest_layout<T*> fields.
void* WaylandLow32Alloc(size_t Size, size_t Align = 8) {
  static std::mutex Mutex;
  static uint8_t* Pool = nullptr;
  static size_t PoolOff = 0;
  static size_t PoolCap = 0;

  if (Size == 0) {
    Size = 1;
  }
  std::lock_guard lk {Mutex};
  size_t AlignedOff = (PoolOff + (Align - 1)) & ~(Align - 1);
  if (!Pool || AlignedOff + Size > PoolCap) {
    const size_t PageSize = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    const size_t AllocSize = std::max<size_t>({64 * 1024, PageSize, (Size + PageSize - 1) & ~(PageSize - 1)});
    void* P = nullptr;
    if (FEX::HLE::AllocateLow32HostRange) {
      P = FEX::HLE::AllocateLow32HostRange(AllocSize);
      if (P && ::mprotect(P, AllocSize, PROT_READ | PROT_WRITE) != 0) {
        P = nullptr;
      }
    }
    if (!P) {
      for (uintptr_t Addr = 0x6f00'0000; Addr >= 0x1000'0000; Addr -= 0x100'0000) {
        void* Cand = ::mmap(reinterpret_cast<void*>(Addr), AllocSize, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (Cand != MAP_FAILED) {
          if (FEX::HLE::ReserveLow32HostRange) {
            FEX::HLE::ReserveLow32HostRange(reinterpret_cast<uintptr_t>(Cand), AllocSize);
          }
          P = Cand;
          break;
        }
      }
    }
    if (!P || (reinterpret_cast<uintptr_t>(P) >> 32) != 0) {
      fprintf(stderr, "FEX FATAL: libwayland-client-host could not allocate low-4GB metadata arena\n");
      std::abort();
    }
    Pool = static_cast<uint8_t*>(P);
    PoolCap = AllocSize;
    AlignedOff = 0;
  }
  void* Ret = Pool + AlignedOff;
  PoolOff = AlignedOff + Size;
  return Ret;
}

uint32_t WaylandInternLow32String(const char* Str) {
  if (!Str) {
    return 0;
  }
  static std::mutex StrMutex;
  static std::unordered_map<std::string, uint32_t> Interned;
  std::lock_guard lk {StrMutex};
  std::string Key {Str};
  if (auto It = Interned.find(Key); It != Interned.end()) {
    return It->second;
  }
  char* Copy = static_cast<char*>(WaylandLow32Alloc(Key.size() + 1, 1));
  std::memcpy(Copy, Key.c_str(), Key.size() + 1);
  const uint32_t Addr = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(Copy));
  Interned.emplace(std::move(Key), Addr);
  return Addr;
}
} // namespace

#define FEX_WL_HANDLE_TOKEN(TYPE)                                                 \
  template<>                                                                      \
  struct host_layout<TYPE*> {                                                     \
    TYPE* data;                                                                   \
    explicit host_layout(const guest_layout<TYPE*>& guest)                        \
      : data(static_cast<TYPE*>(WaylandObjects.ForToken(guest.data))) {}          \
  };                                                                              \
  inline guest_layout<TYPE*> to_guest(const host_layout<TYPE*>& from) {           \
    return guest_layout<TYPE*> {.data = WaylandObjects.TokenFor(from.data)};      \
  }

FEX_WL_HANDLE_TOKEN(wl_proxy)
FEX_WL_HANDLE_TOKEN(wl_display)
FEX_WL_HANDLE_TOKEN(wl_surface)
FEX_WL_HANDLE_TOKEN(wl_event_queue)
#undef FEX_WL_HANDLE_TOKEN
#endif

template<>
struct guest_layout<wl_argument> {
#ifdef IS_32BIT_THUNK
  using type = uint32_t;
#else
  using type = wl_argument;
#endif
  type data;

  guest_layout& operator=(const wl_argument from) {
#ifdef IS_32BIT_THUNK
    data = from.u;
#else
    data = from;
#endif
    return *this;
  }
};

#include "thunkgen_host_libwayland-client.inl"

// Maps guest interface to host_interfaces
static std::unordered_map<guest_layout<const wl_interface>*, wl_interface*> guest_to_host_interface;

static wl_interface* get_proxy_interface(wl_proxy* proxy) {
  // wl_proxy is a private struct, but its first member is the wl_interface pointer
  return *reinterpret_cast<wl_interface**>(proxy);
}

static void assert_is_valid_host_interface(const wl_interface* interface) {
  // The 32-bit data layout of wl_interface differs from the 64-bit one due to
  // its pointer members. Our repacking code takes care of these differences.
  //
  // To ensure this indeed functions properly, a simple consistency check is
  // applied here: If any of the message counts are absurdly high, it means
  // data from pointer members leaked into other members.

  if ((uint32_t)interface->method_count >= 0x1000 || (uint32_t)interface->event_count >= 0x1000) {
    fprintf(stderr, "ERROR: Expected %p to be a host wl_interface, but it's not\n", interface);
    std::abort();
  }
}

#ifdef IS_32BIT_THUNK
static void assert_is_valid_guest_interface(guest_layout<const wl_interface*> guest_interface) {
  // Consistency check for expected data layout.
  // See assert_is_valid_host_interface for details

  const wl_interface* as_host_interface = (const wl_interface*)guest_interface.force_get_host_pointer();
  if ((uint32_t)as_host_interface->method_count < 0x1000 && (uint32_t)as_host_interface->event_count < 0x1000) {
    fprintf(stderr, "ERROR: Expected %p to be a guest wl_interface, but it's not\n", guest_interface.force_get_host_pointer());
    std::abort();
  }
}

static void repack_guest_wl_interface_to_host(guest_layout<const wl_interface*> guest_interface_ptr, wl_interface* host_interface) {
  auto& guest_interface = *guest_interface_ptr.get_pointer();
  static_assert(sizeof(guest_interface) == 24);

  *host_interface = host_layout<wl_interface> {guest_interface}.data;
  fex_apply_custom_repacking_entry(reinterpret_cast<host_layout<wl_interface>&>(*host_interface), guest_interface);
}

// Maps guest interface pointers to host pointers
static const wl_interface* lookup_wl_interface(guest_layout<const wl_interface*> interface) {
  // Used e.g. for wl_shm_pool_destroy
  if (interface.force_get_host_pointer() == nullptr) {
    return nullptr;
  }

  auto [host_interface_it, inserted] = guest_to_host_interface.emplace(interface.get_pointer(), nullptr);
  if (!inserted) {
    assert_is_valid_host_interface(host_interface_it->second);
    return host_interface_it->second;
  }

  assert_is_valid_guest_interface(interface);

  fprintf(stderr, "Unknown wayland interface %p, adding to registry\n", interface.get_pointer());

  host_interface_it->second = new wl_interface;
  wl_interface* host_interface = host_interface_it->second;
  repack_guest_wl_interface_to_host(interface, host_interface);
  return host_interface_it->second;
}

void fex_custom_repack_entry(host_layout<wl_interface>& into, const guest_layout<wl_interface>& from) {
  // NOTE: These arrays are complements to global symbols in the guest, so we
  //       never explicitly free this memory
  auto& host_interface = into.data;
  into.data.methods = new wl_message[into.data.method_count];
  into.data.events = new wl_message[into.data.event_count];

  memset((void*)host_interface.methods, 0, sizeof(wl_message) * host_interface.method_count);
  for (int i = 0; i < host_interface.method_count; ++i) {
    const auto& guest_method {from.data.methods.get_pointer()[i]};
    host_layout<wl_message> host_method {guest_method};
    fex_apply_custom_repacking_entry(host_method, guest_method);
    memcpy((void*)&host_interface.methods[i], &host_method, sizeof(host_method));
  }

  memset((void*)host_interface.events, 0, sizeof(wl_message) * host_interface.event_count);
  for (int i = 0; i < host_interface.event_count; ++i) {
    const auto& guest_event {from.data.events.get_pointer()[i]};
    host_layout<wl_message> host_event {guest_event};
    fex_apply_custom_repacking_entry(host_event, guest_event);
    memcpy((void*)&host_interface.events[i], &host_event, sizeof(host_event));
  }
}

bool fex_custom_repack_exit(guest_layout<wl_interface>&, const host_layout<wl_interface>&) {
  fprintf(stderr, "Should not be called: %s\n", __PRETTY_FUNCTION__);
  std::abort();
}
void fex_custom_repack_entry(host_layout<wl_message>& into, const guest_layout<wl_message>& from) {
  auto& host_method = into.data;
  auto num_types = std::ranges::count_if(std::string_view {host_method.signature}, [](char c) { return isalpha(static_cast<unsigned char>(c)); });
  if (num_types) {
    host_method.types = new const wl_interface*[num_types];
    for (int type = 0; type < num_types; ++type) {
      auto guest_interface_addr = from.data.types.get_pointer()[type];
      host_method.types[type] = guest_interface_addr.force_get_host_pointer() ? lookup_wl_interface(guest_interface_addr) : nullptr;
    }
  }
}
bool fex_custom_repack_exit(guest_layout<wl_message>&, const host_layout<wl_message>&) {
  fprintf(stderr, "Should not be called: %s\n", __PRETTY_FUNCTION__);
  std::abort();
}
#else
const wl_interface* lookup_wl_interface(guest_layout<const wl_interface*> interface) {
  return interface.force_get_host_pointer();
}
#endif

static wl_proxy* fexfn_impl_libwayland_client_wl_proxy_create(wl_proxy* proxy, guest_layout<const wl_interface*> guest_interface_raw) {
  auto host_interface = lookup_wl_interface(guest_interface_raw);
  return fexldr_ptr_libwayland_client_wl_proxy_create(proxy, host_interface);
}

static uint32_t fexfn_impl_libwayland_client_wl_display_get_protocol_error(
    wl_display* display, guest_layout<const wl_interface**> interface_out_raw, uint32_t* id) {
  const wl_interface* host_iface = nullptr;
#ifdef IS_32BIT_THUNK
  auto* interface_out = reinterpret_cast<uint32_t*>(interface_out_raw.force_get_host_pointer());
#else
  auto** interface_out = interface_out_raw.force_get_host_pointer();
#endif
  uint32_t code = fexldr_ptr_libwayland_client_wl_display_get_protocol_error(
      display, interface_out ? &host_iface : nullptr, id);
  if (interface_out) {
    uintptr_t mapped = 0;
    for (const auto& [guest_ptr, host_ptr] : guest_to_host_interface) {
      if (host_ptr == host_iface) {
        mapped = reinterpret_cast<uintptr_t>(guest_ptr);
        break;
      }
    }
#ifdef IS_32BIT_THUNK
    *interface_out = static_cast<uint32_t>(mapped);
#else
    *interface_out = mapped ? reinterpret_cast<const wl_interface*>(mapped) : host_iface;
#endif
  }
  return code;
}

#define WL_CLOSURE_MAX_ARGS 20
static auto fex_wl_remap_argument_list(guest_layout<wl_argument*> args, const wl_message& message) {
#ifndef IS_32BIT_THUNK
  // Cast to host layout and return as std::span
  wl_argument* host_args = host_layout<wl_argument*> {args}.data;
  return std::span<wl_argument, WL_CLOSURE_MAX_ARGS> {host_args, WL_CLOSURE_MAX_ARGS};
#else
  // Return a new array of elements zero-extended to 64-bit, translating object
  // tokens ('o') back to real host wl_object* pointers.
  std::array<wl_argument, WL_CLOSURE_MAX_ARGS> host_args {};
  const char* sig = message.signature ? message.signature : "";
  int i = 0;
  for (; *sig && i < WL_CLOSURE_MAX_ARGS; ++sig) {
    if (!isalpha(static_cast<unsigned char>(*sig))) {
      continue;
    }
    const uint32_t raw = args.get_pointer()[i].data;
    if (*sig == 'o') {
      host_args[i].o = static_cast<wl_object*>(WaylandObjects.ForToken(raw));
    } else {
      std::memset(&host_args[i], 0, sizeof(host_args[i]));
      std::memcpy(&host_args[i], &raw, sizeof(raw));
    }
    ++i;
  }
  return host_args;
#endif
}

extern "C" void fexfn_impl_libwayland_client_wl_proxy_marshal_array(wl_proxy* proxy, uint32_t opcode, guest_layout<wl_argument*> args) {
  auto host_args = fex_wl_remap_argument_list(args, get_proxy_interface(proxy)->methods[opcode]);
  fexldr_ptr_libwayland_client_wl_proxy_marshal_array(proxy, opcode, host_args.data());
}

static wl_proxy* fex_wl_proxy_marshal_array(wl_proxy* proxy, uint32_t opcode, guest_layout<wl_argument*> args,
                                            guest_layout<const wl_interface*> guest_interface,
                                            bool constructor, // Call the _constructor variant of the native wayland function
                                            std::optional<uint32_t> version, std::optional<uint32_t> flags) {
  auto interface = lookup_wl_interface(guest_interface);

  assert_is_valid_host_interface(get_proxy_interface(proxy));

  auto host_args = fex_wl_remap_argument_list(args, get_proxy_interface(proxy)->methods[opcode]);

  if (false) {
  } else if (!constructor && !version && !flags) {
    return nullptr;
  } else if (!constructor && version && flags) {
    // wl_proxy_marshal_array_flags is only available starting from Wayland 1.19.91
#if WAYLAND_VERSION_MAJOR * 10000 + WAYLAND_VERSION_MINOR * 100 + WAYLAND_VERSION_MICRO >= 11991
    return fexldr_ptr_libwayland_client_wl_proxy_marshal_array_flags(proxy, opcode, interface, version.value(), flags.value(), host_args.data());
#else
    fprintf(stderr, "Host Wayland version is too old to support FEX thunking\n");
    __builtin_trap();
#endif
  } else if (constructor && version && !flags) {
    return fexldr_ptr_libwayland_client_wl_proxy_marshal_array_constructor_versioned(proxy, opcode, host_args.data(), interface, version.value());
  } else if (constructor && !version && !flags) {
    return fexldr_ptr_libwayland_client_wl_proxy_marshal_array_constructor(proxy, opcode, host_args.data(), interface);
  } else {
    fprintf(stderr, "Invalid configuration\n");
    __builtin_trap();
  }
}

extern "C" wl_proxy* fexfn_impl_libwayland_client_wl_proxy_marshal_array_constructor_versioned(
  wl_proxy* proxy, uint32_t opcode, guest_layout<wl_argument*> args, guest_layout<const wl_interface*> interface, uint32_t version) {
  return fex_wl_proxy_marshal_array(proxy, opcode, args, interface, true, version, std::nullopt);
}

extern "C" wl_proxy* fexfn_impl_libwayland_client_wl_proxy_marshal_array_constructor(
  wl_proxy* proxy, uint32_t opcode, guest_layout<wl_argument*> args, guest_layout<const wl_interface*> interface) {
  return fex_wl_proxy_marshal_array(proxy, opcode, args, interface, true, std::nullopt, std::nullopt);
}

extern "C" wl_proxy* fexfn_impl_libwayland_client_wl_proxy_marshal_array_flags(wl_proxy* proxy, uint32_t opcode,
                                                                               guest_layout<const wl_interface*> interface, uint32_t version,
                                                                               uint32_t flags, guest_layout<wl_argument*> args) {
  return fex_wl_proxy_marshal_array(proxy, opcode, args, interface, false, version, flags);
}

// Variant of CallbackUnpack::CallGuestPtr that relocates a wl_array parameter
// for 32-bit guests. Relocating this parameter is required since it may
// reference inaccessible memory regions (presumably due to pointing to data
// on the host stack).
#ifndef IS_32BIT_THUNK
template<typename Result, typename... Args>
const auto CallGuestPtrWithWaylandArray = CallbackUnpack<Result(Args..., wl_array*)>::CallGuestPtr;
#else
template<typename Result, typename... Args>
static auto CallGuestPtrWithWaylandArray(Args... args, wl_array* array) -> Result {
  GuestcallInfo* guestcall;
  LOAD_INTERNAL_GUESTPTR_VIA_CUSTOM_ABI(guestcall);

  using PackedArgumentsType = PackedArguments<Result, guest_layout<Args>..., guest_layout<wl_array*>>;

  GuestStackBumpAllocator GuestStack;

  guest_layout<wl_array*> guest_array_ptr {.data = 0};
  if (array) {
    uint32_t guest_data_ptr = 0;
    if (array->size > 0 && array->data) {
      uintptr_t host_data = reinterpret_cast<uintptr_t>(array->data);
      if ((host_data >> 32) == 0) {
        guest_data_ptr = static_cast<uint32_t>(host_data);
      } else {
        void* copied = WaylandLow32Alloc(array->size, 8);
        std::memcpy(copied, array->data, array->size);
        guest_data_ptr = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(copied));
      }
    }
    guest_layout<wl_array> relocated {};
    relocated.data.size.data = static_cast<uint32_t>(array->size);
    relocated.data.alloc.data = static_cast<uint32_t>(array->alloc);
    relocated.data.data.data = guest_data_ptr;
    auto* guest_array = GuestStack.New<guest_layout<wl_array>>(relocated);
    guest_array_ptr.data = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(guest_array));
  }

  auto& packed_args = *GuestStack.New<PackedArgumentsType>(to_guest(to_host_layout(args))..., guest_array_ptr);

  guestcall->CallCallback(guestcall->GuestUnpacker, guestcall->GuestTarget, &packed_args);

  if constexpr (!std::is_void_v<Result>) {
    return packed_args.rv;
  }
}
#endif

// See wayland-util.h for documentation on protocol message signatures
template<char>
struct ArgType;
template<>
struct ArgType<'s'> {
  using type = const char*;
};
template<>
struct ArgType<'u'> {
  using type = uint32_t;
};
template<>
struct ArgType<'i'> {
  using type = int32_t;
};
template<>
struct ArgType<'o'> {
  using type = wl_proxy*;
};
template<>
struct ArgType<'n'> {
  using type = wl_proxy*;
};
template<>
struct ArgType<'a'> {
  using type = wl_array*;
};
template<>
struct ArgType<'f'> {
  using type = wl_fixed_t;
};
template<>
struct ArgType<'h'> {
  using type = int32_t;
}; // fd?

template<char... Signature>
static void WaylandFinalizeHostTrampolineForGuestListener(void (*callback)()) {
  using cb = void(void*, wl_proxy*, typename ArgType<Signature>::type...);
  FinalizeHostTrampolineForGuestFunction((cb*)callback);
}

extern "C" int
fexfn_impl_libwayland_client_wl_proxy_add_listener(struct wl_proxy* proxy, guest_layout<void (**)(void)> callback_table_raw, void* data) {
  auto interface = get_proxy_interface(proxy);

  assert_is_valid_host_interface(interface);

  auto callback_table = callback_table_raw.force_get_host_pointer();

  for (int i = 0; i < interface->event_count; ++i) {
    auto signature_view = std::string_view {interface->events[i].signature};

    // A leading number indicates the minimum protocol version
    uint32_t since_version = 0;
    auto [ptr, res] = std::from_chars(signature_view.begin(), signature_view.end(), since_version, 10);
    auto signature = std::string {signature_view.substr(ptr - signature_view.begin())};

    // ? just indicates that the argument may be null, so it doesn't change the signature
    signature.erase(std::remove(signature.begin(), signature.end(), '?'), signature.end());

    auto callback = callback_table[i];

    if (signature == "") {
      // E.g. xdg_toplevel::close
      WaylandFinalizeHostTrampolineForGuestListener<>(callback);
    } else if (signature == "a") {
      // E.g. xdg_toplevel::wm_capabilities
      FEX::HLE::FinalizeHostTrampolineForGuestFunction((FEX::HLE::HostToGuestTrampolinePtr*)callback,
                                                       (void*)CallGuestPtrWithWaylandArray<void, void*, wl_proxy*>);
    } else if (signature == "f") {
      WaylandFinalizeHostTrampolineForGuestListener<'f'>(callback);
    } else if (signature == "hu") {
      // E.g. zwp_linux_dmabuf_feedback_v1::format_table
      WaylandFinalizeHostTrampolineForGuestListener<'h', 'u'>(callback);
    } else if (signature == "i") {
      // E.g. wl_output_listener::scale
      WaylandFinalizeHostTrampolineForGuestListener<'i'>(callback);
    } else if (signature == "if") {
      // E.g. wl_touch_listener::orientation
      WaylandFinalizeHostTrampolineForGuestListener<'i', 'f'>(callback);
    } else if (signature == "iff") {
      // E.g. wl_touch_listener::shape
      WaylandFinalizeHostTrampolineForGuestListener<'i', 'f', 'f'>(callback);
    } else if (signature == "ii") {
      // E.g. xdg_toplevel::configure_bounds
      WaylandFinalizeHostTrampolineForGuestListener<'i', 'i'>(callback);
    } else if (signature == "iu") {
      WaylandFinalizeHostTrampolineForGuestListener<'i', 'u'>(callback);
    } else if (signature == "iia") {
      // E.g. xdg_toplevel::configure
      FEX::HLE::FinalizeHostTrampolineForGuestFunction((FEX::HLE::HostToGuestTrampolinePtr*)callback,
                                                       (void*)CallGuestPtrWithWaylandArray<void, void*, wl_proxy*, int32_t, int32_t>);
    } else if (signature == "iiii") {
      WaylandFinalizeHostTrampolineForGuestListener<'i', 'i', 'i', 'i'>(callback);
    } else if (signature == "iiiiissi") {
      // E.g. wl_output_listener::geometry
      WaylandFinalizeHostTrampolineForGuestListener<'i', 'i', 'i', 'i', 'i', 's', 's', 'i'>(callback);
    } else if (signature == "n") {
      // E.g. wl_data_device_listener::data_offer
      WaylandFinalizeHostTrampolineForGuestListener<'n'>(callback);
    } else if (signature == "o") {
      // E.g. wl_data_device_listener::selection
      WaylandFinalizeHostTrampolineForGuestListener<'o'>(callback);
    } else if (signature == "u") {
      // E.g. wl_registry::global_remove
      WaylandFinalizeHostTrampolineForGuestListener<'u'>(callback);
    } else if (signature == "uff") {
      // E.g. wl_pointer_listener::motion
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'f', 'f'>(callback);
    } else if (signature == "uffff") {
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'f', 'f', 'f', 'f'>(callback);
    } else if (signature == "uhu") {
      // E.g. wl_keyboard_listener::keymap
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'h', 'u'>(callback);
    } else if (signature == "ui") {
      // E.g. wl_pointer_listener::axis_discrete
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'i'>(callback);
    } else if (signature == "uiff") {
      // E.g. wl_touch_listener::motion
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'i', 'f', 'f'>(callback);
    } else if (signature == "uiii") {
      // E.g. wl_output_listener::mode
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'i', 'i', 'i'>(callback);
    } else if (signature == "uiiii") {
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'i', 'i', 'i', 'i'>(callback);
    } else if (signature == "uo") {
      // E.g. wl_pointer_listener::leave
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'o'>(callback);
    } else if (signature == "uoa") {
      // E.g. wl_keyboard_listener::enter
      FEX::HLE::FinalizeHostTrampolineForGuestFunction((FEX::HLE::HostToGuestTrampolinePtr*)callback,
                                                       (void*)CallGuestPtrWithWaylandArray<void, void*, wl_proxy*, uint32_t, wl_surface*>);
    } else if (signature == "uoff") {
      // E.g. wl_pointer_listener::enter
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'o', 'f', 'f'>(callback);
    } else if (signature == "uoffo") {
      // E.g. wl_data_device_listener::enter
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'o', 'f', 'f', 'o'>(callback);
    } else if (signature == "uoo") {
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'o', 'o'>(callback);
    } else if (signature == "us") {
      WaylandFinalizeHostTrampolineForGuestListener<'u', 's'>(callback);
    } else if (signature == "uss") {
      WaylandFinalizeHostTrampolineForGuestListener<'u', 's', 's'>(callback);
    } else if (signature == "usu") {
      // E.g. wl_registry::global
      WaylandFinalizeHostTrampolineForGuestListener<'u', 's', 'u'>(callback);
    } else if (signature == "uu") {
      // E.g. wl_pointer_listener::axis_stop
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'u'>(callback);
    } else if (signature == "uuf") {
      // E.g. wl_pointer_listener::axis
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'u', 'f'>(callback);
    } else if (signature == "uui") {
      // E.g. wl_touch_listener::up
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'u', 'i'>(callback);
    } else if (signature == "uuoiff") {
      // E.g. wl_touch_listener::down
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'u', 'o', 'i', 'f', 'f'>(callback);
    } else if (signature == "uuou") {
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'u', 'o', 'u'>(callback);
    } else if (signature == "uuu") {
      // E.g. zwp_linux_dmabuf_v1::modifier
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'u', 'u'>(callback);
    } else if (signature == "uuuu") {
      // E.g. wl_pointer_listener::button
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'u', 'u', 'u'>(callback);
    } else if (signature == "uuuuu") {
      // E.g. wl_keyboard_listener::modifiers
      WaylandFinalizeHostTrampolineForGuestListener<'u', 'u', 'u', 'u', 'u'>(callback);
    } else if (signature == "s") {
      // E.g. wl_seat::name
      WaylandFinalizeHostTrampolineForGuestListener<'s'>(callback);
    } else if (signature == "sii") {
      // E.g. zwp_text_input_v3::preedit_string
      WaylandFinalizeHostTrampolineForGuestListener<'s', 'i', 'i'>(callback);
    } else if (signature == "ss") {
      WaylandFinalizeHostTrampolineForGuestListener<'s', 's'>(callback);
    } else {
      // Newer wayland protocol versions may grow event signature characters
      // we have not added marshalling for yet.  Aborting was hostile to any
      // forward-compat client (e.g. Sway with experimental protocol extensions).
      // Log loudly and skip — the listener fails silently for that proxy event,
      // which matches what an older wayland-client.so would do on an unknown event.
      fprintf(stderr, "FEX: warning: unhandled wayland event signature \"%s\"; listener skipped for this event\n", signature.data());
      (void)0;
    }
  }

  // Pass the original function pointer table to the host wayland library. This ensures the table is valid until the listener is unregistered.
  return fexldr_ptr_libwayland_client_wl_proxy_add_listener(proxy, callback_table, data);
}

void fexfn_impl_libwayland_client_fex_wl_exchange_interface_pointer(guest_layout<wl_interface*> guest_interface_raw, const char* name) {
  auto& guest_interface = *guest_interface_raw.get_pointer();
  auto& host_interface = guest_to_host_interface[reinterpret_cast<guest_layout<const wl_interface>*>(&guest_interface)];
  host_interface = reinterpret_cast<wl_interface*>(dlsym(fexldr_ptr_libwayland_client_so, name));
  if (!host_interface && std::strcmp(name, "wl_fixes_interface") == 0) {
    static const wl_interface* kFixesTypes[] = {nullptr};
    static const wl_message kFixesMethods[] = {
      {"destroy", "", kFixesTypes},
      {"destroy_registry", "o", kFixesTypes},
    };
    static wl_interface kFallbackFixesInterface = {
      "wl_fixes", 1, 2, kFixesMethods, 0, nullptr,
    };
    host_interface = &kFallbackFixesInterface;
  }
  if (!host_interface) {
    fprintf(stderr, "Could not find host interface corresponding to %p (%s)\n", &guest_interface, name);
    std::abort();
  }

  // Wayland-client declares interface pointers as `const`, which makes LD put
  // them into the rodata section of the application itself instead of the
  // library. To copy the host information to them on startup, we must
  // temporarily disable write-protection on this data hence.
  // NOTE: This may span page boundaries, so up to 2 pages may need to be changed.
  // Use the host's actual page size (POWER kernels may use 64K pages, in
  // which case hardcoding 4K silently breaks mprotect on most addresses).
  static const uintptr_t kPageSize = static_cast<uintptr_t>(sysconf(_SC_PAGESIZE));
  static const uintptr_t kPageMask = kPageSize - 1;
  const auto source_addr = reinterpret_cast<uintptr_t>(guest_interface_raw.force_get_host_pointer());
  const auto page_begin = source_addr & ~kPageMask;
  const auto remap_size = ((source_addr & kPageMask) + sizeof(*guest_interface_raw.force_get_host_pointer()) > kPageSize) ? 2 * kPageSize : kPageSize;
  if (0 != mprotect((void*)page_begin, remap_size, PROT_READ | PROT_WRITE)) {
    fprintf(stderr, "ERROR: %s\n", strerror(errno));
    std::abort();
  }

#ifndef IS_32BIT_THUNK
  memcpy(&guest_interface, host_interface, sizeof(wl_interface));
#else
  static std::vector<std::pair<uint32_t*, const wl_interface*>> pending_type_slots;
  const uint32_t self_guest_addr = static_cast<uint32_t>(source_addr);
  for (const auto& [slot, target_host_iface] : pending_type_slots) {
    if (target_host_iface == host_interface) {
      *slot = self_guest_addr;
    }
  }

  auto resolve_or_defer_type = [&](uint32_t* slot, const wl_interface* target_host_iface) {
    if (!target_host_iface) {
      *slot = 0;
      return;
    }
    for (const auto& [known_guest_ptr, known_host_ptr] : guest_to_host_interface) {
      if (known_host_ptr == target_host_iface) {
        *slot = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(known_guest_ptr));
        return;
      }
    }
    *slot = 0;
    pending_type_slots.emplace_back(slot, target_host_iface);
  };

  auto populate_messages = [&](const wl_message* host_msgs, int count) -> uint32_t {
    if (count <= 0 || !host_msgs) {
      return 0;
    }
    auto* guest_msgs = static_cast<guest_layout<wl_message>*>(
        WaylandLow32Alloc(sizeof(guest_layout<wl_message>) * static_cast<size_t>(count), alignof(uint32_t)));
    for (int i = 0; i < count; ++i) {
      guest_msgs[i].data.name.data = WaylandInternLow32String(host_msgs[i].name);
      guest_msgs[i].data.signature.data = WaylandInternLow32String(host_msgs[i].signature);
      const int num_types = static_cast<int>(std::ranges::count_if(
          std::string_view {host_msgs[i].signature ? host_msgs[i].signature : ""},
          [](char c) { return isalpha(static_cast<unsigned char>(c)); }));
      if (num_types > 0 && host_msgs[i].types) {
        auto* guest_types = static_cast<uint32_t*>(
            WaylandLow32Alloc(sizeof(uint32_t) * static_cast<size_t>(num_types), alignof(uint32_t)));
        for (int t = 0; t < num_types; ++t) {
          resolve_or_defer_type(&guest_types[t], host_msgs[i].types[t]);
        }
        guest_msgs[i].data.types.data = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(guest_types));
      } else {
        guest_msgs[i].data.types.data = 0;
      }
    }
    return static_cast<uint32_t>(reinterpret_cast<uintptr_t>(guest_msgs));
  };

  guest_interface.data.name.data = WaylandInternLow32String(host_interface->name);
  guest_interface.data.version.data = host_interface->version;
  guest_interface.data.method_count.data = host_interface->method_count;
  guest_interface.data.methods.data = populate_messages(host_interface->methods, host_interface->method_count);
  guest_interface.data.event_count.data = host_interface->event_count;
  guest_interface.data.events.data = populate_messages(host_interface->events, host_interface->event_count);
#endif

  // TODO: Disabled until we ensure the interface data is indeed stored in rodata
  //  mprotect((void*)page_begin, remap_size, PROT_READ);
}

void fexfn_impl_libwayland_client_fex_wl_get_method_signature(wl_proxy* proxy, uint32_t opcode, char* out) {
  strcpy(out, get_proxy_interface(proxy)->methods[opcode].signature);
}

int fexfn_impl_libwayland_client_fex_wl_get_interface_event_count(wl_proxy* proxy) {
  return get_proxy_interface(proxy)->event_count;
}

void fexfn_impl_libwayland_client_fex_wl_get_interface_event_name(wl_proxy* proxy, int i, char* out) {
  strcpy(out, get_proxy_interface(proxy)->events[i].name);
}

void fexfn_impl_libwayland_client_fex_wl_get_interface_event_signature(wl_proxy* proxy, int i, char* out) {
  strcpy(out, get_proxy_interface(proxy)->events[i].signature);
}

uint64_t fexfn_impl_libwayland_client_fex_wl_get_proxy_interface_guest_ptr(wl_proxy* proxy) {
  const wl_interface* host_iface = get_proxy_interface(proxy);
  for (const auto& [guest_ptr, host_ptr] : guest_to_host_interface) {
    if (host_ptr == host_iface) {
      return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(guest_ptr));
    }
  }
#ifdef IS_32BIT_THUNK
  return 0;
#else
  return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(host_iface));
#endif
}

int fexfn_impl_libwayland_client_fex_wl_display_dispatch_timeout_ns(
    wl_display* display, wl_event_queue* queue, int has_timeout, int64_t tv_sec, int64_t tv_nsec) {
  struct timespec ts {};
  const struct timespec* ts_ptr = nullptr;
  if (has_timeout) {
    ts.tv_sec = static_cast<time_t>(tv_sec);
    ts.tv_nsec = static_cast<long>(tv_nsec);
    ts_ptr = &ts;
  }
  if (queue) {
    using fn_t = int (*)(wl_display*, wl_event_queue*, const struct timespec*);
    static auto fn = reinterpret_cast<fn_t>(dlsym(fexldr_ptr_libwayland_client_so, "wl_display_dispatch_queue_timeout"));
    if (fn) {
      return fn(display, queue, ts_ptr);
    }
    return fexldr_ptr_libwayland_client_wl_display_dispatch_queue(display, queue);
  }
  using fn_t = int (*)(wl_display*, const struct timespec*);
  static auto fn = reinterpret_cast<fn_t>(dlsym(fexldr_ptr_libwayland_client_so, "wl_display_dispatch_timeout"));
  if (fn) {
    return fn(display, ts_ptr);
  }
  return fexldr_ptr_libwayland_client_wl_display_dispatch(display);
}

EXPORTS(libwayland_client)
