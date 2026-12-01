/*
$info$
tags: thunklibs|Vulkan
$end_info$
*/

#define VK_USE_64_BIT_PTR_DEFINES 0

#define VK_USE_PLATFORM_XLIB_XRANDR_EXT
#define VK_USE_PLATFORM_XLIB_KHR
#define VK_USE_PLATFORM_XCB_KHR
#define VK_USE_PLATFORM_WAYLAND_KHR
#include <vulkan/vulkan.h>

#include "common/Guest.h"

#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

#include "thunkgen_guest_libvulkan.inl"

extern "C" {

// Maps Vulkan API function names to the address of a guest function which is
// linked to the corresponding host function pointer
const std::unordered_map<std::string_view, uintptr_t /* guest function address */> HostPtrInvokers = std::invoke([]() {
#define PAIR(name, unused) Ret[#name] = reinterpret_cast<uintptr_t>(GetCallerForHostFunction(name));
  std::unordered_map<std::string_view, uintptr_t> Ret;
  FOREACH_internal_SYMBOL(PAIR);
  return Ret;
#undef PAIR
});

// This variable controls the behavior of vkGetDevice/InstanceProcAddr for functions we don't know the signature of:
// - if false (default), we return a nullptr (since the application might have a fallback code path)
// - if true, we return a stub function that fatally errors upon being called
//
// FEX_VK_TRAP_UNKNOWN=1 turns this on as a DIAGNOSTIC. The thunk covers only
// part of the API on 32-bit, so a client like DXVK gets null for hundreds of
// entry points. Most of those it merely probes and never calls - it has
// fallbacks - but the few it genuinely requires turn into a silent hang far
// from the cause (observed with Portal 2: every thread parked in futex_wait,
// no window, no further output).
//
// With this set, the first such call traps and names the function, which is
// what tells you which entry points actually need implementing rather than
// guessing among everything that came back null.
static const bool stub_unknown_functions = getenv("FEX_VK_TRAP_UNKNOWN") != nullptr;

// Names of the functions we handed back a trapping stub for, so the trap can
// report which one was called rather than a bare address.
static std::unordered_map<uintptr_t, std::string>& StubbedFunctionNames() {
  static std::unordered_map<uintptr_t, std::string> Map;
  return Map;
}
static std::mutex StubbedFunctionNamesMutex;

// Fatally erroring function with a thunk-like interface. This is used as a placeholder for unknown Vulkan functions
[[noreturn]]
static void FatalError(void* raw_args) {
  auto called_function = reinterpret_cast<PackedArguments<void, uintptr_t>*>(raw_args)->a0;
  const char* Name = "<unknown>";
  {
    std::lock_guard lk {StubbedFunctionNamesMutex};
    auto& Map = StubbedFunctionNames();
    if (auto It = Map.find(called_function); It != Map.end()) {
      Name = It->second.c_str();
    }
  }
  fprintf(stderr, "FATAL: Called unimplemented Vulkan function %s (address %p)\n", Name, reinterpret_cast<void*>(called_function));
  __builtin_trap();
}

#ifdef IS_32BIT_THUNK
// Entry points that must dispatch through our own packed thunk rather than the
// generic host-function-pointer path.
//
// MakeGuestCallable normally links the pointer the loader handed back to
// GetCallerForHostFunction(name), so the call lands in
// GuestWrapperForHostFunction::Call on the host side. That wrapper marshals
// each parameter in isolation and never reaches fexfn_impl_*, so every
// hand-written host implementation is silently bypassed for any function DXVK
// obtained through vkGetInstanceProcAddr -- which is how DXVK obtains all of
// them.
//
// Two ways that showed up here (2026-08-08):
//   - vkGetPhysicalDeviceQueueFamilyProperties2: a count/array pair, whose
//     length lives in a parameter the wrapper never looks at. It repacked
//     element 0 and, on the count probe, walked a struct that was not there,
//     faulting on a read of 0xFFFFFFFF.
//   - vkCreateInstance: faulted on a null read at the same kind of edge.
// Both were reported by wine at the thunk's 0F 3F marker, because the guest PC
// parks there for the whole host call. That reads exactly like a failed thunk
// dispatch and is not one.
//
// The list comes from the generator (custom_host_impl functions), so adding a
// custom impl later does not silently reintroduce this.
static PFN_vkVoidFunction GuestThunkForCustomHostImpl(std::string_view name) {
#define CUSTOM_HOST_IMPL(fn)              \
  if (name == std::string_view {#fn}) {   \
    return (PFN_vkVoidFunction)fn;        \
  }
  FOREACH_custom_host_impl_SYMBOL(CUSTOM_HOST_IMPL)
#undef CUSTOM_HOST_IMPL
  return nullptr;
}
#endif

// FEX_VK_PROCADDR_TRACE=1 logs every successfully linked vkGet*ProcAddr
// resolution. That fires once per name per dispatch-table build, and clients
// like DXVK build a full table per instance AND per device — hundreds of
// stderr lines per startup — so it is opt-in diagnostics, not default output.
// The "Unknown Vulkan function" warning below stays unconditional: it flags a
// coverage gap, not normal operation.
static bool VkProcAddrTrace() {
  static const bool Enabled = getenv("FEX_VK_PROCADDR_TRACE") != nullptr;
  return Enabled;
}

static PFN_vkVoidFunction MakeGuestCallable(const char* origin, PFN_vkVoidFunction func, const char* name) {
  auto It = HostPtrInvokers.find(name);
  if (It == HostPtrInvokers.end()) {
    fprintf(stderr, "%s: Unknown Vulkan function at address %p: %s\n", origin, func, name);
    if (stub_unknown_functions) {
      {
        // Remember the name so the trap can report which function was called.
        std::lock_guard lk {StubbedFunctionNamesMutex};
        StubbedFunctionNames().emplace(reinterpret_cast<uintptr_t>(func), name);
      }
      const auto StubHostPtrInvoker = CallHostFunction<FatalError, void>;
      LinkAddressToFunction((uintptr_t)func, reinterpret_cast<uintptr_t>(StubHostPtrInvoker));
      return func;
    }
    return nullptr;
  }
  if (VkProcAddrTrace()) {
    fprintf(stderr, "Linking address %p to host invoker %#zx\n", func, It->second);
  }
  LinkAddressToFunction((uintptr_t)func, It->second);
  return func;
}

PFN_vkVoidFunction vkGetDeviceProcAddr(VkDevice a_0, const char* a_1) {
  // 2026-05-14: bootstrap self-return.  Loaders commonly call this with the
  // name "vkGetDeviceProcAddr" or "vkGetInstanceProcAddr" to populate their
  // dispatch tables.  Return our own thunk so subsequent dispatches go
  // through the guest_layout-marshalling shim that we ARE.
  if (a_1 == std::string_view {"vkGetDeviceProcAddr"}) {
    return (PFN_vkVoidFunction)vkGetDeviceProcAddr;
  }
  if (a_1 == std::string_view {"vkGetInstanceProcAddr"}) {
    return (PFN_vkVoidFunction)vkGetInstanceProcAddr;
  }
  auto Ret = fexfn_pack_vkGetDeviceProcAddr(a_0, a_1);
  if (!Ret) {
    return nullptr;
  }
#ifdef IS_32BIT_THUNK
  // Ask the host first: a nullptr here still means "driver does not have it",
  // and only then do we substitute our own thunk for the ones the generic
  // path cannot marshal.
  if (auto Direct = GuestThunkForCustomHostImpl(a_1)) {
    return Direct;
  }
#endif
  return MakeGuestCallable(__FUNCTION__, Ret, a_1);
}

PFN_vkVoidFunction vkGetInstanceProcAddr(VkInstance a_0, const char* a_1) {
  if (a_1 == std::string_view {"vkGetDeviceProcAddr"}) {
    return (PFN_vkVoidFunction)vkGetDeviceProcAddr;
  }
  // 2026-05-14: the Vulkan loader spec allows (and several loaders do) calling
  // vkGetInstanceProcAddr with the name "vkGetInstanceProcAddr" to fetch a
  // pointer to itself -- either with a NULL instance (early bootstrap) or a
  // real one.  Without this case, MakeGuestCallable() couldn't find the name
  // in HostPtrInvokers (vkGetInstanceProcAddr isn't in the thunkgen FOREACH
  // list -- it IS the thunkgen entry point) and returned nullptr.  Loaders
  // then retried via dlsym(libvulkan, "vkGetInstanceProcAddr"), which looped
  // back through us; with the Vulkan host thunk enabled the recursion
  // accreted guest-stack frames until exhaustion.  Symptom: Steam, FTL, and
  // Grimrock all crashed on the same `stdx r3, r11, r0` push at stack bottom
  // with r3=0x671903 (the bit-identical return-RIP of the looping caller).
  if (a_1 == std::string_view {"vkGetInstanceProcAddr"}) {
    return (PFN_vkVoidFunction)vkGetInstanceProcAddr;
  }
  auto Ret = fexfn_pack_vkGetInstanceProcAddr(a_0, a_1);
  if (!Ret) {
    return nullptr;
  }
#ifdef IS_32BIT_THUNK
  // Ask the host first: a nullptr here still means "driver does not have it",
  // and only then do we substitute our own thunk for the ones the generic
  // path cannot marshal.
  if (auto Direct = GuestThunkForCustomHostImpl(a_1)) {
    return Direct;
  }
#endif
  return MakeGuestCallable(__FUNCTION__, Ret, a_1);
}
}

static int GuestXcbSyncHelper(void* raw_conn) {
  auto* conn = reinterpret_cast<xcb_connection_t*>(raw_conn);
  if (!conn) {
    return 0;
  }
  static void* libxcb = dlopen("libxcb.so.1", RTLD_LAZY);
  if (!libxcb) {
    return 0;
  }
  static auto fn_focus = reinterpret_cast<decltype(&xcb_get_input_focus)>(dlsym(libxcb, "xcb_get_input_focus"));
  static auto fn_reply = reinterpret_cast<decltype(&xcb_get_input_focus_reply)>(dlsym(libxcb, "xcb_get_input_focus_reply"));
  if (fn_focus && fn_reply) {
    std::free(fn_reply(conn, fn_focus(conn), nullptr));
    return 1;
  }
  static auto fn_flush = reinterpret_cast<decltype(&xcb_flush)>(dlsym(libxcb, "xcb_flush"));
  return fn_flush ? fn_flush(conn) : 0;
}

void OnInit() {
  // TODO: Load libX11 on-demand instead
  void* libx11 = dlopen("libX11.so.6", RTLD_LAZY);
  fexfn_pack_Vulkan_SetGuestXSync((uintptr_t)dlsym(libx11, "XSync"), (uintptr_t)CallbackUnpack<decltype(XSync)>::Unpack);
  fexfn_pack_Vulkan_SetGuestXcbSync((uintptr_t)&GuestXcbSyncHelper, (uintptr_t)CallbackUnpack<decltype(GuestXcbSyncHelper)>::Unpack);
  fexfn_pack_Vulkan_SetGuestXGetVisualInfo((uintptr_t)dlsym(libx11, "XGetVisualInfo"), (uintptr_t)CallbackUnpack<decltype(XGetVisualInfo)>::Unpack);
  fexfn_pack_Vulkan_SetGuestXDisplayString((uintptr_t)dlsym(libx11, "XDisplayString"), (uintptr_t)CallbackUnpack<decltype(XDisplayString)>::Unpack);

  // 2026-05-15 cross-arch callback registry: register CallbackUnpack<F>::Unpack
  // for every signature the host wrapper might see as an un-wrapped callback
  // (i.e. function pointers that flow through struct fields, ICD interface,
  // Vulkan layer chains, or any other path thunkgen doesn't annotate as a
  // callback parameter).  Steam (i686) hits VkResult(uint32_t*) first because
  // the Vulkan layer-chain dispatch table contains a PFN_vkEnumerateInstanceVersion
  // entry whose signature is exactly that.
  RegisterGuestCallbackUnpacker<VkResult(uint32_t*)>();
  RegisterGuestCallbackUnpacker<VkBool32(uint32_t*)>();
  RegisterGuestCallbackUnpacker<void(uint32_t*)>();

  // 2026-05-18 mirror libGL_Guest cross-arch registrations.  Mesa zink and
  // host-Vulkan-via-thunk paths pull these same generic signatures out of
  // Vulkan-side dispatch tables; without them the cross-arch fallback wrap
  // returns zero (FvjE/FvvE/FPKhjE patterns) and Mesa derefs the null
  // result.  Same set proven necessary for FTL libGL path; Grimrock zink
  // and Stardew .NET Core surface the same warnings.
  RegisterGuestCallbackUnpacker<void(unsigned int)>();
  RegisterGuestCallbackUnpacker<void()>();
  RegisterGuestCallbackUnpacker<const unsigned char*(unsigned int)>();
}

LOAD_LIB_INIT(libvulkan, OnInit)
