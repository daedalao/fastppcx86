// SPDX-License-Identifier: MIT
#include <FEXCore/Utils/SpinWaitLock.h>
#include <catch2/catch_test_macros.hpp>
#include <atomic>
#include <chrono>
#include <thread>
#include <tuple>
#include <utility>

constexpr auto SleepAmount = std::chrono::milliseconds(250);

TEST_CASE("FutexSpin-Timed-8bit") {
  uint8_t Test {};

  auto now = std::chrono::high_resolution_clock::now();
  FEXCore::Utils::SpinWaitLock::Wait(&Test, 1, SleepAmount);
  auto end = std::chrono::high_resolution_clock::now();
  auto diff = end - now;

  // The futex spinwait needs to have slept for at /least/ the amount specified. It will always run slightly late.
  REQUIRE(std::chrono::duration_cast<std::chrono::nanoseconds>(diff) >= std::chrono::duration_cast<std::chrono::nanoseconds>(SleepAmount));
}

TEST_CASE("FutexSpin-Sleep-8bit") {
  constexpr auto SleepAmount = std::chrono::seconds(1);

  uint8_t Test {};
  std::atomic<uint8_t> ActualSpinLoop {};
  std::chrono::nanoseconds SleptAmount;

  std::thread t([&Test, &SleptAmount, &ActualSpinLoop]() {
    auto now = std::chrono::high_resolution_clock::now();
    ActualSpinLoop.store(1);
    FEXCore::Utils::SpinWaitLock::Wait(&Test, 1);
    auto end = std::chrono::high_resolution_clock::now();
    SleptAmount = end - now;
  });

  // Wait until the second thread lets us know to stop waiting sleeping.
  while (ActualSpinLoop.load() == 0)
    ;

  // sleep this thread for the sleep amount.
  std::this_thread::sleep_for(SleepAmount);

  // Set the futex
  FEXCore::Utils::SpinWaitLock::lock(&Test);

  // Wait for the thread to get done.
  t.join();

  // The futex spinwait needs to have slept for at /least/ the amount specified. It will always run slightly late.
  REQUIRE(SleptAmount >= std::chrono::duration_cast<std::chrono::nanoseconds>(SleepAmount));
}

TEST_CASE("FutexSpin-Timed-16bit") {
  uint16_t Test {};

  auto now = std::chrono::high_resolution_clock::now();
  FEXCore::Utils::SpinWaitLock::Wait(&Test, 1, SleepAmount);
  auto end = std::chrono::high_resolution_clock::now();
  auto diff = end - now;

  // The futex spinwait needs to have slept for at /least/ the amount specified. It will always run slightly late.
  REQUIRE(std::chrono::duration_cast<std::chrono::nanoseconds>(diff) >= std::chrono::duration_cast<std::chrono::nanoseconds>(SleepAmount));
}

TEST_CASE("FutexSpin-Timed-32bit") {
  uint32_t Test {};

  auto now = std::chrono::high_resolution_clock::now();
  FEXCore::Utils::SpinWaitLock::Wait(&Test, 1, SleepAmount);
  auto end = std::chrono::high_resolution_clock::now();
  auto diff = end - now;

  // The futex spinwait needs to have slept for at /least/ the amount specified. It will always run slightly late.
  REQUIRE(std::chrono::duration_cast<std::chrono::nanoseconds>(diff) >= std::chrono::duration_cast<std::chrono::nanoseconds>(SleepAmount));
}

TEST_CASE("FutexSpin-Timed-64bit") {
  uint64_t Test {};

  auto now = std::chrono::high_resolution_clock::now();
  FEXCore::Utils::SpinWaitLock::Wait(&Test, 1, SleepAmount);
  auto end = std::chrono::high_resolution_clock::now();
  auto diff = end - now;

  // The futex spinwait needs to have slept for at /least/ the amount specified. It will always run slightly late.
  REQUIRE(std::chrono::duration_cast<std::chrono::nanoseconds>(diff) >= std::chrono::duration_cast<std::chrono::nanoseconds>(SleepAmount));
}

#ifdef ARCHITECTURE_ppc64le
// A contended wait polls at very low SMT priority. When it ends -- because the
// value arrived, the timeout expired, or a contended lock was taken -- the
// thread must be back at the priority it entered with, not at a fixed level:
// Linux runs user threads at medium-low (3), and "restoring" with `or 2,2,2`
// left them at medium (4) until their next system call. Nothing between the
// wait and the read may make a system call, because every system call resets
// the priority to 3 and would hide the leak.
namespace {
uint64_t ThreadPriority() {
  uint64_t PPR;
  __asm volatile("mfspr %0, 896" : "=r"(PPR));
  return (PPR >> 50) & 7;
}

template<typename WaitFn, typename ReleaseFn>
std::pair<uint64_t, uint64_t> PriorityAroundContendedWait(bool EnterAtMedium, WaitFn&& Wait, ReleaseFn&& Release) {
  std::atomic<bool> Armed {};
  std::thread Waker([&] {
    while (!Armed.load()) {
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    Release();
  });
  if (EnterAtMedium) {
    __asm volatile("or 2,2,2" ::: "memory");
  } else {
    __asm volatile("or 6,6,6" ::: "memory");
  }
  const auto Before = ThreadPriority();
  Armed.store(true);
  Wait();
  const auto After = ThreadPriority();
  Waker.join();
  return {Before, After};
}
} // namespace

TEST_CASE("FutexSpin-PPR-Restored") {
  for (const bool EnterAtMedium : {false, true}) {
    const uint64_t Entry = EnterAtMedium ? 4 : 3;
    CAPTURE(Entry);

    uint32_t Futex32 {};
    auto [Before, After] = PriorityAroundContendedWait(
      EnterAtMedium, [&] { FEXCore::Utils::SpinWaitLock::Wait(&Futex32, 1U); },
      [&] { std::atomic_ref<uint32_t>(Futex32).store(1); });
    REQUIRE(Before == Entry);
    CHECK(After == Entry);

    Futex32 = 0;
    bool Released {};
    std::tie(Before, After) = PriorityAroundContendedWait(
      EnterAtMedium, [&] { Released = FEXCore::Utils::SpinWaitLock::Wait(&Futex32, 1U, std::chrono::seconds(2)); },
      [&] { std::atomic_ref<uint32_t>(Futex32).store(1); });
    REQUIRE(Released);
    CHECK(After == Entry);

    uint64_t Futex64 {};
    bool TimedOut {};
    std::tie(Before, After) = PriorityAroundContendedWait(
      EnterAtMedium, [&] { TimedOut = !FEXCore::Utils::SpinWaitLock::Wait(&Futex64, 1UL, std::chrono::milliseconds(2)); }, [] {});
    REQUIRE(TimedOut);
    CHECK(After == Entry);

    uint32_t Lock {1};
    std::tie(Before, After) = PriorityAroundContendedWait(
      EnterAtMedium, [&] { FEXCore::Utils::SpinWaitLock::lock(&Lock); }, [&] { FEXCore::Utils::SpinWaitLock::unlock(&Lock); });
    FEXCore::Utils::SpinWaitLock::unlock(&Lock);
    CHECK(After == Entry);
  }
}
#endif
