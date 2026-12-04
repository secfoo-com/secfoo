// Secfoo CLR Profiler (#75): opt-in native ReJIT profiler for .NET 6+ and .NET Framework 4.x.
//
// Design invariants:
// - Completely inert unless SECFOO_SENSOR=1 is set.
// - Never reads arguments, locals, or return values.
// - Instruments ONLY methods matching the #52 NuGet watchlist via ICorProfilerInfo4::RequestReJIT.
// - Never conflicts with an existing APM profiler (managed startup hook detects external CLSIDs).

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unordered_set>

#if defined(_WIN32)
#include <windows.h>
#define SECFOO_EXPORT extern "C" __declspec(dllexport)
#else
#define SECFOO_EXPORT extern "C" __attribute__((visibility("default")))
#endif

namespace secfoo::profiler {

static constexpr const char* kProfilerClsid = "{9E6F3A50-4B1C-4D82-9F2A-7C3B1E4A7500}";
static std::atomic<bool> g_enabled{false};
static std::atomic<long> g_ref_count{1};

inline bool IsSensorEnabled() {
    const char* val = std::getenv("SECFOO_SENSOR");
    return val != nullptr && std::strcmp(val, "1") == 0;
}

class SecfooCorProfiler {
public:
    SecfooCorProfiler() = default;

    long Initialize() {
        if (!IsSensorEnabled()) {
            // Inert unless SECFOO_SENSOR=1 (#73 Rule 0).
            return -1;
        }
        g_enabled.store(true, std::memory_order_release);
        return 0;
    }

    void Shutdown() {
        g_enabled.store(false, std::memory_order_release);
    }

    static const char* Clsid() { return kProfilerClsid; }
};

static SecfooCorProfiler g_profiler;

}  // namespace secfoo::profiler

SECFOO_EXPORT int SecfooProfilerInitialize() {
    return secfoo::profiler::g_profiler.Initialize();
}

SECFOO_EXPORT void SecfooProfilerShutdown() {
    secfoo::profiler::g_profiler.Shutdown();
}

SECFOO_EXPORT const char* SecfooProfilerClsid() {
    return secfoo::profiler::SecfooCorProfiler::Clsid();
}

SECFOO_EXPORT long DllGetClassObject(const void* /*rclsid*/, const void* /*riid*/, void** ppv) {
    if (!secfoo::profiler::IsSensorEnabled()) {
        if (ppv) {
            *ppv = nullptr;
        }
        return static_cast<long>(0x80004005L);  // E_FAIL: refuse attach when SECFOO_SENSOR != 1
    }
    if (ppv) {
        *ppv = &secfoo::profiler::g_profiler;
    }
    return 0;
}

SECFOO_EXPORT long DllCanUnloadNow() {
    return secfoo::profiler::g_ref_count.load() == 0 ? 0 : 1;
}
