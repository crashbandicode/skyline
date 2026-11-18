#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <nn/os.h>

using u8 = uint8_t;
using u32 = uint32_t;
using u64 = uint64_t;
using Result = int32_t;

#define A64_MAX_BACKUPS (1024 * 2)
#define R_ERRORONFAIL(result) ((void)(result))
#define R_SUCCEEDED(result) ((result) == 0)
#define MAKERESULT(module, description) ((static_cast<Result>(module) << 16) | static_cast<Result>(description))

constexpr Result Module_Skyline = 0x1000;
constexpr Result SkylineError_InlineHookHandlerSizeInvalid = 0x1001;
constexpr Result SkylineError_InlineHookPoolExhausted = 0x1002;

struct Jit {
    void* rw_addr{};
    void* rx_addr{};
    size_t size{};
};

struct MemoryInfo {
    uintptr_t addr{};
    size_t size{};
    int type{};
};

constexpr int MemType_Unmapped = 0;

inline Result jitCreate(Jit*, void*, size_t) {
    return 0;
}

inline Result jitTransitionToWritable(Jit*) {
    return 0;
}

inline Result jitTransitionToExecutable(Jit*) {
    return 0;
}

inline Result svcQueryMemory(MemoryInfo*, u32*, uintptr_t) {
    return 0;
}

namespace skyline::inlinehook {
struct ControlledPages {
    void* rw;
    void* rx;

    ControlledPages(void* address, size_t) : rw(address), rx(address) {}
    void claim() {}
    void unclaim() {}
};
}

struct InlineCtx {
    nn::os::CpuRegister registers[31];
    nn::os::CpuRegister sp;
    nn::os::FpuRegister registers_f[32];
};

namespace skyline::logger {
struct Logger {
    void Log(const char*) {}

    template <typename... Args>
    void LogFormat(const char*, Args...) {}
};

inline Logger logger_instance;
inline Logger* s_Instance = &logger_instance;
}
