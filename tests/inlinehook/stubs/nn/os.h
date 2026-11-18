#pragma once

#include <cstdint>

namespace nn::os {
struct MutexType {};
using CpuRegister = uint64_t;

struct FpuRegister {
    uint8_t bytes[16];
};

inline void InitializeMutex(MutexType*, bool, int) {}
inline void LockMutex(MutexType*) {}
inline void UnlockMutex(MutexType*) {}
}
