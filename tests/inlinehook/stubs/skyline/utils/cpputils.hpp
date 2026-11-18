#pragma once

#include <cstddef>
#include <cstdint>

#define PAGE_SIZE 0x1000
#define ALIGN_UP(value, alignment) (((value) + ((alignment) - 1)) & ~((alignment) - 1))
#define ALIGN_DOWN(value, alignment) ((value) & ~((alignment) - 1))
#define PACKED __attribute__((packed))

namespace skyline::utils {
inline uintptr_t g_MainTextAddr = 0;
}
