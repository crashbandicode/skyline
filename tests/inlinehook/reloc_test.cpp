#include <array>
#include <cerrno>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <inttypes.h>
#include <linux/memfd.h>
#include <string>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

#ifndef RELOC_TEST_SOURCE
#define RELOC_TEST_SOURCE "../../source/skyline/inlinehook/And64InlineHook.cpp"
#endif

#define __aarch64__ 1
#include RELOC_TEST_SOURCE
#undef __aarch64__

const void (*inlineHandlerStart)(void) = nullptr;
const void* inlineHandlerEnd = nullptr;
const void (*inlineHandlerImpl)(void) = nullptr;

namespace {

constexpr uintptr_t kArenaSize = 1ull << 30;
constexpr uintptr_t kPageSize = 0x1000;
constexpr uintptr_t kAliasDelta = 0x20000;
constexpr uintptr_t kInputPage = 0x20000000;
constexpr uint32_t kNop = 0xd503201fu;
constexpr uint32_t kBranchRegisterX17 = 0xd61f0220u;
constexpr uint32_t kSentinel = 0xa5a5a5a5u;
constexpr size_t kOutputCapacityWords = 128;

struct CheckResult {
    bool passed{};
    char detail[512]{};
};

CheckResult passf(const char* format, ...) {
    CheckResult result{};
    result.passed = true;
    va_list args;
    va_start(args, format);
    std::vsnprintf(result.detail, sizeof(result.detail), format, args);
    va_end(args);
    return result;
}

CheckResult failf(const char* format, ...) {
    CheckResult result{};
    va_list args;
    va_start(args, format);
    std::vsnprintf(result.detail, sizeof(result.detail), format, args);
    va_end(args);
    return result;
}

int64_t sign_extend(uint64_t value, unsigned bits) {
    const uint64_t sign = 1ull << (bits - 1);
    return static_cast<int64_t>((value ^ sign) - sign);
}

uintptr_t add_signed(uintptr_t address, int64_t offset) {
    return static_cast<uintptr_t>(static_cast<int64_t>(address) + offset);
}

uintptr_t page_floor(uintptr_t address) {
    return address & ~(kPageSize - 1);
}

class Arena {
  public:
    Arena() = default;

    Arena(const Arena&) = delete;
    Arena& operator=(const Arena&) = delete;

    ~Arena() {
        if (input_fd_ >= 0) close(input_fd_);
        if (fd_ >= 0) close(fd_);
        if (base_ != nullptr) munmap(base_, kArenaSize);
    }

    bool reserve() {
        void* mapped = mmap(nullptr, kArenaSize, PROT_NONE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (mapped == MAP_FAILED) return false;
        base_ = static_cast<uint8_t*>(mapped);
        return true;
    }

    uint8_t* at(uintptr_t offset) const {
        return base_ + offset;
    }

    bool map_anonymous_range(uintptr_t offset, size_t size) {
        if (size == 0 || offset >= kArenaSize || size > kArenaSize - offset) return false;
        const uintptr_t first = page_floor(offset);
        const uintptr_t last = page_floor(offset + size - 1);
        for (uintptr_t page = first; page <= last; page += kPageSize) {
            if (!map_anonymous_page(page)) return false;
        }
        return true;
    }

    bool map_trampoline(uintptr_t rx_page, uintptr_t rw_page) {
        fd_ = static_cast<int>(syscall(SYS_memfd_create, "inlinehook-reloc-test", MFD_CLOEXEC));
        if (fd_ < 0 || ftruncate(fd_, kPageSize) != 0) return false;
        return map_shared_page(rx_page, PROT_READ | PROT_EXEC, fd_) &&
               map_shared_page(rw_page, PROT_READ | PROT_WRITE, fd_);
    }

    bool map_input_aliases(uintptr_t rx_page, uintptr_t rw_page) {
        input_fd_ = static_cast<int>(syscall(SYS_memfd_create, "inlinehook-input-test", MFD_CLOEXEC));
        if (input_fd_ < 0 || ftruncate(input_fd_, kPageSize) != 0) return false;
        return map_shared_page(rx_page, PROT_READ | PROT_EXEC, input_fd_) &&
               map_shared_page(rw_page, PROT_READ | PROT_WRITE, input_fd_);
    }

  private:
    bool page_is_mapped(uintptr_t page) const {
        for (uintptr_t mapped : mapped_pages_) {
            if (mapped == page) return true;
        }
        return false;
    }

    bool map_anonymous_page(uintptr_t page) {
        if (page_is_mapped(page)) return true;
        void* wanted = base_ + page;
        void* mapped = mmap(wanted, kPageSize, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
        if (mapped == MAP_FAILED || mapped != wanted) return false;
        mapped_pages_.push_back(page);
        return true;
    }

    bool map_shared_page(uintptr_t page, int protection, int fd) {
        if (page >= kArenaSize || page_is_mapped(page)) return false;
        void* wanted = base_ + page;
        void* mapped = mmap(wanted, kPageSize, protection, MAP_SHARED | MAP_FIXED, fd, 0);
        if (mapped == MAP_FAILED || mapped != wanted) return false;
        mapped_pages_.push_back(page);
        return true;
    }

    uint8_t* base_{};
    int fd_{-1};
    int input_fd_{-1};
    std::vector<uintptr_t> mapped_pages_;
};

struct Fixture {
    Arena arena;
    uint32_t* input_rw{};
    uint32_t* input_rx{};
    uint32_t* out_rw{};
    uint32_t* out_rx{};
    int32_t count{};

    bool initialize(uintptr_t source_offset, uintptr_t output_offset, const std::vector<uint32_t>& words) {
        count = static_cast<int32_t>(words.size());
        const uintptr_t input_rx_page = page_floor(source_offset);
        const uintptr_t input_rw_page = input_rx_page + 0x10000;
        if (!arena.reserve() || input_rw_page >= kArenaSize ||
            !arena.map_input_aliases(input_rx_page, input_rw_page)) {
            return false;
        }

        const uintptr_t rx_page = page_floor(output_offset);
        const uintptr_t rw_page = rx_page + kAliasDelta;
        if (rw_page >= kArenaSize || !arena.map_trampoline(rx_page, rw_page)) return false;

        input_rx = reinterpret_cast<uint32_t*>(arena.at(source_offset));
        input_rw = reinterpret_cast<uint32_t*>(arena.at(source_offset + 0x10000));
        out_rx = reinterpret_cast<uint32_t*>(arena.at(output_offset));
        out_rw = reinterpret_cast<uint32_t*>(arena.at(output_offset + kAliasDelta));
        std::memset(out_rw, 0xa5, kOutputCapacityWords * sizeof(uint32_t));
        for (size_t i = 0; i < words.size(); ++i) input_rw[i] = words[i];
        return std::memcmp(input_rw, input_rx, words.size() * sizeof(uint32_t)) == 0;
    }

    bool fill_data(uintptr_t address, size_t size, uint8_t seed, std::array<uint8_t, 16>& expected) {
        if (!arena.map_anonymous_range(address, size)) return false;
        for (size_t i = 0; i < size; ++i) {
            expected[i] = static_cast<uint8_t>(seed + static_cast<uint8_t>(i * 17u));
            arena.at(address)[i] = expected[i];
        }
        return true;
    }

    size_t output_words() const {
        for (size_t i = 0; i < kOutputCapacityWords; ++i) {
            if (out_rx[i] == kSentinel) return i;
        }
        return kOutputCapacityWords;
    }
};

uintptr_t near_or_far_output(uintptr_t source, bool backward, bool far, bool plus4) {
    const bool output_above_source = backward ? far : !far;
    uintptr_t output = page_floor(source) + (output_above_source ? kPageSize : 0);
    if (!output_above_source) output -= kPageSize;
    output += source & (kPageSize - 1);
    if (plus4) output += 4;
    return output;
}

bool alias_matches(const Fixture& fixture, size_t words, char* detail, size_t detail_size) {
    if (words == 0 || words >= kOutputCapacityWords) {
        std::snprintf(detail, detail_size, "invalid output length=%zu", words);
        return false;
    }
    if (std::memcmp(fixture.out_rw, fixture.out_rx, words * sizeof(uint32_t)) != 0) {
        std::snprintf(detail, detail_size, "RW/RX trampoline aliases diverged");
        return false;
    }
    return true;
}

bool is_conditional(uint32_t word) {
    return (word & 0xff000010u) == 0x54000000u ||
           (word & 0x7f000000u) == 0x34000000u ||
           (word & 0x7f000000u) == 0x35000000u ||
           (word & 0x7f000000u) == 0x36000000u ||
           (word & 0x7f000000u) == 0x37000000u;
}

unsigned conditional_width(uint32_t word) {
    if ((word & 0xff000010u) == 0x54000000u ||
        (word & 0x7f000000u) == 0x34000000u ||
        (word & 0x7f000000u) == 0x35000000u) {
        return 19;
    }
    return 14;
}

uint32_t conditional_fields_mask(uint32_t word) {
    return conditional_width(word) == 19 ? 0xff00001fu : 0xfff8001fu;
}

uintptr_t decode_conditional_target(uintptr_t pc, uint32_t word) {
    const unsigned width = conditional_width(word);
    const uint64_t immediate = (word >> 5) & ((1u << width) - 1u);
    return add_signed(pc, sign_extend(immediate, width) * 4);
}

uintptr_t decode_branch_target(uintptr_t pc, uint32_t word) {
    return add_signed(pc, sign_extend(word & 0x03ffffffu, 26) * 4);
}

uintptr_t decode_literal_target(uintptr_t pc, uint32_t word) {
    return add_signed(pc, sign_extend((word >> 5) & 0x7ffffu, 19) * 4);
}

bool is_ldr_x17_literal(uint32_t word) {
    return (word & 0xff00001fu) == 0x58000011u;
}

bool read_u64(uintptr_t address, uint64_t& value) {
    std::memcpy(&value, reinterpret_cast<const void*>(address), sizeof(value));
    return true;
}

struct FlowResult {
    bool valid{};
    uintptr_t target{};
    char detail[128]{};
};

FlowResult follow_unconditional(uintptr_t pc, uintptr_t output_begin, uintptr_t output_end) {
    for (unsigned step = 0; step < 32; ++step) {
        if (pc < output_begin || pc >= output_end) return {true, pc, "left trampoline"};
        const uint32_t word = *reinterpret_cast<const uint32_t*>(pc);
        if (word == kNop) {
            pc += 4;
            continue;
        }
        if ((word & 0xfc000000u) == 0x14000000u) {
            pc = decode_branch_target(pc, word);
            continue;
        }
        if (is_ldr_x17_literal(word)) {
            const uintptr_t literal = decode_literal_target(pc, word);
            uint64_t target{};
            read_u64(literal, target);
            return {true, static_cast<uintptr_t>(target), "LDR X17/BR X17"};
        }
        if (word == 0x1000009eu) {
            pc += 4;
            continue;
        }
        return {false, 0, "unsupported fall-through instruction"};
    }
    return {false, 0, "fall-through exceeded instruction limit"};
}

int find_conditional(const Fixture& fixture, uint32_t original, size_t words) {
    const uint32_t fields = conditional_fields_mask(original);
    for (size_t i = 0; i < words; ++i) {
        const uint32_t candidate = fixture.out_rx[i];
        if (is_conditional(candidate) && (candidate & fields) == (original & fields)) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

bool is_conditional_long_fallback(uintptr_t pc) {
    const auto* words = reinterpret_cast<const uint32_t*>(pc);
    return words[1] == 0x14000005u && words[2] == 0x58000051u && words[3] == kBranchRegisterX17;
}

uintptr_t conditional_taken_target(uintptr_t pc, uint32_t word) {
    const uintptr_t encoded = decode_conditional_target(pc, word);
    if (encoded == pc + 8 && is_conditional_long_fallback(pc)) {
        uint64_t target{};
        read_u64(pc + 16, target);
        return static_cast<uintptr_t>(target);
    }
    return encoded;
}

CheckResult check_conditional_case(uint32_t word, uintptr_t source_offset, uintptr_t output_offset,
                                   int64_t original_displacement, bool expected_far) {
    Fixture fixture;
    if (!fixture.initialize(source_offset, output_offset, {word})) {
        return failf("could not map input/trampoline (errno=%d)", errno);
    }
    __fix_instructions(fixture.input_rw, fixture.input_rx, 1, fixture.out_rw, fixture.out_rx);
    const size_t words = fixture.output_words();
    char alias_detail[128]{};
    if (!alias_matches(fixture, words, alias_detail, sizeof(alias_detail))) {
        return failf("%s", alias_detail);
    }

    const int index = find_conditional(fixture, word, words);
    if (index < 0) return failf("emitted conditional not found; words=%zu", words);
    const uintptr_t pc = reinterpret_cast<uintptr_t>(fixture.out_rx + index);
    const uint32_t relocated = fixture.out_rx[index];
    if ((relocated & conditional_fields_mask(word)) != (word & conditional_fields_mask(word))) {
        return failf("condition/Rt/sf/bit fields changed: input=0x%08x output=0x%08x", word, relocated);
    }

    const bool long_fallback = is_conditional_long_fallback(pc);
    if (long_fallback != expected_far) {
        return failf("expected %s branch, emitted %s branch", expected_far ? "long" : "direct",
                     long_fallback ? "long" : "direct");
    }

    const uintptr_t expected_target =
        add_signed(reinterpret_cast<uintptr_t>(fixture.input_rx), original_displacement);
    const uintptr_t taken_target = conditional_taken_target(pc, relocated);
    if (taken_target != expected_target) {
        return failf("taken target=0x%llx expected original=0x%llx",
                     static_cast<unsigned long long>(taken_target),
                     static_cast<unsigned long long>(expected_target));
    }

    const uintptr_t output_begin = reinterpret_cast<uintptr_t>(fixture.out_rx);
    const uintptr_t output_end = output_begin + words * sizeof(uint32_t);
    const FlowResult not_taken =
        follow_unconditional(pc + 4, output_begin, output_end);
    const uintptr_t expected_fallthrough = reinterpret_cast<uintptr_t>(fixture.input_rx + 1);
    if (!not_taken.valid || not_taken.target != expected_fallthrough) {
        return failf("not-taken target=0x%llx expected fall-through=0x%llx (%s)",
                     static_cast<unsigned long long>(not_taken.target),
                     static_cast<unsigned long long>(expected_fallthrough), not_taken.detail);
    }
    return passf("%s target=0x%llx", long_fallback ? "long" : "direct",
                 static_cast<unsigned long long>(taken_target));
}

bool is_direct_branch(uint32_t word, uint32_t opcode) {
    return (word & 0xfc000000u) == opcode;
}

int first_non_nop(const Fixture& fixture, size_t words) {
    for (size_t i = 0; i < words; ++i) {
        if (fixture.out_rx[i] != kNop) return static_cast<int>(i);
    }
    return -1;
}

CheckResult check_branch_case(uint32_t word, uintptr_t source_offset, uintptr_t output_offset,
                              int64_t original_displacement, bool expected_far, uint32_t opcode) {
    Fixture fixture;
    if (!fixture.initialize(source_offset, output_offset, {word})) {
        return failf("could not map input/trampoline (errno=%d)", errno);
    }
    __fix_instructions(fixture.input_rw, fixture.input_rx, 1, fixture.out_rw, fixture.out_rx);
    const size_t words = fixture.output_words();
    char alias_detail[128]{};
    if (!alias_matches(fixture, words, alias_detail, sizeof(alias_detail))) {
        return failf("%s", alias_detail);
    }

    const int index = first_non_nop(fixture, words);
    if (index < 0) return failf("no emitted branch; words=%zu", words);
    const uintptr_t pc = reinterpret_cast<uintptr_t>(fixture.out_rx + index);
    const uint32_t emitted = fixture.out_rx[index];
    const uintptr_t expected_target =
        add_signed(reinterpret_cast<uintptr_t>(fixture.input_rx), original_displacement);
    uintptr_t actual_target{};
    bool long_fallback{};
    if (is_direct_branch(emitted, opcode)) {
        actual_target = decode_branch_target(pc, emitted);
    } else if (is_ldr_x17_literal(emitted)) {
        const uintptr_t literal = decode_literal_target(pc, emitted);
        uint64_t target{};
        read_u64(literal, target);
        actual_target = static_cast<uintptr_t>(target);
        long_fallback = true;
    } else {
        return failf("unsupported branch expansion starts with 0x%08x", emitted);
    }
    if (long_fallback != expected_far) {
        return failf("expected %s branch, emitted %s branch", expected_far ? "long" : "direct",
                     long_fallback ? "long" : "direct");
    }
    if (actual_target != expected_target) {
        return failf("target=0x%llx expected original=0x%llx",
                     static_cast<unsigned long long>(actual_target),
                     static_cast<unsigned long long>(expected_target));
    }
    return passf("%s target=0x%llx", long_fallback ? "long" : "direct",
                 static_cast<unsigned long long>(actual_target));
}

uint32_t make_conditional(uint32_t base, unsigned width, int64_t displacement) {
    const uint32_t immediate = static_cast<uint32_t>(displacement / 4) & ((1u << width) - 1u);
    const uint32_t immediate_mask = ((1u << width) - 1u) << 5;
    return (base & ~immediate_mask) | (immediate << 5);
}

uint32_t make_branch(uint32_t opcode, int64_t displacement) {
    return opcode | (static_cast<uint32_t>(displacement / 4) & 0x03ffffffu);
}

uint32_t make_adr(uint32_t rd, int64_t displacement) {
    const uint32_t immediate = static_cast<uint32_t>(displacement) & 0x1fffffu;
    return 0x10000000u | ((immediate & 3u) << 29) | (((immediate >> 2) & 0x7ffffu) << 5) | rd;
}

uint32_t make_adrp(uint32_t rd, int64_t pages) {
    const uint32_t immediate = static_cast<uint32_t>(pages) & 0x1fffffu;
    return 0x90000000u | ((immediate & 3u) << 29) | (((immediate >> 2) & 0x7ffffu) << 5) | rd;
}

int64_t decode_adr_immediate(uint32_t word) {
    const uint64_t immediate = (((word >> 5) & 0x7ffffu) << 2) | ((word >> 29) & 3u);
    return sign_extend(immediate, 21);
}

uintptr_t decode_adr_value(uintptr_t pc, uint32_t word) {
    return add_signed(pc, decode_adr_immediate(word));
}

uintptr_t decode_adrp_value(uintptr_t pc, uint32_t word) {
    return add_signed(page_floor(pc), decode_adr_immediate(word) * static_cast<int64_t>(kPageSize));
}

bool is_adr(uint32_t word) {
    return (word & 0x9f000000u) == 0x10000000u;
}

bool is_adrp(uint32_t word) {
    return (word & 0x9f000000u) == 0x90000000u;
}

bool is_load_literal(uint32_t word) {
    return (word & 0xbf000000u) == 0x18000000u ||
           (word & 0x3f000000u) == 0x1c000000u ||
           (word & 0xff000000u) == 0x98000000u;
}

struct MaterializedAddress {
    bool found{};
    bool inline_quad{};
    uintptr_t value{};
    uint32_t instruction{};
    size_t index{};
};

MaterializedAddress find_materialized_address(const Fixture& fixture, size_t words, bool for_adrp) {
    for (size_t i = 0; i < words; ++i) {
        const uintptr_t pc = reinterpret_cast<uintptr_t>(fixture.out_rx + i);
        const uint32_t word = fixture.out_rx[i];
        if (for_adrp ? is_adrp(word) : is_adr(word)) {
            return {true, false, for_adrp ? decode_adrp_value(pc, word) : decode_adr_value(pc, word), word, i};
        }
        if (is_load_literal(word) && ((word >> 30) & 3u) == 1u) {
            const uintptr_t literal = decode_literal_target(pc, word);
            const uintptr_t branch_pc = pc + 4;
            const uint32_t branch = *reinterpret_cast<const uint32_t*>(branch_pc);
            if ((branch & 0xfc000000u) == 0x14000000u) {
                uint64_t value{};
                read_u64(literal, value);
                return {true, true, static_cast<uintptr_t>(value), word, i};
            }
        }
    }
    return {};
}

CheckResult check_adr_case(uint32_t word, uintptr_t source_offset, uintptr_t output_offset,
                           int64_t original_displacement, bool expected_far, unsigned expected_rd) {
    Fixture fixture;
    if (!fixture.initialize(source_offset, output_offset, {word})) {
        return failf("could not map input/trampoline (errno=%d)", errno);
    }
    __fix_instructions(fixture.input_rw, fixture.input_rx, 1, fixture.out_rw, fixture.out_rx);
    const size_t words = fixture.output_words();
    char alias_detail[128]{};
    if (!alias_matches(fixture, words, alias_detail, sizeof(alias_detail))) {
        return failf("%s", alias_detail);
    }

    const MaterializedAddress address = find_materialized_address(fixture, words, false);
    if (!address.found) return failf("ADR materialization not found; words=%zu", words);
    const unsigned emitted_rd = address.instruction & 0x1fu;
    if (emitted_rd != expected_rd) {
        return failf("Rd changed: expected x%u, emitted x%u", expected_rd, emitted_rd);
    }
    if (address.inline_quad != expected_far) {
        return failf("expected %s ADR, emitted %s", expected_far ? "literal" : "re-encoded",
                     address.inline_quad ? "literal" : "re-encoded");
    }
    const uintptr_t expected =
        add_signed(reinterpret_cast<uintptr_t>(fixture.input_rx), original_displacement);
    if (address.value != expected) {
        return failf("materialized address=0x%llx expected=0x%llx",
                     static_cast<unsigned long long>(address.value),
                     static_cast<unsigned long long>(expected));
    }
    return passf("%s x%u value=0x%llx", address.inline_quad ? "literal" : "ADR", emitted_rd,
                 static_cast<unsigned long long>(address.value));
}

CheckResult check_adrp_case(uint32_t word, uintptr_t source_offset, uintptr_t output_offset,
                            uintptr_t expected_value_offset, bool expected_quad, unsigned expected_rd) {
    Fixture fixture;
    if (!fixture.initialize(source_offset, output_offset, {word})) {
        return failf("could not map input/trampoline (errno=%d)", errno);
    }
    __fix_instructions(fixture.input_rw, fixture.input_rx, 1, fixture.out_rw, fixture.out_rx);
    const size_t words = fixture.output_words();
    char alias_detail[128]{};
    if (!alias_matches(fixture, words, alias_detail, sizeof(alias_detail))) {
        return failf("%s", alias_detail);
    }

    const MaterializedAddress address = find_materialized_address(fixture, words, true);
    if (!address.found) return failf("ADRP materialization not found; words=%zu", words);
    const unsigned emitted_rd = address.instruction & 0x1fu;
    if (emitted_rd != expected_rd) {
        return failf("Rd changed: expected x%u, emitted x%u", expected_rd, emitted_rd);
    }
    if (address.inline_quad != expected_quad) {
        return failf("expected %s ADRP, emitted %s", expected_quad ? "literal" : "re-encoded",
                     address.inline_quad ? "literal" : "re-encoded");
    }
    const uintptr_t expected_value = reinterpret_cast<uintptr_t>(fixture.arena.at(expected_value_offset));
    if (address.value != expected_value) {
        return failf("materialized address=0x%llx expected=0x%llx",
                     static_cast<unsigned long long>(address.value),
                     static_cast<unsigned long long>(expected_value));
    }
    return passf("%s x%u value=0x%llx", address.inline_quad ? "literal" : "ADRP", emitted_rd,
                 static_cast<unsigned long long>(address.value));
}

struct LiteralKind {
    const char* name;
    uint32_t base;
    size_t access_size;
    uint32_t preserve_mask;
};

const LiteralKind kLiteralKinds[] = {
    {"ldr-w", 0x18000000u, 4, 0xc400001fu},
    {"ldr-x", 0x58000000u, 8, 0xc400001fu},
    {"ldr-s", 0x1c000000u, 4, 0xc400001fu},
    {"ldr-d", 0x5c000000u, 8, 0xc400001fu},
    {"ldr-q", 0x9c000000u, 16, 0xc400001fu},
    {"ldrsw", 0x98000000u, 4, 0xc400001fu},
};

uint32_t make_ldr_literal(const LiteralKind& kind, unsigned rt, int64_t displacement) {
    return kind.base | ((static_cast<uint32_t>(displacement / 4) & 0x7ffffu) << 5) | rt;
}

CheckResult check_literal_case(const LiteralKind& kind, uint32_t word, uintptr_t source_offset,
                               uintptr_t output_offset, uintptr_t target_offset, bool expected_far,
                               uint8_t data_seed) {
    Fixture fixture;
    if (!fixture.initialize(source_offset, output_offset, {word})) {
        return failf("could not map input/trampoline (errno=%d)", errno);
    }
    std::array<uint8_t, 16> expected_data{};
    if (!fixture.fill_data(target_offset, expected_data.size(), data_seed, expected_data)) {
        return failf("could not map literal data (errno=%d)", errno);
    }
    __fix_instructions(fixture.input_rw, fixture.input_rx, 1, fixture.out_rw, fixture.out_rx);
    const size_t words = fixture.output_words();
    char alias_detail[128]{};
    if (!alias_matches(fixture, words, alias_detail, sizeof(alias_detail))) {
        return failf("%s", alias_detail);
    }

    int index = -1;
    for (size_t i = 0; i < words; ++i) {
        const uint32_t candidate = fixture.out_rx[i];
        if (is_load_literal(candidate) && (candidate & 0x1fu) == (word & 0x1fu) &&
            (candidate & kind.preserve_mask) == (word & kind.preserve_mask)) {
            index = static_cast<int>(i);
            break;
        }
    }
    if (index < 0) return failf("relocated literal load not found; words=%zu", words);

    const uintptr_t pc = reinterpret_cast<uintptr_t>(fixture.out_rx + index);
    const uint32_t relocated = fixture.out_rx[index];
    const bool inline_copy = ((relocated >> 5) & 0x7ffffu) == 2u &&
                             index + 1 < static_cast<int>(words) &&
                             (fixture.out_rx[index + 1] & 0xfc000000u) == 0x14000000u;
    if (inline_copy != expected_far) {
        return failf("expected %s literal, emitted %s", expected_far ? "inline copy" : "near",
                     inline_copy ? "inline copy" : "near");
    }

    const uint32_t preserved = 0xc400001fu;
    if ((relocated & preserved) != (word & preserved)) {
        return failf("opc/bit26/Rt changed: input=0x%08x output=0x%08x", word, relocated);
    }

    uintptr_t actual_address{};
    if (inline_copy) {
        const uintptr_t data_address = decode_literal_target(pc, relocated);
        const uint32_t branch = fixture.out_rx[index + 1];
        const uintptr_t branch_pc = pc + 4;
        const uintptr_t after_data = decode_branch_target(branch_pc, branch);
        if (after_data <= data_address ||
            ((after_data - data_address) % sizeof(uint32_t)) != 0) {
            return failf("following B does not skip inline data");
        }
        const size_t inline_size = after_data - data_address;
        if (inline_size < kind.access_size || inline_size > 16) {
            return failf("inline data size=%zu cannot serve %zu-byte load",
                         inline_size, kind.access_size);
        }
        if (std::memcmp(reinterpret_cast<const void*>(data_address), expected_data.data(),
                        kind.access_size) != 0) {
            return failf("inline %zu-byte data differs from original target=0x%llx",
                         kind.access_size, static_cast<unsigned long long>(target_offset));
        }
        return passf("inline %zu-byte data, B skips %zu bytes", kind.access_size, inline_size);
    }

    actual_address = decode_literal_target(pc, relocated);
    const uintptr_t expected_address = reinterpret_cast<uintptr_t>(fixture.arena.at(target_offset));
    if (actual_address != expected_address) {
        return failf("literal address=0x%llx expected=0x%llx",
                     static_cast<unsigned long long>(actual_address),
                     static_cast<unsigned long long>(expected_address));
    }
    return passf("near %zu-byte load target=0x%llx", kind.access_size,
                 static_cast<unsigned long long>(actual_address));
}

CheckResult check_intra_conditional_block(bool check_forward) {
    constexpr uintptr_t source_offset = kInputPage;
    const uintptr_t output_offset = kInputPage + kPageSize + 0x200;
    const uint32_t forward = make_conditional(0x54000000u, 19, 8);
    const uint32_t backward = make_conditional(0xb5000000u, 19, -8);
    Fixture fixture;
    if (!fixture.initialize(source_offset, output_offset, {forward, kNop, backward})) {
        return failf("could not map intra-block input/trampoline (errno=%d)", errno);
    }
    __fix_instructions(fixture.input_rw, fixture.input_rx, 3, fixture.out_rw, fixture.out_rx);
    const size_t words = fixture.output_words();
    char alias_detail[128]{};
    if (!alias_matches(fixture, words, alias_detail, sizeof(alias_detail))) {
        return failf("%s", alias_detail);
    }

    const uintptr_t out_base = reinterpret_cast<uintptr_t>(fixture.out_rx);
    if (check_forward) {
        const int index = find_conditional(fixture, forward, words);
        if (index < 0) return failf("forward B.eq not found");
        const uintptr_t pc = reinterpret_cast<uintptr_t>(fixture.out_rx + index);
        const uintptr_t actual = conditional_taken_target(pc, fixture.out_rx[index]);
        const uintptr_t expected = out_base + 8;
        if (actual != expected) {
            return failf("forward fix-map target=0x%llx expected relocated instr2=0x%llx",
                         static_cast<unsigned long long>(actual),
                         static_cast<unsigned long long>(expected));
        }
        if (pc + 4 != out_base + 4) {
            return failf("forward not-taken path does not enter relocated instr1");
        }
        return passf("forward fix-map target=out+8; not-taken target=out+4");
    }

    const int index = find_conditional(fixture, backward, words);
    if (index < 0) return failf("backward CBNZ not found");
    const uintptr_t pc = reinterpret_cast<uintptr_t>(fixture.out_rx + index);
    const uintptr_t actual = conditional_taken_target(pc, fixture.out_rx[index]);
    if (actual != out_base) {
        return failf("backward CBNZ target=0x%llx expected relocated instr0=0x%llx",
                     static_cast<unsigned long long>(actual),
                     static_cast<unsigned long long>(out_base));
    }
    const uintptr_t output_end = out_base + words * sizeof(uint32_t);
    const FlowResult not_taken = follow_unconditional(pc + 4, out_base, output_end);
    const uintptr_t expected_fallthrough = reinterpret_cast<uintptr_t>(fixture.input_rx + 3);
    if (!not_taken.valid || not_taken.target != expected_fallthrough) {
        return failf("backward CBNZ not-taken target=0x%llx expected fall-through=0x%llx",
                     static_cast<unsigned long long>(not_taken.target),
                     static_cast<unsigned long long>(expected_fallthrough));
    }
    return passf("backward CBNZ target=out; not-taken target=input+12");
}

CheckResult check_adrp_intra_block(bool backward_branch) {
    constexpr uintptr_t source_offset = 0x2b000000;
    // Keep the forward ADRP 8-byte aligned so padding does not mask the RW/RX alias regression.
    const uintptr_t output_offset = source_offset + kPageSize + 0x200 + (backward_branch ? 0 : 4);
    const uint32_t adrp = make_adrp(0, 0x10);
    std::vector<uint32_t> instructions;
    if (backward_branch) {
        instructions = {adrp, make_conditional(0x54000001u, 19, -4)};
    } else {
        instructions = {make_conditional(0x54000000u, 19, 4), adrp};
    }

    Fixture fixture;
    if (!fixture.initialize(source_offset, output_offset, instructions)) {
        return failf("could not map ADRP intra-block input/trampoline (errno=%d)", errno);
    }
    __fix_instructions(fixture.input_rw, fixture.input_rx, 2, fixture.out_rw, fixture.out_rx);
    const size_t words = fixture.output_words();
    char alias_detail[128]{};
    if (!alias_matches(fixture, words, alias_detail, sizeof(alias_detail))) {
        return failf("%s", alias_detail);
    }

    const uint32_t branch = instructions[backward_branch ? 1 : 0];
    const int index = find_conditional(fixture, branch, words);
    if (index < 0) return failf("intra-block conditional not found");
    const uintptr_t pc = reinterpret_cast<uintptr_t>(fixture.out_rx + index);
    const uint32_t relocated_branch = fixture.out_rx[index];
    const uintptr_t actual = conditional_taken_target(pc, relocated_branch);
    const uintptr_t expected = reinterpret_cast<uintptr_t>(fixture.out_rx + (backward_branch ? 0 : 1));
    const bool fields_match =
        (relocated_branch & conditional_fields_mask(branch)) == (branch & conditional_fields_mask(branch));
    const bool branch_target_matches = actual == expected;

    const MaterializedAddress relocated_adrp = find_materialized_address(fixture, words, true);
    const uintptr_t expected_adrp = reinterpret_cast<uintptr_t>(
        fixture.arena.at(page_floor(source_offset) + 0x10 * kPageSize));
    const bool adrp_matches = relocated_adrp.found && (relocated_adrp.instruction & 0x1fu) == 0 &&
                              relocated_adrp.value == expected_adrp;

    bool fallthrough_matches = false;
    uintptr_t fallthrough_target{};
    if (backward_branch) {
        const uintptr_t output_begin = reinterpret_cast<uintptr_t>(fixture.out_rx);
        const uintptr_t output_end = output_begin + words * sizeof(uint32_t);
        const FlowResult fallthrough = follow_unconditional(pc + 4, output_begin, output_end);
        fallthrough_matches = fallthrough.valid &&
                              fallthrough.target == reinterpret_cast<uintptr_t>(fixture.input_rx + 2);
        fallthrough_target = fallthrough.target;
    } else {
        fallthrough_target = pc + 4;
        fallthrough_matches = fallthrough_target == reinterpret_cast<uintptr_t>(fixture.out_rx + 1);
    }

    if (!fields_match || !branch_target_matches || !adrp_matches || !fallthrough_matches) {
        return failf("branch target=0x%llx expected=0x%llx; ADRP=%s value=0x%llx expected=0x%llx; "
                     "not-taken=0x%llx %s",
                     static_cast<unsigned long long>(actual),
                     static_cast<unsigned long long>(expected),
                     adrp_matches ? "ok" : "mismatch",
                     static_cast<unsigned long long>(relocated_adrp.value),
                     static_cast<unsigned long long>(expected_adrp),
                     static_cast<unsigned long long>(fallthrough_target),
                     fallthrough_matches ? "ok" : "mismatch");
    }
    return passf("%s branch targets ADRP at 0x%llx; ADRP value preserved",
                 backward_branch ? "backward" : "forward",
                 static_cast<unsigned long long>(actual));
}

CheckResult check_stacked_far_hook(bool nop_led) {
    const uintptr_t source_offset = kInputPage + (nop_led ? 0x204 : 0x200);
    const uintptr_t output_offset = 0x10000000 + 0x200;
    constexpr uint64_t target = 0x0000000118020001ull;
    const uint32_t load = 0x58000051u;
    const uint32_t branch = kBranchRegisterX17;
    const std::array<uint32_t, 4> expected = {
        load,
        branch,
        static_cast<uint32_t>(target),
        static_cast<uint32_t>(target >> 32),
    };
    std::vector<uint32_t> words;
    if (nop_led) words.push_back(kNop);
    words.push_back(load);
    words.push_back(branch);
    words.push_back(static_cast<uint32_t>(target));
    words.push_back(static_cast<uint32_t>(target >> 32));

    Fixture fixture;
    if (!fixture.initialize(source_offset, output_offset, words)) {
        return failf("could not map stacked patch (errno=%d)", errno);
    }
    __fix_instructions(fixture.input_rw, fixture.input_rx, static_cast<int32_t>(words.size()),
                       fixture.out_rw, fixture.out_rx);
    const size_t written = fixture.output_words();
    if (written != expected.size()) {
        return failf("emitted %zu words, expected %zu", written, expected.size());
    }
    char alias_detail[128]{};
    if (!alias_matches(fixture, expected.size(), alias_detail, sizeof(alias_detail))) {
        return failf("%s", alias_detail);
    }
    for (size_t i = 0; i < expected.size(); ++i) {
        if (fixture.out_rx[i] != expected[i]) {
            return failf("word[%zu]=0x%08x expected 0x%08x", i, fixture.out_rx[i], expected[i]);
        }
    }
    const uintptr_t output_begin = reinterpret_cast<uintptr_t>(fixture.out_rx);
    const FlowResult flow = follow_unconditional(
        output_begin, output_begin, output_begin + expected.size() * sizeof(uint32_t));
    if (!flow.valid || flow.target != target) {
        return failf("follow target=0x%llx expected=0x%llx (%s)",
                     static_cast<unsigned long long>(flow.target),
                     static_cast<unsigned long long>(target), flow.detail);
    }
    return passf("copied far jump; LDR X17/BR X17 target=0x%llx",
                 static_cast<unsigned long long>(flow.target));
}

struct TestCase {
    std::string name;
    std::function<CheckResult()> run;
};

void add_conditional_cases(std::vector<TestCase>& cases) {
    struct ConditionKind {
        const char* name;
        uint32_t base;
        unsigned width;
    };
    const std::vector<ConditionKind> kinds = {
        {"b.ne", 0x54000001u, 19},
        {"b.lt", 0x5400000bu, 19},
        {"cbz.w", 0x34000007u, 19},
        {"cbz.x", 0xb4000007u, 19},
        {"cbnz.w", 0x35000009u, 19},
        {"cbnz.x", 0xb5000009u, 19},
        {"tbz.bit3", 0x36000005u | (3u << 19), 14},
        {"tbz.bit37", 0x36000005u | 0x80000000u | (5u << 19), 14},
        {"tbnz.bit3", 0x37000005u | (3u << 19), 14},
        {"tbnz.bit37", 0x37000005u | 0x80000000u | (5u << 19), 14},
    };

    for (const ConditionKind& kind : kinds) {
        const int64_t min_displacement = -(1ll << (kind.width - 1)) * 4;
        const int64_t max_displacement = ((1ll << (kind.width - 1)) - 1) * 4;
        for (bool backward : {true, false}) {
            for (bool far : {false, true}) {
                const int64_t displacement =
                    backward ? (far ? min_displacement : min_displacement + 4) : max_displacement;
                for (bool plus4 : {false, true}) {
                    const uintptr_t source = kInputPage + 0x200;
                    const uintptr_t output = near_or_far_output(source, backward, far, plus4);
                    const uint32_t word = make_conditional(kind.base, kind.width, displacement);
                    char name[128]{};
                    std::snprintf(name, sizeof(name), "cond.%s.%s.%s.%s", kind.name,
                                  backward ? "backward" : "forward", far ? "far" : "near",
                                  plus4 ? "plus4" : "aligned");
                    cases.push_back({name, [word, source, output, displacement, far] {
                                         return check_conditional_case(word, source, output,
                                                                       displacement, far);
                                     }});
                }
            }
        }
    }
}

void add_branch_cases(std::vector<TestCase>& cases) {
    for (const auto& branch : {std::pair<const char*, uint32_t>{"b", 0x14000000u},
                               std::pair<const char*, uint32_t>{"bl", 0x94000000u}}) {
        for (bool backward : {true, false}) {
            for (bool far : {false, true}) {
                const int64_t displacement = far
                                                 ? (backward ? -0x07fff000ll : 0x07fff000ll)
                                                 : (backward ? -0x1000ll : 0x1000ll);
                for (bool plus4 : {false, true}) {
                    const uintptr_t source = 0x30000000 + 0x200;
                    const uintptr_t output = near_or_far_output(source, backward, far, plus4);
                    const uint32_t word = make_branch(branch.second, displacement);
                    char name[128]{};
                    std::snprintf(name, sizeof(name), "branch.%s.%s.%s.%s", branch.first,
                                  backward ? "backward" : "forward", far ? "far" : "near",
                                  plus4 ? "plus4" : "aligned");
                    cases.push_back({name, [word, source, output, displacement, far, opcode = branch.second] {
                                         return check_branch_case(word, source, output, displacement, far, opcode);
                                     }});
                }
            }
        }
    }
}

void add_literal_cases(std::vector<TestCase>& cases) {
    for (const LiteralKind& kind : kLiteralKinds) {
        for (bool backward : {true, false}) {
            for (bool far : {false, true}) {
                const int64_t displacement = backward ? (far ? -0x100000ll : -0x4000ll)
                                                      : (far ? 0x0fff00ll : 0x4000ll);
                for (bool plus4 : {false, true}) {
                    const uintptr_t source = kInputPage + 0x200;
                    const uintptr_t output = near_or_far_output(source, backward, far, plus4);
                    const uintptr_t target = add_signed(source, displacement);
                    const uint32_t word = make_ldr_literal(kind, 11, displacement);
                    char name[128]{};
                    std::snprintf(name, sizeof(name), "literal.%s.%s.%s.%s", kind.name,
                                  backward ? "backward" : "forward", far ? "far" : "near",
                                  plus4 ? "plus4" : "aligned");
                    const uint8_t seed = static_cast<uint8_t>(0x31u + (&kind - kLiteralKinds) * 13u);
                    cases.push_back({name, [kind, word, source, output, target, far, seed] {
                                         return check_literal_case(kind, word, source, output, target, far, seed);
                                     }});
                }
            }
        }
        for (bool plus4 : {false, true}) {
            const uintptr_t source = kInputPage + 0x200;
            const uintptr_t output = source + 0x6000 + (plus4 ? 4 : 0);
            const int64_t displacement = 0x4000;
            const uintptr_t target = source + displacement;
            const uint32_t word = make_ldr_literal(kind, 11, displacement);
            char name[128]{};
            std::snprintf(name, sizeof(name), "literal.%s.forward.near-negative.%s",
                          kind.name, plus4 ? "plus4" : "aligned");
            const uint8_t seed = static_cast<uint8_t>(0x31u + (&kind - kLiteralKinds) * 13u);
            cases.push_back({name, [kind, word, source, output, target, seed] {
                                 return check_literal_case(kind, word, source, output, target, false, seed);
                             }});
        }
    }
}

void add_adr_cases(std::vector<TestCase>& cases) {
    for (int64_t immlo : {0ll, 1ll, 3ll}) {
        for (unsigned rd : {0u, 7u}) {
            for (bool backward : {true, false}) {
                for (bool far : {false, true}) {
                    const int64_t displacement = (backward ? -0x4000ll : 0x4000ll) + immlo;
                    for (bool plus4 : {false, true}) {
                        const uintptr_t source = 0x30000000 + 0x200;
                        uintptr_t output{};
                        if (far) {
                            output = (backward ? 0x3f000000 : 0x10000000) + 0x200 + (plus4 ? 4 : 0);
                        } else {
                            output = near_or_far_output(source, backward, false, plus4);
                        }
                        const uint32_t word = make_adr(rd, displacement);
                        char name[128]{};
                        std::snprintf(name, sizeof(name), "adr.x%u.immlo%lld.%s.%s.%s", rd,
                                      static_cast<long long>(immlo), backward ? "backward" : "forward",
                                      far ? "far" : "near", plus4 ? "plus4" : "aligned");
                        cases.push_back({name, [word, source, output, displacement, far, rd] {
                                             return check_adr_case(word, source, output,
                                                                   displacement, far, rd);
                                         }});
                    }
                }
            }
        }
    }
}

void add_adrp_cases(std::vector<TestCase>& cases) {
    constexpr uintptr_t source = 0x28000000 + 0x200;
    for (int64_t pages : {-0x12345ll, 0x12345ll}) {
        for (bool plus4 : {false, true}) {
            const uintptr_t output = 0x28001000 + 0x200 + (plus4 ? 4 : 0);
            const uintptr_t target = add_signed(page_floor(source), pages * static_cast<int64_t>(kPageSize));
            const uint32_t word = make_adrp(0, pages);
            char name[128]{};
            std::snprintf(name, sizeof(name), "adrp.pages.%s.%s", pages < 0 ? "backward" : "forward",
                          plus4 ? "plus4" : "aligned");
        cases.push_back({name, [word, source, output, target] {
                                 return check_adrp_case(word, source, output, target, true, 0);
                             }});
        }
    }

    constexpr uintptr_t own_page_source = 0x2a000000;
    const uint32_t own_page = make_adrp(0, 0);
    for (bool plus4 : {false, true}) {
        const uintptr_t output = own_page_source + kPageSize + (plus4 ? 4 : 0);
        char name[96]{};
        std::snprintf(name, sizeof(name), "adrp.own-page.%s", plus4 ? "plus4" : "aligned");
        cases.push_back({name, [own_page, output, plus4] {
                         return check_adrp_case(own_page, own_page_source, output,
                                                own_page_source, true, 0);
                         }});
    }
}

std::vector<TestCase> make_cases() {
    std::vector<TestCase> cases;
    add_conditional_cases(cases);
    add_branch_cases(cases);
    add_literal_cases(cases);
    add_adr_cases(cases);
    add_adrp_cases(cases);
    cases.push_back({"cond.intra-block-forward-b.eq", [] {
                         return check_intra_conditional_block(true);
                     }});
    cases.push_back({"cond.intra-block-backward-cbnz", [] {
                         return check_intra_conditional_block(false);
                     }});
    cases.push_back({"adrp.intra-backward-branch-to-adrp", [] {
                         return check_adrp_intra_block(true);
                     }});
    cases.push_back({"adrp.intra-forward-branch-to-adrp", [] {
                         return check_adrp_intra_block(false);
                     }});
    cases.push_back({"stacked-far-hook.count4", [] {
                         return check_stacked_far_hook(false);
                     }});
    cases.push_back({"stacked-far-hook.count5-nop-led", [] {
                         return check_stacked_far_hook(true);
                     }});
    return cases;
}

struct ChildReport {
    int passed{};
    char detail[512]{};
};

void write_case_result(const TestCase& test_case, size_t& passes, size_t& failures) {
    int pipefd[2]{};
    if (pipe(pipefd) != 0) {
        std::printf("FAIL %s pipe errno=%d\n", test_case.name.c_str(), errno);
        ++failures;
        return;
    }
    const pid_t child = fork();
    if (child < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        std::printf("FAIL %s fork errno=%d\n", test_case.name.c_str(), errno);
        ++failures;
        return;
    }
    if (child == 0) {
        close(pipefd[0]);
        const CheckResult result = test_case.run();
        ChildReport report{};
        report.passed = result.passed ? 1 : 0;
        std::snprintf(report.detail, sizeof(report.detail), "%s", result.detail);
        const ssize_t ignored = write(pipefd[1], &report, sizeof(report));
        (void)ignored;
        close(pipefd[1]);
        _exit(0);
    }

    close(pipefd[1]);
    ChildReport report{};
    size_t received = 0;
    while (received < sizeof(report)) {
        const ssize_t count = read(pipefd[0], reinterpret_cast<char*>(&report) + received,
                                   sizeof(report) - received);
        if (count <= 0) break;
        received += static_cast<size_t>(count);
    }
    close(pipefd[0]);
    int status{};
    waitpid(child, &status, 0);

    if (WIFSIGNALED(status)) {
        std::printf("FAIL %s crash signal=%d\n", test_case.name.c_str(), WTERMSIG(status));
        ++failures;
        return;
    }
    if (received != sizeof(report)) {
        std::printf("FAIL %s child returned no result\n", test_case.name.c_str());
        ++failures;
        return;
    }
    if (report.passed != 0) {
        std::printf("PASS %s %s\n", test_case.name.c_str(), report.detail);
        ++passes;
    } else {
        std::printf("FAIL %s %s\n", test_case.name.c_str(), report.detail);
        ++failures;
    }
}

}  // namespace

int main() {
    const std::vector<TestCase> cases = make_cases();
    size_t passes = 0;
    size_t failures = 0;
    for (const TestCase& test_case : cases) {
        write_case_result(test_case, passes, failures);
    }
    std::printf("total=%zu pass=%zu fail=%zu\n", cases.size(), passes, failures);
    return failures == 0 ? 0 : 1;
}
