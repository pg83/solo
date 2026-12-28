#pragma once

#include <span>
#include <cstddef>
#include <string_view>

namespace dyn {
    // One entry of the platform's generated glibc inventory. The table behind
    // the lookups below is sorted by (name, version) at build time.
    struct GlibcStub {
        std::string_view name;
        std::string_view version;
        void* address;
        void* (*addressFunction)() noexcept;
        size_t objectSize;
    };

    bool hasGlibcStub(std::string_view name, std::string_view version);
    void* resolveGlibcStub(std::string_view name, std::string_view version);

    // Every version the platform's generated glibc inventory lists for the
    // name, in table order; empty when the platform's glibc does not export it.
    std::span<const GlibcStub> glibcSymbolVersions(std::string_view name);
}
