#include "glibc_stubs.h"

#include "elf_loader.h"
#include "thread_tls.h"

#include <fcntl.h>
#include <stdio.h>
#include <utility>
#include <iterator>
#include <stddef.h>
#include <stdlib.h>
#include <unistd.h>
#include <algorithm>
#include <sys/mman.h>
#include <string_view>

using namespace dyn;

namespace {
    [[noreturn]] static void abortStub(const char* name, const char* version) noexcept {
        fprintf(stderr, "glibc bridge: called unimplemented ABI %s@%s\n", name, version);
        // A guest init's stderr is usually /dev/null; a fatal bridge gap
        // deserves the system console, and where opening it is a privilege
        // ordinary processes lack, this quietly does nothing.
        char text[256];
        int size = snprintf(text, sizeof(text), "BRIDGE-ABORT stub %s@%s\n", name, version);
        int console = open("/dev/console", O_WRONLY | O_NOCTTY);
        if (console >= 0) { write(console, text, size); close(console); }
        abort();
    }

    // An unimplemented data object gets its own inaccessible pages: touching
    // it faults at the use instead of yielding silent zeroes far from the
    // cause, and the fault address identifies the object.
    static void* inaccessibleObject(size_t size) {
        auto* mapping = mmap(nullptr, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

        if (mapping == MAP_FAILED) {
            fprintf(stderr, "glibc bridge: cannot map an object stub\n");
            abort();
        }

        return mapping;
    }

#include "glibc_symbols.json.h"

    static void report(const std::string_view& name, const std::string_view& version) noexcept {
        if (debugFlag("stubs")) {
            fprintf(stderr, "glibc bridge: resolved fallback %.*s@%.*s\n", static_cast<int>(name.size()), name.data(), static_cast<int>(version.size()), version.data());
        }
    }

    static const GlibcStub* findGlibcStub(const std::string_view& name, const std::string_view& version) noexcept {
        auto entry = std::lower_bound(std::begin(glibcStubTable), std::end(glibcStubTable), std::pair{name, version}, [](const GlibcStub& stub, const std::pair<std::string_view, std::string_view>& key) {
            if (stub.name != key.first) {
                return stub.name < key.first;
            }
            return stub.version < key.second;
        });

        if (entry == std::end(glibcStubTable) || entry->name != name || entry->version != version) {
            return nullptr;
        }
        return entry;
    }
}

bool dyn::hasGlibcStub(std::string_view name, std::string_view version) {
    return findGlibcStub(name, version) != nullptr;
}

std::span<const GlibcStub> dyn::glibcSymbolVersions(std::string_view name) {
    auto first = std::lower_bound(std::begin(glibcStubTable), std::end(glibcStubTable), name, [](const GlibcStub& stub, const std::string_view& value) {
        return stub.name < value;
    });
    auto last = first;
    while (last != std::end(glibcStubTable) && last->name == name) {
        ++last;
    }
    return {first, last};
}

void* dyn::resolveGlibcStub(std::string_view name, std::string_view version) {
    const GlibcStub* stub = findGlibcStub(name, version);
    if (stub == nullptr) {
        return nullptr;
    }
    report(name, version);
    if (stub->addressFunction) {
        void* address = stub->addressFunction();
        if (stub->objectSize) {
            fprintf(stderr, "glibc bridge: unimplemented data object %.*s@%.*s at %p is mapped inaccessible\n", static_cast<int>(name.size()), name.data(), static_cast<int>(version.size()), version.data(), address);
        }
        return address;
    }
    return stub->address;
}
