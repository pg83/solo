// The bridge defines _dl_find_object itself, with its own result type; hide the
// declaration a host <dlfcn.h> makes so the two cannot collide.
#define _dl_find_object sh_host_dl_find_object

#include "glibc_shim.h"

#include <link.h>

#include "dlfcn.h"
#include "elf_loader.h"
#include "fts.h"
#include "glibc_stubs.h"
#include "musl_tls.h"
#include "thread_tls.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <glob.h>
#include <grp.h>
#include <netdb.h>
#include <spawn.h>
#include <sys/epoll.h>
#include <sys/sendfile.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <errno.h>
#include <fcntl.h>
#include <fenv.h>
#include <ftw.h>
#include <getopt.h>
#include <iconv.h>
#include <inttypes.h>
#include <langinfo.h>
#include <libgen.h>
#include <libintl.h>
#include <limits.h>
#include <locale.h>
#include <malloc.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <regex.h>
#include <resolv.h>
#include <sched.h>
#include <semaphore.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/auxv.h>
#include <sys/sysmacros.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <utmpx.h>
#include <wchar.h>
#include <wctype.h>

#include <algorithm>
#include <array>
#include <string>
#include <exception>
#include <mutex>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

using namespace dyn;

#undef _dl_find_object

extern "C" int __cxa_atexit(void (*function)(void*), void* argument, void* dso);
extern "C" void _Unwind_DeleteException();
extern "C" void _Unwind_GetDataRelBase();
extern "C" void _Unwind_GetIPInfo();
extern "C" void _Unwind_GetLanguageSpecificData();
extern "C" void _Unwind_GetRegionStart();
extern "C" void _Unwind_GetTextRelBase();
extern "C" void _Unwind_RaiseException();
extern "C" void _Unwind_Resume();
extern "C" void _Unwind_Resume_or_Rethrow();
extern "C" void _Unwind_SetGR();
extern "C" void _Unwind_SetIP();
extern "C" void _Unwind_GetCFA();
extern "C" void _Unwind_GetGR();
extern "C" void _Unwind_ForcedUnwind();
extern "C" void _Unwind_FindEnclosingFunction();
extern "C" void _Unwind_Find_FDE();
extern "C" void __register_frame(const void* fde);
extern "C" void __deregister_frame(const void* fde);
// The two entry points backtrace() rides on, in the vendored
// libunwind's ABI; the block above only forwards addresses.
extern "C" int _Unwind_Backtrace(int (*step)(void*, void*), void* opaque);
extern "C" uintptr_t _Unwind_GetIP(void* context);
// The assembly halves in glibc_shim.S, against the glibc ucontext_t layout.
extern "C" int soloGetcontext(void* context);
extern "C" void soloSetcontext(void* context);
extern "C" int soloSwapcontext(void* saved, void* target);
extern "C" void soloStartContext();

#define SH_FUNCTION(name, version, function) {std::string_view(name, sizeof(name) - 1), std::string_view(version, sizeof(version) - 1), (void*)(uintptr_t)(function)}

#define SH_OBJECT(name, version, object) {std::string_view(name, sizeof(name) - 1), std::string_view(version, sizeof(version) - 1), (void*)(uintptr_t)(&(object))}

namespace {
    struct GlibcSymbol {
        std::string_view name;
        std::string_view version;
        void* address;
    };

    static void sh_fortify_fail(void) {
        fputs("glibc bridge: fortified operation overflow\n", stderr);
        abort();
    }

    static char* sh_strcat_chk(char* destination, const char* source, size_t size) {
        size_t destination_length = strlen(destination);
        size_t source_length = strlen(source);
        if (destination_length >= size || source_length >= size - destination_length) {
            sh_fortify_fail();
        }
        return strcat(destination, source);
    }

    static int sh_bcmp(const void* left, const void* right, size_t size) {
        return memcmp(left, right, size);
    }

    static char* sh_strerror_result(char* result, char*, size_t) {
        return result;
    }

    static char* sh_strerror_result(int result, char* buffer, size_t size) {
        if (result) {
            if (size) {
                buffer[0] = '\0';
            }
        }

        return buffer;
    }

    static char* sh_strerror_r(int error, char* buffer, size_t size) {
        return sh_strerror_result(strerror_r(error, buffer, size), buffer, size);
    }

    static int sh_snprintf_chk(char* destination, size_t count, int flag, size_t destination_size, const char* format, ...) {
        (void)flag;
        if (count > destination_size) {
            sh_fortify_fail();
        }
        va_list arguments;
        va_start(arguments, format);
        int result = vsnprintf(destination, count, format, arguments);
        va_end(arguments);
        return result;
    }

    static int sh_vsnprintf_chk(char* destination, size_t count, int flag, size_t destination_size, const char* format, va_list arguments) {
        (void)flag;
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return vsnprintf(destination, count, format, arguments);
    }

    static int sh_printf_chk(int flag, const char* format, ...) {
        (void)flag;
        va_list arguments;
        va_start(arguments, format);
        int result = vprintf(format, arguments);
        va_end(arguments);
        return result;
    }

    static int sh_fprintf_chk(FILE* stream, int flag, const char* format, ...) {
        (void)flag;
        va_list arguments;
        va_start(arguments, format);
        int result = vfprintf(stream, format, arguments);
        va_end(arguments);
        return result;
    }

    static int sh_vfprintf_chk(FILE* stream, int flag, const char* format, va_list arguments) {
        (void)flag;
        return vfprintf(stream, format, arguments);
    }

    static int sh_sprintf_chk(char* destination, int flag, size_t destination_size, const char* format, ...) {
        (void)flag;
        va_list arguments;
        va_start(arguments, format);
        int result = vsnprintf(destination, destination_size, format, arguments);
        va_end(arguments);
        if (result < 0 || (size_t)result >= destination_size) {
            sh_fortify_fail();
        }
        return result;
    }

    static int sh_vsprintf_chk(char* destination, int flag, size_t destination_size, const char* format, va_list arguments) {
        (void)flag;
        int result = vsnprintf(destination, destination_size, format, arguments);
        if (result < 0 || (size_t)result >= destination_size) {
            sh_fortify_fail();
        }
        return result;
    }

    static int sh_asprintf_chk(char** destination, int flag, const char* format, ...) {
        (void)flag;
        va_list arguments;
        va_start(arguments, format);
        int result = vasprintf(destination, format, arguments);
        va_end(arguments);
        return result;
    }

    static int sh_vasprintf_chk(char** destination, int flag, const char* format, va_list arguments) {
        (void)flag;
        return vasprintf(destination, format, arguments);
    }

    static void* sh_memcpy_chk(void* destination, const void* source, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return memcpy(destination, source, count);
    }

    // C23 memset_explicit: a memset the compiler must not elide; the barrier
    // keeps the written bytes observable.
    static void* sh_memset_explicit(void* destination, int value, size_t count) {
        memset(destination, value, count);
        __asm__ __volatile__("" : : "r"(destination) : "memory");
        return destination;
    }

    static void* sh_memset_explicit_chk(void* destination, int value, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return sh_memset_explicit(destination, value, count);
    }

    static void* sh_memset_chk(void* destination, int value, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return memset(destination, value, count);
    }

    static void* sh_memmove_chk(void* destination, const void* source, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return memmove(destination, source, count);
    }

    static size_t sh_fread_chk(void* destination, size_t destination_size, size_t element_size, size_t element_count, FILE* stream) {
        if (element_size && element_count > destination_size / element_size) {
            sh_fortify_fail();
        }
        return fread(destination, element_size, element_count, stream);
    }

    static char* sh_stpncpy_chk(char* destination, const char* source, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return stpncpy(destination, source, count);
    }

    static char* sh_strncpy_chk(char* destination, const char* source, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return strncpy(destination, source, count);
    }

    static char* sh_strncat_chk(char* destination, const char* source, size_t count, size_t destination_size) {
        size_t destination_length = strlen(destination);
        size_t source_length = strnlen(source, count);
        if (destination_length >= destination_size || source_length >= destination_size - destination_length) {
            sh_fortify_fail();
        }
        return strncat(destination, source, count);
    }

    static char* sh_strcpy_chk(char* destination, const char* source, size_t destination_size) {
        size_t size = strlen(source) + 1;
        if (size > destination_size) {
            sh_fortify_fail();
        }
        return static_cast<char*>(memcpy(destination, source, size));
    }

    static size_t sh_strlcpy_chk(char* destination, const char* source, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return strlcpy(destination, source, count);
    }

    static ssize_t sh_read_chk(int descriptor, void* destination, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return read(descriptor, destination, count);
    }

    static ssize_t sh_pread_chk(int descriptor, void* destination, size_t count, off_t offset, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return pread(descriptor, destination, count, offset);
    }

    static ssize_t sh_readlinkat_chk(int directory, const char* path, char* destination, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return readlinkat(directory, path, destination, count);
    }

    static char* sh_realpath_chk(const char* path, char* destination, size_t destination_size) {
        char* temporary = realpath(path, NULL);
        if (!temporary) {
            return NULL;
        }
        size_t size = strlen(temporary) + 1;
        if (size > destination_size) {
            free(temporary);
            sh_fortify_fail();
        }
        memcpy(destination, temporary, size);
        free(temporary);
        return destination;
    }

    static void sh_explicit_bzero_chk(void* destination, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        volatile unsigned char* bytes = static_cast<volatile unsigned char*>(destination);
        while (count--) {
            *bytes++ = 0;
        }
    }

    static size_t sh_mbsrtowcs_chk(wchar_t* destination, const char** source, size_t count, mbstate_t* state, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return mbsrtowcs(destination, source, count, state);
    }

    static size_t sh_mbstowcs_chk(wchar_t* destination, const char* source, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return mbstowcs(destination, source, count);
    }

    static wchar_t* sh_wcsncpy_chk(wchar_t* destination, const wchar_t* source, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return wcsncpy(destination, source, count);
    }

    static wchar_t* sh_wmemcpy_chk(wchar_t* destination, const wchar_t* source, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return wmemcpy(destination, source, count);
    }

    static wchar_t* sh_wmemset_chk(wchar_t* destination, wchar_t value, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return wmemset(destination, value, count);
    }

    static unsigned long sh_isoc23_strtoul(const char* text, char** end, int base) {
        return strtoul(text, end, base);
    }

    static long sh_isoc23_strtol(const char* text, char** end, int base) {
        return strtol(text, end, base);
    }

    static int sh_isoc23_sscanf(const char* text, const char* format, ...) {
        va_list arguments;
        va_start(arguments, format);
        int result = vsscanf(text, format, arguments);
        va_end(arguments);
        return result;
    }

    static int sh_isoc23_fscanf(FILE* stream, const char* format, ...) {
        va_list arguments;
        va_start(arguments, format);
        int result = vfscanf(stream, format, arguments);
        va_end(arguments);
        return result;
    }

    static int sh_isoc23_scanf(const char* format, ...) {
        va_list arguments;
        va_start(arguments, format);
        int result = vscanf(format, arguments);
        va_end(arguments);
        return result;
    }

    static int sh_isoc23_vsscanf(const char* text, const char* format, va_list arguments) {
        return vsscanf(text, format, arguments);
    }

    static long long sh_isoc23_strtoll(const char* text, char** end, int base) {
        return strtoll(text, end, base);
    }

    static unsigned long long sh_isoc23_strtoull(const char* text, char** end, int base) {
        return strtoull(text, end, base);
    }

    static long sh_isoc23_wcstol(const wchar_t* text, wchar_t** end, int base) {
        return wcstol(text, end, base);
    }

    static char* sh_getenv(const char* name);

    static char* sh_secure_getenv(const char* name) {
        // The uid checks alone miss capability-elevated processes, which
        // the kernel reports through AT_SECURE.
        if (secureExecution()) {
            return NULL;
        }

        return sh_getenv(name);
    }

    static void sh_arc4random_buf(void* buffer, size_t size) {
        unsigned char* cursor = static_cast<unsigned char*>(buffer);
        while (size) {
            ssize_t result = getrandom(cursor, size, 0);
            if (result < 0 && errno == EINTR) {
                continue;
            }
            if (result <= 0) {
                fputs("glibc bridge: getrandom failed\n", stderr);
                abort();
            }
            cursor += (size_t)result;
            size -= (size_t)result;
        }
    }

    static uint32_t sh_arc4random(void) {
        uint32_t result;
        sh_arc4random_buf(&result, sizeof(result));
        return result;
    }

    static int* sh_errno_location(void) {
        return &errno;
    }

    static long sh_fdelt_chk(long descriptor) {
        if (descriptor < 0 || descriptor >= FD_SETSIZE) {
            sh_fortify_fail();
        }
        return descriptor / (8 * (long)sizeof(long));
    }

    static char* sh_fgets_chk(char* destination, size_t destination_size, int count, FILE* stream) {
        if (count > 0 && (size_t)count > destination_size) {
            sh_fortify_fail();
        }
        return fgets(destination, count, stream);
    }

    static char* sh_getcwd_chk(char* destination, size_t size, size_t destination_size) {
        if (size > destination_size) {
            sh_fortify_fail();
        }
        return getcwd(destination, size);
    }

    static int sh_getgroups_chk(int count, gid_t* groups, size_t destination_size) {
        if (count > 0 && (size_t)count * sizeof(gid_t) > destination_size) {
            sh_fortify_fail();
        }
        return getgroups(count, groups);
    }

    static int sh_inet_pton_chk(int family, const char* source, void* destination, size_t destination_size) {
        if ((family == AF_INET ? sizeof(struct in_addr) : sizeof(struct in6_addr)) > destination_size) {
            sh_fortify_fail();
        }
        return inet_pton(family, source, destination);
    }

    static void* sh_mempcpy_chk(void* destination, const void* source, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return mempcpy(destination, source, count);
    }

    static int sh_poll_chk(struct pollfd* descriptors, nfds_t count, int timeout, size_t destination_size) {
        if (count * sizeof(struct pollfd) > destination_size) {
            sh_fortify_fail();
        }
        return poll(descriptors, count, timeout);
    }

    static char* sh_stpcpy_chk(char* destination, const char* source, size_t destination_size) {
        if (strlen(source) + 1 > destination_size) {
            sh_fortify_fail();
        }
        return stpcpy(destination, source);
    }

    static void sh_vsyslog_chk(int priority, int flag, const char* format, va_list arguments) {
        (void)flag;
        vsyslog(priority, format, arguments);
    }

    static intmax_t sh_isoc23_strtoimax(const char* text, char** end, int base) {
        return strtoimax(text, end, base);
    }

    static uintmax_t sh_isoc23_strtoumax(const char* text, char** end, int base) {
        return strtoumax(text, end, base);
    }

    static long long sh_isoc23_strtoll_l(const char* text, char** end, int base, void* locale) {
        (void)locale;
        return strtoll(text, end, base);
    }

    static unsigned long long sh_isoc23_strtoull_l(const char* text, char** end, int base, void* locale) {
        (void)locale;
        return strtoull(text, end, base);
    }

    static int sh_isoc23_vfscanf(FILE* stream, const char* format, va_list arguments) {
        return vfscanf(stream, format, arguments);
    }

    // The vendored musl predates close_range(); raw syscalls, like the new
    // mount API below.
    static int sh_close_range(unsigned first, unsigned last, int flags) {
        return (int)syscall(436, first, last, flags);
    }

    static void sh_closefrom(int first) {
        syscall(436, first < 0 ? 0u : (unsigned)first, ~0u, 0);
    }

    static int sh_open_tree(int directory, const char* path, unsigned flags) {
        return (int)syscall(428, directory, path, flags);
    }

    static int sh_move_mount(int from_directory, const char* from_path, int to_directory, const char* to_path, unsigned flags) {
        return (int)syscall(429, from_directory, from_path, to_directory, to_path, flags);
    }

    static int sh_fsopen(const char* filesystem, unsigned flags) {
        return (int)syscall(430, filesystem, flags);
    }

    static int sh_fsconfig(int descriptor, unsigned command, const char* key, const void* value, int auxiliary) {
        return (int)syscall(431, descriptor, command, key, value, auxiliary);
    }

    static int sh_fsmount(int descriptor, unsigned flags, unsigned attributes) {
        return (int)syscall(432, descriptor, flags, attributes);
    }

    static int sh_fspick(int directory, const char* path, unsigned flags) {
        return (int)syscall(433, directory, path, flags);
    }

    static int sh_mount_setattr(int directory, const char* path, unsigned flags, void* attributes, size_t size) {
        return (int)syscall(442, directory, path, flags, attributes, size);
    }

    static int sh_pidfd_open(int pid, unsigned flags) {
        return (int)syscall(434, pid, flags);
    }

    // The libmvec lanes the corpus demands, split into scalar musl calls:
    // correctness over vector speed. The 128-bit vector types match both the
    // x86-64 'b' (SSE) and the aarch64 'n' (AdvSIMD) vector ABIs.
    typedef double VectorDouble2 __attribute__((vector_size(16)));
    typedef float VectorFloat4 __attribute__((vector_size(16)));

    static VectorDouble2 sh_vector_cos(VectorDouble2 value) {
        return VectorDouble2{cos(value[0]), cos(value[1])};
    }

    static VectorDouble2 sh_vector_sin(VectorDouble2 value) {
        return VectorDouble2{sin(value[0]), sin(value[1])};
    }

    static VectorDouble2 sh_vector_log(VectorDouble2 value) {
        return VectorDouble2{log(value[0]), log(value[1])};
    }

    static VectorDouble2 sh_vector_log2(VectorDouble2 value) {
        return VectorDouble2{log2(value[0]), log2(value[1])};
    }

    static VectorFloat4 sh_vector_cosf(VectorFloat4 value) {
        return VectorFloat4{cosf(value[0]), cosf(value[1]), cosf(value[2]), cosf(value[3])};
    }

    static VectorFloat4 sh_vector_sinf(VectorFloat4 value) {
        return VectorFloat4{sinf(value[0]), sinf(value[1]), sinf(value[2]), sinf(value[3])};
    }

    static VectorFloat4 sh_vector_acosf(VectorFloat4 value) {
        return VectorFloat4{acosf(value[0]), acosf(value[1]), acosf(value[2]), acosf(value[3])};
    }

    static VectorFloat4 sh_vector_logf(VectorFloat4 value) {
        return VectorFloat4{logf(value[0]), logf(value[1]), logf(value[2]), logf(value[3])};
    }

    static VectorFloat4 sh_vector_expf(VectorFloat4 value) {
        return VectorFloat4{expf(value[0]), expf(value[1]), expf(value[2]), expf(value[3])};
    }

    // backtrace over the static world's own unwinder: real frames, not a
    // stub. The symbols come from the loader's dladdr.
    struct BacktraceState {
        void** buffer;
        int size;
        int count;
    };

    static int backtraceStep(void* context, void* opaque) {
        auto* state = static_cast<BacktraceState*>(opaque);

        // 4 is _URC_NORMAL_STOP, 0 is _URC_NO_REASON.
        if (state->count >= state->size) {
            return 4;
        }
        state->buffer[state->count++] = reinterpret_cast<void*>(_Unwind_GetIP(context));

        return 0;
    }

    static int sh_backtrace(void** buffer, int size) {
        BacktraceState state{buffer, size, 0};

        if (size > 0) {
            _Unwind_Backtrace(backtraceStep, &state);
        }

        return state.count;
    }

    static size_t backtraceLine(char* text, size_t size, void* address) {
        Dl_info info{};

        if (stub_dladdr(address, &info) && info.dli_fname && info.dli_sname) {
            return snprintf(text, size, "%s(%s+0x%zx) [%p]", info.dli_fname, info.dli_sname, (size_t)((char*)address - (char*)info.dli_saddr), address);
        }
        if (stub_dladdr(address, &info) && info.dli_fname) {
            return snprintf(text, size, "%s(+0x%zx) [%p]", info.dli_fname, (size_t)((char*)address - (char*)info.dli_fbase), address);
        }

        return snprintf(text, size, "[%p]", address);
    }

    static char** sh_backtrace_symbols(void* const* buffer, int size) {
        size_t total = size * sizeof(char*);

        for (int index = 0; index < size; ++index) {
            total += backtraceLine(nullptr, 0, buffer[index]) + 1;
        }

        auto** lines = static_cast<char**>(malloc(total));

        if (!lines) {
            return nullptr;
        }

        auto* text = reinterpret_cast<char*>(lines + size);
        auto* end = reinterpret_cast<char*>(lines) + total;

        for (int index = 0; index < size; ++index) {
            lines[index] = text;
            text += backtraceLine(text, end - text, buffer[index]) + 1;
        }

        return lines;
    }

    static void sh_backtrace_symbols_fd(void* const* buffer, int size, int descriptor) {
        for (int index = 0; index < size; ++index) {
            char line[512];
            auto length = backtraceLine(line, sizeof(line) - 1, buffer[index]);

            line[length < sizeof(line) - 1 ? length : sizeof(line) - 2] = '\n';
            write(descriptor, line, (length < sizeof(line) - 1 ? length : sizeof(line) - 2) + 1);
        }
    }

    // The rest of the fortified family the corpus demands; the checked sizes
    // are the compiler's business, the calls forward to musl.
    static int sh_dprintf_chk(int descriptor, int flag, const char* format, ...) {
        (void)flag;

        va_list arguments;

        va_start(arguments, format);

        auto result = vdprintf(descriptor, format, arguments);

        va_end(arguments);

        return result;
    }

    static int sh_vdprintf_chk(int descriptor, int flag, const char* format, va_list arguments) {
        (void)flag;
        return vdprintf(descriptor, format, arguments);
    }

    static int sh_vprintf_chk(int flag, const char* format, va_list arguments) {
        (void)flag;
        return vprintf(format, arguments);
    }

    static int sh_swprintf_chk(wchar_t* text, size_t count, int flag, size_t size, const wchar_t* format, ...) {
        (void)flag;
        (void)size;

        va_list arguments;

        va_start(arguments, format);

        auto result = vswprintf(text, count, format, arguments);

        va_end(arguments);

        return result;
    }

    static int sh_vswprintf_chk(wchar_t* text, size_t count, int flag, size_t size, const wchar_t* format, va_list arguments) {
        (void)flag;
        (void)size;
        return vswprintf(text, count, format, arguments);
    }

    static int sh_wctomb_chk(char* text, wchar_t character, size_t size) {
        (void)size;
        return wctomb(text, character);
    }

    static ssize_t sh_readlink_chk(const char* path, char* buffer, size_t length, size_t size) {
        (void)size;
        return readlink(path, buffer, length);
    }

    static ssize_t sh_recv_chk(int descriptor, void* buffer, size_t length, size_t size, int flags) {
        (void)size;
        return recv(descriptor, buffer, length, flags);
    }

    static ssize_t sh_recvfrom_chk(int descriptor, void* buffer, size_t length, size_t size, int flags, struct sockaddr* address, socklen_t* addressLength) {
        (void)size;
        return recvfrom(descriptor, buffer, length, flags, address, addressLength);
    }

    static int sh_gethostname_chk(char* name, size_t length, size_t size) {
        (void)size;
        return gethostname(name, length);
    }

    static const char* sh_inet_ntop_chk(int family, const void* source, char* destination, socklen_t length, size_t size) {
        (void)size;
        return inet_ntop(family, source, destination, length);
    }

    // File and process plumbing musl spells without the 64 suffix or leaves
    // to raw syscalls.
    static ssize_t sh_sendfile64(int destination, int source, off_t* offset, size_t count) {
        return sendfile(destination, source, offset, count);
    }

    static int sh_renameat2(int fromDirectory, const char* from, int toDirectory, const char* to, unsigned flags) {
        return (int)syscall(SYS_renameat2, fromDirectory, from, toDirectory, to, flags);
    }

    static int sh_prlimit64(pid_t pid, int resource, const struct rlimit* fresh, struct rlimit* old) {
        return prlimit(pid, resource, fresh, old);
    }

    static int sh_truncate64(const char* path, off_t length) {
        return truncate(path, length);
    }

    static FILE* sh_tmpfile64(void) {
        return tmpfile();
    }

    static ssize_t sh_pwritev64(int descriptor, const struct iovec* vector, int count, off_t offset) {
        return pwritev(descriptor, vector, count, offset);
    }

    static int sh_readdir64_r(DIR* directory, struct dirent* entry, struct dirent** result) {
        return readdir_r(directory, entry, result);
    }

    static ssize_t sh_getdents64(int descriptor, void* buffer, size_t size) {
        return syscall(SYS_getdents64, descriptor, buffer, size);
    }

    static char* sh_canonicalize_file_name(const char* path) {
        return realpath(path, nullptr);
    }

    static int sh_pidfd_getpid(int descriptor) {
        char path[64];
        char text[256];

        snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", descriptor);

        auto* stream = fopen(path, "r");

        if (!stream) {
            return -1;
        }

        int pid = -1;

        while (fgets(text, sizeof(text), stream)) {
            if (sscanf(text, "Pid: %d", &pid) == 1) {
                break;
            }
        }
        fclose(stream);
        if (pid <= 0) {
            errno = EBADF;
            return -1;
        }

        return pid;
    }

    // The spawned child stays unreaped until the caller sees the pidfd, so
    // opening it by pid after posix_spawnp cannot race a reuse.
    static int sh_pidfd_spawnp(int* descriptor, const char* file, void* fileActions, void* attributes, char* const argv[], char* const envp[]) {
        pid_t pid = 0;
        auto result = posix_spawnp(&pid, file, static_cast<posix_spawn_file_actions_t*>(fileActions), static_cast<posix_spawnattr_t*>(attributes), argv, envp);

        if (result) {
            return result;
        }

        auto opened = (int)syscall(434, pid, 0);

        if (opened < 0) {
            return errno;
        }
        *descriptor = opened;

        return 0;
    }

    static int sh_pkey_alloc(unsigned flags, unsigned rights) {
        return (int)syscall(SYS_pkey_alloc, flags, rights);
    }

    static int sh_pkey_free(int key) {
        return (int)syscall(SYS_pkey_free, key);
    }

    static int sh_pkey_mprotect(void* address, size_t length, int protection, int key) {
        return (int)syscall(SYS_pkey_mprotect, address, length, protection, key);
    }

    static int sh_pkey_set(int key, unsigned rights) {
#if defined(__x86_64__)
        unsigned mask = 3u << (2 * key);
        unsigned value;

        __asm__ volatile("xor %%ecx, %%ecx\n\trdpkru" : "=a"(value) : : "rcx", "rdx");
        value = (value & ~mask) | (rights << (2 * key));
        __asm__ volatile("xor %%ecx, %%ecx\n\txor %%edx, %%edx\n\twrpkru" : : "a"(value) : "rcx", "rdx");

        return 0;
#else
        (void)key;
        (void)rights;
        errno = ENOSYS;

        return -1;
#endif
    }

    static int sh_pkey_get(int key) {
#if defined(__x86_64__)
        unsigned value;

        __asm__ volatile("xor %%ecx, %%ecx\n\trdpkru" : "=a"(value) : : "rcx", "rdx");

        return (value >> (2 * key)) & 3;
#else
        (void)key;
        errno = ENOSYS;

        return -1;
#endif
    }

    // musl's glob_t already has the 64-bit layout glibc calls glob64_t.
    static int sh_glob64(const char* pattern, int flags, int (*failed)(const char*, int), glob_t* result) {
        return glob(pattern, flags, failed, result);
    }

    static void sh_globfree64(glob_t* result) {
        globfree(result);
    }

    static int sh_glob_pattern_p(const char* pattern, int quote) {
        for (const char* character = pattern; *character; ++character) {
            if (*character == '*' || *character == '?' || *character == '[') {
                return 1;
            }
            if (quote && *character == '\\' && character[1]) {
                ++character;
            }
        }

        return 0;
    }

    static int sh_isnanf(float value) {
        return isnan(value);
    }

    static int sh_isinff(float value) {
        return isinf(value);
    }

    static double sh_gamma(double value) {
        return lgamma(value);
    }

#if defined(__x86_64__)
    typedef __float128 Float128;
#else
    // On aarch64 long double already is binary128.
    typedef long double Float128;
#endif

    // On aarch64 long double is binary128, so these are exact. On x86-64
    // they round through double, converted by hand in integer arithmetic:
    // the vendored compiler-rt has no binary128 helpers where long double is
    // the 80-bit x87 type. The honest best without a native converter.
#if defined(__x86_64__)
    static Float128 extendedDouble(double from) {
        uint64_t bits;

        memcpy(&bits, &from, sizeof(bits));

        unsigned __int128 sign = (unsigned __int128)(bits >> 63) << 127;
        auto exponent = (int64_t)((bits >> 52) & 0x7ff);
        unsigned __int128 fraction = bits & ((1ull << 52) - 1);
        unsigned __int128 packed;

        if (exponent == 0x7ff) {
            // Infinity or NaN keeps its payload at the top of the fraction.
            packed = sign | ((unsigned __int128)0x7fff << 112) | (fraction << 60);
        } else if (exponent == 0 && !fraction) {
            packed = sign;
        } else {
            if (exponent == 0) {
                // A subnormal double normalizes in binary128's wider range.
                auto lead = 63 - __builtin_clzll((uint64_t)fraction);

                exponent = lead - 51;
                fraction = (fraction << (52 - lead)) & (((unsigned __int128)1 << 52) - 1);
            }
            packed = sign | ((unsigned __int128)(exponent - 1023 + 16383) << 112) | (fraction << 60);
        }

        Float128 value;

        memcpy(&value, &packed, sizeof(value));

        return value;
    }

    static double truncatedBinary128(Float128 from) {
        unsigned __int128 bits;

        memcpy(&bits, &from, sizeof(bits));

        uint64_t sign = (uint64_t)(bits >> 127) << 63;
        auto exponent = (int64_t)((bits >> 112) & 0x7fff);
        auto fraction = bits & (((unsigned __int128)1 << 112) - 1);
        uint64_t packed;

        if (exponent == 0x7fff) {
            packed = sign | (0x7ffull << 52) | (fraction ? 1ull << 51 : 0);
        } else {
            auto rebased = exponent - 16383 + 1023;
            auto mantissa = fraction | ((unsigned __int128)(exponent != 0) << 112);
            // Keep 53 bits: shift by 60 for normals, more into the double's
            // subnormal range, rounding to nearest even.
            auto shift = rebased > 0 ? 60 : 60 + 1 - rebased;

            if (rebased >= 0x7ff) {
                packed = sign | (0x7ffull << 52);
            } else if (shift > 114) {
                packed = sign;
            } else {
                auto kept = (uint64_t)(mantissa >> shift);
                auto rest = mantissa & (((unsigned __int128)1 << shift) - 1);
                auto half = (unsigned __int128)1 << (shift - 1);

                if (rest > half || (rest == half && (kept & 1))) {
                    ++kept;
                }
                if (rebased <= 0 && kept >> 53) {
                    ++rebased;
                    kept >>= 1;
                }
                if (kept >> 53) {
                    ++rebased;
                    kept >>= 1;
                }
                packed = sign | ((uint64_t)(rebased > 0 ? rebased : 0) << 52) | (kept & ((1ull << 52) - 1));
            }
        }

        double value;

        memcpy(&value, &packed, sizeof(value));

        return value;
    }
#endif

    static Float128 sh_strtof128(const char* text, char** end) {
#if defined(__aarch64__)
        return strtold(text, end);
#else
        return extendedDouble(strtod(text, end));
#endif
    }

    static Float128 sh_logf128(Float128 value) {
#if defined(__aarch64__)
        return logl((long double)value);
#else
        return extendedDouble(log(truncatedBinary128(value)));
#endif
    }

    static int sh_strfromf128(char* buffer, size_t size, const char* format, Float128 value) {
        // The strfrom format is '%', optional precision, one conversion
        // letter; reinsert it with the matching length modifier.
        char shape[32];
        auto length = strlen(format);

        if (length < 2 || length > sizeof(shape) - 2 || format[0] != '%') {
            errno = EINVAL;
            return -1;
        }
#if defined(__aarch64__)
        memcpy(shape, format, length - 1);
        shape[length - 1] = 'L';
        shape[length] = format[length - 1];
        shape[length + 1] = 0;

        return snprintf(buffer, size, shape, (long double)value);
#else
        memcpy(shape, format, length + 1);

        return snprintf(buffer, size, shape, truncatedBinary128(value));
#endif
    }

    // A per-caller-state generator behind glibc's random_r API: only these
    // functions ever touch the caller's state buffer, so its contents are
    // ours; splitmix over the buffer beats faking glibc's TYPE_x layouts.
    struct GlibcRandomData {
        uint64_t* state;
    };

    static int sh_initstate_r(unsigned seed, char* state, size_t size, GlibcRandomData* data) {
        if (!state || size < sizeof(uint64_t) || !data) {
            errno = EINVAL;
            return -1;
        }
        data->state = reinterpret_cast<uint64_t*>(state);
        *data->state = seed ? seed : 1;

        return 0;
    }

    static int sh_random_r(GlibcRandomData* data, int32_t* result) {
        if (!data || !data->state || !result) {
            errno = EINVAL;
            return -1;
        }

        auto value = *data->state;

        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        *data->state = value;
        *result = (int32_t)(value >> 33);

        return 0;
    }

    static int sh_srandom_r(unsigned seed, GlibcRandomData* data) {
        if (!data || !data->state) {
            errno = EINVAL;
            return -1;
        }
        *data->state = seed ? seed : 1;

        return 0;
    }

    // The _r database wrappers copy musl's static results into the caller's
    // buffer, which is the whole of the _r contract.
    static char* placeString(const char* text, char** cursor, char* end) {
        auto length = strlen(text) + 1;

        if (*cursor + length > end) {
            return nullptr;
        }

        auto* placed = *cursor;

        memcpy(placed, text, length);
        *cursor += length;

        return placed;
    }

    static char** placeStrings(char* const* list, char** cursor, char* end) {
        size_t count = 0;

        while (list[count]) {
            ++count;
        }

        auto misalignment = reinterpret_cast<uintptr_t>(*cursor) % sizeof(char*);

        if (misalignment) {
            *cursor += sizeof(char*) - misalignment;
        }

        auto** placed = reinterpret_cast<char**>(*cursor);

        *cursor += (count + 1) * sizeof(char*);
        if (*cursor > end) {
            return nullptr;
        }
        for (size_t index = 0; index < count; ++index) {
            if (!(placed[index] = placeString(list[index], cursor, end))) {
                return nullptr;
            }
        }
        placed[count] = nullptr;

        return placed;
    }

    static int placeProtoent(const struct protoent* source, struct protoent* destination, char* buffer, size_t size, struct protoent** result) {
        *result = nullptr;
        if (!source) {
            return 0;
        }

        auto* cursor = buffer;
        auto* end = buffer + size;

        destination->p_proto = source->p_proto;
        if (!(destination->p_name = placeString(source->p_name, &cursor, end)) || !(destination->p_aliases = placeStrings(source->p_aliases, &cursor, end))) {
            return ERANGE;
        }
        *result = destination;

        return 0;
    }

    static int sh_getprotobyname_r(const char* name, struct protoent* destination, char* buffer, size_t size, struct protoent** result) {
        return placeProtoent(getprotobyname(name), destination, buffer, size, result);
    }

    static int sh_getprotobynumber_r(int number, struct protoent* destination, char* buffer, size_t size, struct protoent** result) {
        return placeProtoent(getprotobynumber(number), destination, buffer, size, result);
    }

    static int sh_getprotoent_r(struct protoent* destination, char* buffer, size_t size, struct protoent** result) {
        return placeProtoent(getprotoent(), destination, buffer, size, result);
    }

    static int sh_getservent_r(struct servent* destination, char* buffer, size_t size, struct servent** result) {
        auto* source = getservent();

        *result = nullptr;
        if (!source) {
            return 0;
        }

        auto* cursor = buffer;
        auto* end = buffer + size;

        destination->s_port = source->s_port;
        if (!(destination->s_name = placeString(source->s_name, &cursor, end)) || !(destination->s_proto = placeString(source->s_proto, &cursor, end)) || !(destination->s_aliases = placeStrings(source->s_aliases, &cursor, end))) {
            return ERANGE;
        }
        *result = destination;

        return 0;
    }

    static int placeNetent(const struct netent* source, struct netent* destination, char* buffer, size_t size, struct netent** result, int* herror) {
        *result = nullptr;
        if (herror) {
            *herror = HOST_NOT_FOUND;
        }
        if (!source) {
            return 0;
        }

        auto* cursor = buffer;
        auto* end = buffer + size;

        destination->n_addrtype = source->n_addrtype;
        destination->n_net = source->n_net;
        if (!(destination->n_name = placeString(source->n_name, &cursor, end)) || !(destination->n_aliases = placeStrings(source->n_aliases, &cursor, end))) {
            return ERANGE;
        }
        *result = destination;

        return 0;
    }

    static int sh_getnetent_r(struct netent* destination, char* buffer, size_t size, struct netent** result, int* herror) {
        return placeNetent(getnetent(), destination, buffer, size, result, herror);
    }

    static int sh_getnetbyname_r(const char* name, struct netent* destination, char* buffer, size_t size, struct netent** result, int* herror) {
        return placeNetent(getnetbyname(name), destination, buffer, size, result, herror);
    }

    static int sh_getnetbyaddr_r(uint32_t net, int type, struct netent* destination, char* buffer, size_t size, struct netent** result, int* herror) {
        return placeNetent(getnetbyaddr(net, type), destination, buffer, size, result, herror);
    }

    static int sh_gethostent_r(struct hostent* destination, char* buffer, size_t size, struct hostent** result, int* herror) {
        auto* source = gethostent();

        *result = nullptr;
        if (herror) {
            *herror = HOST_NOT_FOUND;
        }
        if (!source) {
            return 0;
        }

        auto* cursor = buffer;
        auto* end = buffer + size;

        destination->h_addrtype = source->h_addrtype;
        destination->h_length = source->h_length;
        if (!(destination->h_name = placeString(source->h_name, &cursor, end)) || !(destination->h_aliases = placeStrings(source->h_aliases, &cursor, end))) {
            return ERANGE;
        }

        size_t addresses = 0;

        while (source->h_addr_list[addresses]) {
            ++addresses;
        }

        auto misalignment = reinterpret_cast<uintptr_t>(cursor) % sizeof(char*);

        cursor += misalignment ? sizeof(char*) - misalignment : 0;
        destination->h_addr_list = reinterpret_cast<char**>(cursor);
        cursor += (addresses + 1) * sizeof(char*);
        if (cursor + addresses * source->h_length > end) {
            return ERANGE;
        }
        for (size_t index = 0; index < addresses; ++index) {
            destination->h_addr_list[index] = cursor;
            memcpy(cursor, source->h_addr_list[index], source->h_length);
            cursor += source->h_length;
        }
        destination->h_addr_list[addresses] = nullptr;
        *result = destination;

        return 0;
    }

    static int sh_getpwent_r(struct passwd* destination, char* buffer, size_t size, struct passwd** result) {
        auto* source = getpwent();

        *result = nullptr;
        if (!source) {
            return ENOENT;
        }

        auto* cursor = buffer;
        auto* end = buffer + size;

        destination->pw_uid = source->pw_uid;
        destination->pw_gid = source->pw_gid;
        if (!(destination->pw_name = placeString(source->pw_name, &cursor, end)) || !(destination->pw_passwd = placeString(source->pw_passwd ? source->pw_passwd : "", &cursor, end)) || !(destination->pw_gecos = placeString(source->pw_gecos ? source->pw_gecos : "", &cursor, end)) || !(destination->pw_dir = placeString(source->pw_dir, &cursor, end)) || !(destination->pw_shell = placeString(source->pw_shell, &cursor, end))) {
            return ERANGE;
        }
        *result = destination;

        return 0;
    }

    static int sh_getgrent_r(struct group* destination, char* buffer, size_t size, struct group** result) {
        auto* source = getgrent();

        *result = nullptr;
        if (!source) {
            return ENOENT;
        }

        auto* cursor = buffer;
        auto* end = buffer + size;

        destination->gr_gid = source->gr_gid;
        if (!(destination->gr_name = placeString(source->gr_name, &cursor, end)) || !(destination->gr_passwd = placeString(source->gr_passwd ? source->gr_passwd : "", &cursor, end)) || !(destination->gr_mem = placeStrings(source->gr_mem, &cursor, end))) {
            return ERANGE;
        }
        *result = destination;

        return 0;
    }

    // The clock-parameterized waits over musl's CLOCK_REALTIME-based timed
    // calls: the deadline converts through "remaining time", which admits a
    // clock-jump race glibc's native versions do not have.
    static struct timespec convertDeadline(clockid_t clock, const struct timespec* deadline) {
        struct timespec source;
        struct timespec real;

        clock_gettime(clock, &source);
        clock_gettime(CLOCK_REALTIME, &real);

        auto nanoseconds = (deadline->tv_sec - source.tv_sec) * 1000000000ll + (deadline->tv_nsec - source.tv_nsec);
        auto absolute = real.tv_sec * 1000000000ll + real.tv_nsec + (nanoseconds > 0 ? nanoseconds : 0);

        return {absolute / 1000000000ll, absolute % 1000000000ll};
    }

    static int sh_pthread_cond_clockwait(pthread_cond_t* condition, pthread_mutex_t* mutex, clockid_t clock, const struct timespec* deadline) {
        auto real = convertDeadline(clock, deadline);

        return pthread_cond_timedwait(condition, mutex, &real);
    }

    static int sh_pthread_mutex_clocklock(pthread_mutex_t* mutex, clockid_t clock, const struct timespec* deadline) {
        if (!mutex) {
            return EINVAL;
        }

        auto real = convertDeadline(clock, deadline);

        return pthread_mutex_timedlock(mutex, &real);
    }

    static int sh_pthread_clockjoin_np(pthread_t thread, void** value, clockid_t clock, const struct timespec* deadline) {
        auto real = convertDeadline(clock, deadline);

        return pthread_timedjoin_np(thread, value, &real);
    }

    static int sh_sem_clockwait(sem_t* semaphore, clockid_t clock, const struct timespec* deadline) {
        auto real = convertDeadline(clock, deadline);

        return sem_timedwait(semaphore, &real);
    }

    static long long sh_isoc23_wcstoll(const wchar_t* text, wchar_t** end, int base) {
        return wcstoll(text, end, base);
    }

    static unsigned long long sh_isoc23_wcstoull(const wchar_t* text, wchar_t** end, int base) {
        return wcstoull(text, end, base);
    }

    static size_t sh_wcslcpy(wchar_t* destination, const wchar_t* source, size_t size) {
        auto length = wcslen(source);

        if (size) {
            auto copied = length < size - 1 ? length : size - 1;

            wmemcpy(destination, source, copied);
            destination[copied] = 0;
        }

        return length;
    }

    static size_t sh_wcslcat(wchar_t* destination, const wchar_t* source, size_t size) {
        auto used = wcsnlen(destination, size);

        if (used == size) {
            return size + wcslen(source);
        }

        return used + sh_wcslcpy(destination + used, source, size - used);
    }

    // Scheduling preferences musl does not model; accepting them changes
    // fairness, never correctness.
    static int sh_pthread_rwlockattr_setkind_np(void* attribute, int kind) {
        (void)attribute;
        if (kind < 0 || kind > 2) {
            return EINVAL;
        }

        return 0;
    }

    static int sh_pthread_attr_setaffinity_np(void* attribute, size_t size, const void* set) {
        (void)attribute;
        (void)size;
        (void)set;

        return 0;
    }

    // The pre-2.34 glibc cleanup ABI: pthread_cleanup_push registered a
    // longjmp buffer for the cancellation unwinder. Without glibc-style
    // cancellation the registration chain is never walked, so registering is
    // a no-op — but reaching the unwinder itself means a cancellation we
    // cannot deliver, and that stays loud.
    static void sh_pthread_register_cancel(void* buffer) {
        (void)buffer;
    }

    static void sh_pthread_unregister_cancel(void* buffer) {
        (void)buffer;
    }

    [[noreturn]] static void sh_pthread_unwind_next(void* buffer) {
        (void)buffer;
        fputs("glibc bridge: __pthread_unwind_next: glibc-style cancellation is not supported\n", stderr);
        abort();
    }

    static void sh_error(int status, int number, const char* format, ...) {
        fflush(stdout);
        fprintf(stderr, "%s: ", program_invocation_short_name);

        va_list arguments;

        va_start(arguments, format);
        vfprintf(stderr, format, arguments);
        va_end(arguments);
        if (number) {
            fprintf(stderr, ": %s", strerror(number));
        }
        fputc('\n', stderr);
        if (status) {
            exit(status);
        }
    }

    static void sh_error_at_line(int status, int number, const char* file, unsigned line, const char* format, ...) {
        fflush(stdout);
        fprintf(stderr, "%s:%s:%u: ", program_invocation_short_name, file, line);

        va_list arguments;

        va_start(arguments, format);
        vfprintf(stderr, format, arguments);
        va_end(arguments);
        if (number) {
            fprintf(stderr, ": %s", strerror(number));
        }
        fputc('\n', stderr);
        if (status) {
            exit(status);
        }
    }

    // The BSD signal mask in an int, over the modern set.
    static int sh_sigsetmask(int mask) {
        sigset_t set;
        sigset_t old;

        sigemptyset(&set);
        for (int signal = 1; signal <= 32; ++signal) {
            if (mask & (1 << (signal - 1))) {
                sigaddset(&set, signal);
            }
        }
        if (sigprocmask(SIG_SETMASK, &set, &old)) {
            return -1;
        }

        auto previous = 0;

        for (int signal = 1; signal <= 32; ++signal) {
            if (sigismember(&old, signal)) {
                previous |= 1 << (signal - 1);
            }
        }

        return previous;
    }

    static const char* sh_sigabbrev_np(int signal) {
        static const char* const names[] = {
            nullptr, "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS",
            "FPE", "KILL", "USR1", "SEGV", "USR2", "PIPE", "ALRM", "TERM",
            "STKFLT", "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU", "URG",
            "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "POLL", "PWR", "SYS",
        };

        if (signal > 0 && signal < static_cast<int>(sizeof(names) / sizeof(names[0]))) {
            return names[signal];
        }

        return nullptr;
    }

    static const char* sh_sigdescr_np(int signal) {
        return strsignal(signal);
    }

    // libgcc's __register_frame takes a whole .eh_frame section, CIEs and
    // FDEs up to a zero terminator — what JIT compilers such as LuaJIT hand
    // it for generated code. The vendored libunwind's takes a single FDE, so
    // the bridge walks the section and registers its FDEs one by one.
    template <void (*Apply)(const void*)>
    static void sh_eh_frame_each(const void* section) {
        auto* entry = static_cast<const unsigned char*>(section);

        for (;;) {
            uint32_t length;

            memcpy(&length, entry, sizeof(length));
            if (!length) {
                return;
            }

            size_t header = sizeof(length);
            uint64_t size = length;

            if (length == UINT32_MAX) {
                memcpy(&size, entry + header, sizeof(size));
                header += sizeof(size);
            }

            uint32_t cieId;

            memcpy(&cieId, entry + header, sizeof(cieId));
            if (cieId) {
                Apply(entry);
            }
            entry += header + size;
        }
    }

    static void sh_register_frame(const void* section) {
        sh_eh_frame_each<__register_frame>(section);
    }

    static void sh_deregister_frame(const void* section) {
        sh_eh_frame_each<__deregister_frame>(section);
    }

    // getopt's four state variables are ABI, and glibc executables carry
    // COPY relocations for them: every loaded image binds optind to the
    // executable's copy while musl's parser advances its own. The wrappers
    // shuttle the state into musl's variables and back around every call,
    // through whatever definition the loaded images actually bound; with no
    // guest definition — the library case — musl's own variables already
    // are the ABI and nothing needs moving.
    struct GlibcGetoptState {
        int* index;
        char** argument;
        int* error;
        int* option;
    };

    static GlibcGetoptState sh_getopt_state(void) {
        GlibcGetoptState state;

        state.index = static_cast<int*>(ElfImage::lookupGlobal("optind"));
        state.argument = static_cast<char**>(ElfImage::lookupGlobal("optarg"));
        state.error = static_cast<int*>(ElfImage::lookupGlobal("opterr"));
        state.option = static_cast<int*>(ElfImage::lookupGlobal("optopt"));

        return state;
    }

    static void sh_getopt_pull(const GlibcGetoptState& state) {
        if (state.index && state.index != &optind) {
            optind = *state.index;
        }
        if (state.error && state.error != &opterr) {
            opterr = *state.error;
        }
    }

    static void sh_getopt_push(const GlibcGetoptState& state) {
        if (state.index && state.index != &optind) {
            *state.index = optind;
        }
        if (state.argument && state.argument != &optarg) {
            *state.argument = optarg;
        }
        if (state.option && state.option != &optopt) {
            *state.option = optopt;
        }
    }

    // COPY relocations give a guest executable its own environ pointer.
    // Readers scan that table directly: even concurrent getenv calls must
    // not write musl's global. Mutating libc calls still pull/push the pointer
    // and, like native setenv/putenv, require the caller to exclude readers.
    static char*** sh_guest_environ(void) {
        static char*** cached;
        auto* guest = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);

        if (!guest) {
            for (auto* name : {"environ", "__environ", "_environ"}) {
                if (auto* found = static_cast<char***>(ElfImage::lookupGlobal(name)); found && found != &environ) {
                    guest = found;
                    __atomic_store_n(&cached, guest, __ATOMIC_RELEASE);
                    break;
                }
            }
        }

        return guest;
    }

    static char** sh_environ(void) {
        auto* guest = sh_guest_environ();

        return guest ? *guest : environ;
    }

    static void sh_environ_pull(void) {
        auto* current = sh_environ();

        if (environ != current) {
            environ = current;
        }
    }

    static void sh_environ_push(void) {
        if (auto* guest = sh_guest_environ(); guest) {
            *guest = environ;
        }
    }

    static char* sh_getenv(const char* name) {
        auto length = strlen(name);

        if (!length || strchr(name, '=')) {
            return nullptr;
        }
        if (auto* entries = sh_environ(); entries) {
            for (; *entries; ++entries) {
                if (!strncmp(*entries, name, length) && (*entries)[length] == '=') {
                    return *entries + length + 1;
                }
            }
        }

        return nullptr;
    }

    static int sh_setenv(const char* name, const char* value, int overwrite) {
        sh_environ_pull();

        auto result = setenv(name, value, overwrite);

        sh_environ_push();

        return result;
    }

    static int sh_unsetenv(const char* name) {
        sh_environ_pull();

        auto result = unsetenv(name);

        sh_environ_push();

        return result;
    }

    static int sh_putenv(char* string) {
        sh_environ_pull();

        auto result = putenv(string);

        sh_environ_push();

        return result;
    }

    static int sh_clearenv(void) {
        sh_environ_pull();

        auto result = clearenv();

        sh_environ_push();

        return result;
    }

    static int sh_execv(const char* path, char* const argv[]) {
        return execve(path, argv, sh_environ());
    }

    static int sh_execvp(const char* file, char* const argv[]) {
        sh_environ_pull();

        return execvp(file, argv);
    }

    static int sh_execvpe(const char* file, char* const argv[], char* const envp[]) {
        // PATH comes from the caller's environment, not the explicit envp.
        sh_environ_pull();

        return execvpe(file, argv, envp);
    }

    static int sh_exec_list(const char* path, const char* first, va_list arguments, bool search) {
        va_list countArguments;
        va_copy(countArguments, arguments);
        size_t count = 1;
        while (va_arg(countArguments, char*)) {
            ++count;
        }
        va_end(countArguments);

        // Keep the argument vector on the stack, as musl's execl does:
        // exec after fork must not allocate through a possibly locked heap.
        auto** argv = static_cast<char**>(__builtin_alloca((count + 1) * sizeof(char*)));
        argv[0] = const_cast<char*>(first);
        for (size_t index = 1; index < count; ++index) {
            argv[index] = va_arg(arguments, char*);
        }
        argv[count] = nullptr;

        return search ? sh_execvp(path, argv) : sh_execv(path, argv);
    }

    static int sh_execl(const char* path, const char* first, ...) {
        va_list arguments;
        va_start(arguments, first);
        auto result = sh_exec_list(path, first, arguments, false);
        va_end(arguments);

        return result;
    }

    static int sh_execlp(const char* file, const char* first, ...) {
        va_list arguments;
        va_start(arguments, first);
        auto result = sh_exec_list(file, first, arguments, true);
        va_end(arguments);

        return result;
    }

    static int sh_system(const char* command) {
        sh_environ_pull();

        return system(command);
    }

    static FILE* sh_popen(const char* command, const char* mode) {
        sh_environ_pull();

        return popen(command, mode);
    }

    static void sh_tzset(void) {
        sh_environ_pull();
        tzset();
    }

    enum class GetoptKind {
        Short,
        Posix,
        Long,
        LongOnly,
    };

    enum class GetoptOrder {
        Require,
        Return,
        Permute,
    };

    // getopt is process-global, including the unfinished short-option group
    // and the operands waiting to be exchanged with completed options.
    struct GlibcGetoptScan {
        bool initialized = false;
        bool inElement = false;
        int firstOperand = 0;
        int lastOperand = 0;
        GetoptOrder order = GetoptOrder::Require;
    };

    static GlibcGetoptScan getoptScan;

    struct GetoptLongMatch {
        bool longOption = false;
        const char* prefix = nullptr;
        const char* start = nullptr;
        size_t length = 0;
        int count = 0;
        int index = -1;
    };

    static bool sh_getopt_is_option(const char* argument) {
        return argument[0] == '-' && argument[1];
    }

    // Moves the parsed elements [first, end) in front of the operands
    // [skipped, first) that the scan stepped over, the way glibc's exchange
    // leaves them.
    static void sh_getopt_rotate(char* const argv[], int skipped, int first, int end) {
        auto** vector = const_cast<char**>(argv);

        for (int index = first; index < end; ++index, ++skipped) {
            auto* parsed = vector[index];

            memmove(vector + skipped + 1, vector + skipped, (index - skipped) * sizeof(char*));
            vector[skipped] = parsed;
        }
    }

    static void sh_getopt_exchange(char* const argv[]) {
        sh_getopt_rotate(argv, getoptScan.firstOperand, getoptScan.lastOperand, optind);
        getoptScan.firstOperand += optind - getoptScan.lastOperand;
        getoptScan.lastOperand = optind;
    }

    // Match musl's choice between a long option and a short-option fallback.
    // Keeping that choice explicit also lets a successful '?' return value
    // be distinguished from an error without reserving a long option's val.
    static GetoptLongMatch sh_getopt_match(const char* element, const char* options, const struct option* longOptions, GetoptKind kind) {
        GetoptLongMatch match;

        if (!longOptions || element[0] != '-' || !((kind == GetoptKind::LongOnly && element[1] && element[1] != '-') || (element[1] == '-' && element[2]))) {
            return match;
        }

        match.prefix = element[1] == '-' ? "--" : "-";
        match.start = element + strlen(match.prefix);
        match.length = strcspn(match.start, "=");
        for (int index = 0; longOptions[index].name; ++index) {
            if (strncmp(longOptions[index].name, match.start, match.length)) {
                continue;
            }
            match.index = index;
            if (!longOptions[index].name[match.length]) {
                match.count = 1;
                break;
            }
            ++match.count;
        }
        // A one-character long-only name that is also a short option goes
        // to musl's short parser.
        if (match.count == 1 && kind == GetoptKind::LongOnly && element[1] != '-' && static_cast<int>(match.length) == mblen(match.start, MB_LEN_MAX)) {
            for (const char* option = options; *option; ++option) {
                if (!strncmp(option, match.start, match.length)) {
                    ++match.count;
                    break;
                }
            }
        }
        match.longOption = match.count == 1 || element[1] == '-';

        return match;
    }

    // glibc's wording for the diagnostics musl was told to keep quiet about.
    // The element is classified the way musl's parser just classified it:
    // a long option, or failing that its short-option fallback.
    static void sh_getopt_complain(const char* program, const char* element, const char* options, const struct option* longOptions, const GetoptLongMatch& match) {
        if (match.longOption) {
            if (match.count == 1) {
                const auto& option = longOptions[match.index];

                if (match.start[match.length] == '=') {
                    fprintf(stderr, "%s: option '%s%s' doesn't allow an argument\n", program, match.prefix, option.name);
                } else {
                    fprintf(stderr, "%s: option '%s%s' requires an argument\n", program, match.prefix, option.name);
                }
                return;
            }
            if (!match.count) {
                fprintf(stderr, "%s: unrecognized option '%s'\n", program, element);
                return;
            }
            fprintf(stderr, "%s: option '%s' is ambiguous; possibilities:", program, element);
            for (int index = 0; longOptions[index].name; ++index) {
                if (!strncmp(longOptions[index].name, match.start, match.length)) {
                    fprintf(stderr, " '--%s'", longOptions[index].name);
                }
            }
            fputc('\n', stderr);
            return;
        }

        char spelled[MB_LEN_MAX + 1] = {};
        int length = wctomb(spelled, optopt);
        const char* specification = optopt != ':' && length == 1 ? strchr(options, optopt) : nullptr;

        if (length < 1) {
            spelled[0] = '?';
        }
        if (specification && specification[1] == ':') {
            fprintf(stderr, "%s: option requires an argument -- '%s'\n", program, spelled);
        } else {
            fprintf(stderr, "%s: invalid option -- '%s'\n", program, spelled);
        }
    }

    // Exchange completed options only when starting the next argv element.
    // In particular, optind keeps pointing at the original short-option
    // group until its final character has been consumed. musl handles each
    // selected option, with its own permutation and diagnostics bypassed.
    static int sh_getopt_run(int argc, char* const argv[], const char* options, const struct option* longOptions, int* longIndex, GetoptKind kind) {
        auto state = sh_getopt_state();
        auto finish = [&](int result) {
            sh_getopt_push(state);
            return result;
        };

        sh_getopt_pull(state);
        optarg = nullptr;
        if (!getoptScan.initialized || !optind) {
            auto initial = optind ? optind : 1;

            // Reset musl's cursor as well as the bridge's permutation state.
            optind = 0;
            getopt(0, argv, options);
            optind = initial;
            getoptScan.initialized = true;
            getoptScan.inElement = false;
            getoptScan.firstOperand = optind;
            getoptScan.lastOperand = optind;
            if (options[0] == '-') {
                getoptScan.order = GetoptOrder::Return;
            } else if (options[0] == '+' || kind == GetoptKind::Posix || sh_getenv("POSIXLY_CORRECT")) {
                getoptScan.order = GetoptOrder::Require;
            } else {
                getoptScan.order = GetoptOrder::Permute;
            }
        }

        if (!getoptScan.inElement) {
            // optind=1 can rewind a completed parse without reinitializing
            // the ordering mode; optind=0 also rereads the environment.
            getoptScan.firstOperand = std::min(getoptScan.firstOperand, optind);
            getoptScan.lastOperand = std::min(getoptScan.lastOperand, optind);
            if (getoptScan.order == GetoptOrder::Permute) {
                if (getoptScan.firstOperand != getoptScan.lastOperand && getoptScan.lastOperand != optind) {
                    sh_getopt_exchange(argv);
                } else if (getoptScan.lastOperand != optind) {
                    getoptScan.firstOperand = optind;
                }
                while (optind < argc && argv[optind] && !sh_getopt_is_option(argv[optind])) {
                    ++optind;
                }
                getoptScan.lastOperand = optind;
            }
            if (optind < argc && argv[optind] && !strcmp(argv[optind], "--")) {
                ++optind;
                if (getoptScan.firstOperand != getoptScan.lastOperand && getoptScan.lastOperand != optind) {
                    sh_getopt_exchange(argv);
                } else if (getoptScan.firstOperand == getoptScan.lastOperand) {
                    getoptScan.firstOperand = optind;
                }
                getoptScan.lastOperand = argc;
                optind = argc;
            }
            if (optind >= argc || !argv[optind]) {
                if (getoptScan.firstOperand != getoptScan.lastOperand) {
                    optind = getoptScan.firstOperand;
                }
                return finish(-1);
            }
            if (!sh_getopt_is_option(argv[optind])) {
                if (getoptScan.order == GetoptOrder::Require) {
                    return finish(-1);
                }
                optarg = argv[optind++];
                return finish(1);
            }
        }

        int first = optind;
        const char* element = argv[first];
        const char* bare = options + (options[0] == '+' || options[0] == '-');
        auto match = getoptScan.inElement ? GetoptLongMatch{} : sh_getopt_match(element, bare, longOptions, kind);
        int report = opterr;
        int previousOption = optopt;
        int parsedLong = -1;
        int result;

        opterr = 0;
        if (match.longOption) {
            result = kind == GetoptKind::LongOnly ? getopt_long_only(argc, argv, options, longOptions, &parsedLong) : getopt_long(argc, argv, options, longOptions, &parsedLong);
            if (parsedLong >= 0 && longIndex) {
                *longIndex = parsedLong;
            }
        } else {
            // A short-option error always sets optopt to a character. -1
            // cannot be that character; long options can have any int val,
            // so their successful parse is identified by longIndex instead.
            optopt = -1;
            result = getopt(argc, argv, options);
        }
        opterr = report;
        bool failed = (result == '?' || result == ':') && (match.longOption ? parsedLong < 0 : optopt != -1);
        if (!match.longOption && !failed) {
            optopt = previousOption;
        }
        if (optind > argc) {
            optind = argc;
        }
        getoptScan.inElement = optind == first;
        if (failed && result == '?' && report && bare[0] != ':') {
            sh_getopt_complain(argv[0], element, bare, longOptions, match);
        }

        return finish(result);
    }

    static int sh_getopt(int argc, char* const argv[], const char* options) {
        return sh_getopt_run(argc, argv, options, nullptr, nullptr, GetoptKind::Short);
    }

    static int sh_posix_getopt(int argc, char* const argv[], const char* options) {
        return sh_getopt_run(argc, argv, options, nullptr, nullptr, GetoptKind::Posix);
    }

    static int sh_getopt_long(int argc, char* const argv[], const char* options, const struct option* longOptions, int* longIndex) {
        return sh_getopt_run(argc, argv, options, longOptions, longIndex, GetoptKind::Long);
    }

    static int sh_getopt_long_only(int argc, char* const argv[], const char* options, const struct option* longOptions, int* longIndex) {
        return sh_getopt_run(argc, argv, options, longOptions, longIndex, GetoptKind::LongOnly);
    }

    // glibc's getaddrinfo grew IDN flag bits musl's rejects outright with
    // EAI_BADFLAGS; apt passes AI_IDN on every lookup. The bridge drops the
    // glibc-only bits — musl never transliterates hostnames anyway.
    static int sh_getaddrinfo(const char* node, const char* service, const struct addrinfo* hints, struct addrinfo** result) {
        struct addrinfo cleaned;

        if (hints) {
            cleaned = *hints;
            // AI_IDN, AI_CANONIDN, and their two long-deprecated companions.
            cleaned.ai_flags &= ~0x03c0;
            hints = &cleaned;
        }

        return getaddrinfo(node, service, hints, result);
    }

    // glibc's fgetpwent and fgetgrent say end-of-file with ENOENT; musl
    // leaves errno alone, and a caller distinguishing the end from an error
    // — systemd's sysusers — reads stale garbage.
    static struct passwd* sh_fgetpwent(FILE* stream) {
        errno = 0;

        auto* entry = fgetpwent(stream);

        if (!entry && !errno) {
            errno = ENOENT;
        }

        return entry;
    }

    static struct group* sh_fgetgrent(FILE* stream) {
        errno = 0;

        auto* entry = fgetgrent(stream);

        if (!entry && !errno) {
            errno = ENOENT;
        }

        return entry;
    }

    // glibc's unbuffered streams write flat; musl's would writev with an
    // empty leading segment, which procfs attribute files reject. The
    // moment a guest turns a stream unbuffered, its writer is swapped.
    static int sh_setvbuf(FILE* stream, char* buffer, int mode, size_t size) {
        auto result = setvbuf(stream, buffer, mode, size);

        if (!result && mode == _IONBF) {
            soloReplaceWriteFunc(stream);
        }

        return result;
    }

    static void sh_setbuf(FILE* stream, char* buffer) {
        sh_setvbuf(stream, buffer, buffer ? _IOFBF : _IONBF, BUFSIZ);
    }

    static void sh_setbuffer(FILE* stream, char* buffer, size_t size) {
        sh_setvbuf(stream, buffer, buffer ? _IOFBF : _IONBF, size);
    }

    // The gcompat harvest: Adélie's compatibility layer catalogues the glibc
    // long tail LSB binaries still import; the forwards below are rewritten
    // over the bridge, and the fenv trio is implemented for real where
    // gcompat politely lies.

#if defined(__x86_64__)
    // Unmasking an exception bit in the x87 control word and MXCSR arms the
    // trap; the return value is the previously armed set, glibc's contract.
    static int sh_feenableexcept(int excepts) {
        excepts &= FE_ALL_EXCEPT;

        unsigned short control;

        __asm__("fnstcw %0" : "=m"(control));

        auto previous = static_cast<int>(~control) & FE_ALL_EXCEPT;

        control = static_cast<unsigned short>(control & ~excepts);
        __asm__ volatile("fldcw %0" : : "m"(control));

        unsigned status;

        __asm__("stmxcsr %0" : "=m"(status));
        status &= ~(static_cast<unsigned>(excepts) << 7);
        __asm__ volatile("ldmxcsr %0" : : "m"(status));

        return previous;
    }

    static int sh_fedisableexcept(int excepts) {
        excepts &= FE_ALL_EXCEPT;

        unsigned short control;

        __asm__("fnstcw %0" : "=m"(control));

        auto previous = static_cast<int>(~control) & FE_ALL_EXCEPT;

        control = static_cast<unsigned short>(control | excepts);
        __asm__ volatile("fldcw %0" : : "m"(control));

        unsigned status;

        __asm__("stmxcsr %0" : "=m"(status));
        status |= static_cast<unsigned>(excepts) << 7;
        __asm__ volatile("ldmxcsr %0" : : "m"(status));

        return previous;
    }

    static int sh_fegetexcept(void) {
        unsigned short control;

        __asm__("fnstcw %0" : "=m"(control));

        return static_cast<int>(~control) & FE_ALL_EXCEPT;
    }
#elif defined(__aarch64__)
    // FPCR trap-enable bits sit eight above the exception flags; hardware
    // without trapping support ignores the write, and glibc answers -1 when
    // the bits refuse to stick.
    static int sh_feenableexcept(int excepts) {
        excepts &= FE_ALL_EXCEPT;

        unsigned long control;

        __asm__("mrs %0, fpcr" : "=r"(control));

        auto previous = static_cast<int>(control >> 8) & FE_ALL_EXCEPT;

        __asm__ volatile("msr fpcr, %0" : : "r"(control | (static_cast<unsigned long>(excepts) << 8)));
        __asm__("mrs %0, fpcr" : "=r"(control));
        if ((static_cast<int>(control >> 8) & excepts) != excepts) {
            return -1;
        }

        return previous;
    }

    static int sh_fedisableexcept(int excepts) {
        excepts &= FE_ALL_EXCEPT;

        unsigned long control;

        __asm__("mrs %0, fpcr" : "=r"(control));

        auto previous = static_cast<int>(control >> 8) & FE_ALL_EXCEPT;

        __asm__ volatile("msr fpcr, %0" : : "r"(control & ~(static_cast<unsigned long>(excepts) << 8)));

        return previous;
    }

    static int sh_fegetexcept(void) {
        unsigned long control;

        __asm__("mrs %0, fpcr" : "=r"(control));

        return static_cast<int>(control >> 8) & FE_ALL_EXCEPT;
    }
#endif

    // The classification trio as the functions old binaries import; the
    // headers only give macros.
    static int sh_isinf(double value) { return isinf(value) ? (value < 0 ? -1 : 1) : 0; }
    static int sh_isinfl(long double value) { return isinf(value) ? (value < 0 ? -1 : 1) : 0; }
    static int sh_isnan(double value) { return isnan(value) != 0; }
    static int sh_isnanl(long double value) { return isnan(value) != 0; }
    static int sh_finite(double value) { return isfinite(value) != 0; }
    static int sh_finitef(float value) { return isfinite(value) != 0; }
    static int sh_finitel(long double value) { return isfinite(value) != 0; }

    // musl carries no long double Bessel or scalb variants; the double ones
    // hold every bit of precision the x87 results ever had.
    static long double sh_j0l(long double value) { return j0(static_cast<double>(value)); }
    static long double sh_j1l(long double value) { return j1(static_cast<double>(value)); }
    static long double sh_jnl(int order, long double value) { return jn(order, static_cast<double>(value)); }
    static long double sh_y0l(long double value) { return y0(static_cast<double>(value)); }
    static long double sh_y1l(long double value) { return y1(static_cast<double>(value)); }
    static long double sh_ynl(int order, long double value) { return yn(order, static_cast<double>(value)); }
    static long double sh_scalbl(long double value, long double exponent) { return scalb(static_cast<double>(value), static_cast<double>(exponent)); }

    // The reentrant fgetpwent and fgetgrent: musl parses into its own
    // static storage, the copy into the caller's buffer is ours.
    static int sh_fgetpwent_r(FILE* stream, struct passwd* record, char* buffer, size_t size, struct passwd** result) {
        *result = nullptr;

        auto* parsed = sh_fgetpwent(stream);

        if (!parsed) {
            return ENOENT;
        }

        auto* cursor = buffer;
        auto* end = buffer + size;
        auto place = [&cursor, end](char*& field) {
            if (!field) {
                return true;
            }

            auto length = strlen(field) + 1;

            if (cursor + length > end) {
                return false;
            }
            memcpy(cursor, field, length);
            field = cursor;
            cursor += length;

            return true;
        };

        *record = *parsed;
        if (!place(record->pw_name) || !place(record->pw_passwd) || !place(record->pw_gecos) || !place(record->pw_dir) || !place(record->pw_shell)) {
            return ERANGE;
        }
        *result = record;

        return 0;
    }

    static int sh_fgetgrent_r(FILE* stream, struct group* record, char* buffer, size_t size, struct group** result) {
        *result = nullptr;

        auto* parsed = sh_fgetgrent(stream);

        if (!parsed) {
            return ENOENT;
        }

        auto* cursor = buffer;
        auto* end = buffer + size;
        auto place = [&cursor, end](char*& field) {
            if (!field) {
                return true;
            }

            auto length = strlen(field) + 1;

            if (cursor + length > end) {
                return false;
            }
            memcpy(cursor, field, length);
            field = cursor;
            cursor += length;

            return true;
        };

        *record = *parsed;
        if (!place(record->gr_name) || !place(record->gr_passwd)) {
            return ERANGE;
        }

        // The member vector: the pointers first, the strings after.
        size_t members = 0;

        while (parsed->gr_mem && parsed->gr_mem[members]) {
            ++members;
        }

        auto aligned = reinterpret_cast<char*>((reinterpret_cast<uintptr_t>(cursor) + alignof(char*) - 1) & ~(alignof(char*) - 1));
        auto** vector = reinterpret_cast<char**>(aligned);

        cursor = aligned + (members + 1) * sizeof(char*);
        if (cursor > end) {
            return ERANGE;
        }
        for (size_t index = 0; index < members; ++index) {
            vector[index] = parsed->gr_mem[index];
            if (!place(vector[index])) {
                return ERANGE;
            }
        }
        vector[members] = nullptr;
        record->gr_mem = vector;
        *result = record;

        return 0;
    }

    // Rewinds our random_r stream onto a previously initialized state
    // buffer, matching sh_initstate_r's layout.
    static int sh_setstate_r(char* state, GlibcRandomData* data) {
        if (!state || !data) {
            errno = EINVAL;
            return -1;
        }
        data->state = reinterpret_cast<uint64_t*>(state);

        return 0;
    }

    // LSB says the caller gets nothing when there is no accounting
    // database; musl never keeps one.
    static int sh_getutent_r(struct utmpx* buffer, struct utmpx** result) {
        (void)buffer;
        *result = nullptr;

        return -1;
    }

    // The resolver's state-carrying spellings over musl's stateless ones.
    static int sh_dn_expand(const unsigned char* message, const unsigned char* end, const unsigned char* compressed, char* expanded, int size) {
        return dn_expand(message, end, compressed, expanded, size);
    }

    static int sh_xpg_sigpause(int signal) {
        return sigpause(signal);
    }

    static struct cmsghdr* sh_cmsg_nxthdr(struct msghdr* message, struct cmsghdr* control) {
        return CMSG_NXTHDR(message, control);
    }

    static int sh_pthread_yield(void) {
        return sched_yield();
    }

    static int sh_mutexattr_getkind(const pthread_mutexattr_t* attributes, int* kind) {
        return pthread_mutexattr_gettype(attributes, kind);
    }

    static int sh_mutexattr_setkind(pthread_mutexattr_t* attributes, int kind) {
        return pthread_mutexattr_settype(attributes, kind);
    }

    static char* sh_tmpnam_r(char* buffer) {
        return buffer ? tmpnam(buffer) : nullptr;
    }

    static int sh_io_feof(FILE* stream) {
        return feof(stream);
    }

    static int sh_io_puts(const char* text) {
        return puts(text);
    }

    static int sh_group_member(gid_t group) {
        if (getgid() == group || getegid() == group) {
            return 1;
        }

        gid_t groups[64];
        auto count = getgroups(64, groups);

        for (int index = 0; index < count; ++index) {
            if (groups[index] == group) {
                return 1;
            }
        }

        return 0;
    }

    static unsigned long long sh_gnu_dev_makedev(unsigned major, unsigned minor) {
        return makedev(major, minor);
    }

    static const char* sh_gnu_get_libc_release(void) {
        return "stable";
    }

    static int sh_getlogin_r_chk(char* buffer, size_t size, size_t bufferSize) {
        if (size > bufferSize) {
            sh_fortify_fail();
        }
        return getlogin_r(buffer, size);
    }

    static int sh_ttyname_r_chk(int descriptor, char* buffer, size_t size, size_t bufferSize) {
        if (size > bufferSize) {
            sh_fortify_fail();
        }
        return ttyname_r(descriptor, buffer, size);
    }

    static size_t sh_strcspn_c2(const char* text, int first, int second) {
        size_t length = 0;

        while (text[length] && text[length] != first && text[length] != second) {
            ++length;
        }

        return length;
    }

    static void* sh_memfrob(void* memory, size_t size) {
        auto* bytes = static_cast<unsigned char*>(memory);

        for (size_t index = 0; index < size; ++index) {
            bytes[index] ^= 42;
        }

        return memory;
    }

    static char* sh_strfry(char* text) {
        static unsigned seed = 42;
        auto length = strlen(text);

        for (size_t index = 0; index + 1 < length; ++index) {
            seed = seed * 1103515245 + 12345;

            auto other = index + seed % (length - index);
            auto held = text[index];

            text[index] = text[other];
            text[other] = held;
        }

        return text;
    }

    // The __*_internal spellings carry glibc's digit-grouping argument; a
    // nonzero group was never implemented there either.
    static double sh_strtod_internal(const char* text, char** end, int group) {
        (void)group;
        return strtod(text, end);
    }

    static float sh_strtof_internal(const char* text, char** end, int group) {
        (void)group;
        return strtof(text, end);
    }

    static long double sh_strtold_internal(const char* text, char** end, int group) {
        (void)group;
        return strtold(text, end);
    }

    static long sh_strtol_internal(const char* text, char** end, int base, int group) {
        (void)group;
        return strtol(text, end, base);
    }

    static long sh_wcstol_internal(const wchar_t* text, wchar_t** end, int base, int group) {
        (void)group;
        return wcstol(text, end, base);
    }

    // The locale-taking numeric parsers; musl parses the C locale only.
    static long long sh_strtoll_l(const char* text, char** end, int base, locale_t locale) {
        (void)locale;
        return strtoll(text, end, base);
    }

    static unsigned long long sh_strtoull_l(const char* text, char** end, int base, locale_t locale) {
        (void)locale;
        return strtoull(text, end, base);
    }

    static double sh_wcstod_l(const wchar_t* text, wchar_t** end, locale_t locale) {
        (void)locale;
        return wcstod(text, end);
    }

    static long sh_wcstol_l(const wchar_t* text, wchar_t** end, int base, locale_t locale) {
        (void)locale;
        return wcstol(text, end, base);
    }

    static unsigned long sh_wcstoul_l(const wchar_t* text, wchar_t** end, int base, locale_t locale) {
        (void)locale;
        return wcstoul(text, end, base);
    }

    static wchar_t* sh_wcscpy_chk(wchar_t* destination, const wchar_t* source, size_t destinationSize) {
        if (wcslen(source) >= destinationSize) {
            sh_fortify_fail();
        }
        return wcscpy(destination, source);
    }

    static wchar_t* sh_wcscat_chk(wchar_t* destination, const wchar_t* source, size_t destinationSize) {
        if (wcslen(destination) + wcslen(source) >= destinationSize) {
            sh_fortify_fail();
        }
        return wcscat(destination, source);
    }

    static int sh_fwprintf_chk(FILE* stream, int flag, const wchar_t* format, ...) {
        (void)flag;

        va_list arguments;

        va_start(arguments, format);

        auto result = vfwprintf(stream, format, arguments);

        va_end(arguments);

        return result;
    }

    static int sh_vfwprintf_chk(FILE* stream, int flag, const wchar_t* format, va_list arguments) {
        (void)flag;
        return vfwprintf(stream, format, arguments);
    }

    // glibc's own message catalog name, referenced by its gettext callers.
    static const char sh_libc_intl_domainname[] = "libc";

    // mallinfo-era tracing hooks: nothing to trace in musl's allocator.
    static void sh_mtrace(void) {
    }

    static void sh_muntrace(void) {
    }

    static int sh_epoll_pwait2(int descriptor, struct epoll_event* events, int count, const struct timespec* timeout, const sigset_t* mask) {
        auto result = syscall(SYS_epoll_pwait2, descriptor, events, count, timeout, mask, _NSIG / 8);

        if (result < 0 && errno == ENOSYS) {
            auto milliseconds = -1;

            if (timeout) {
                milliseconds = static_cast<int>(timeout->tv_sec * 1000 + (timeout->tv_nsec + 999999) / 1000000);
            }

            return epoll_pwait(descriptor, events, count, milliseconds, mask);
        }

        return static_cast<int>(result);
    }

    static size_t sh_fread_unlocked_chk(void* destination, size_t destination_size, size_t element_size, size_t element_count, FILE* stream) {
        if (element_size && element_count > destination_size / element_size) {
            sh_fortify_fail();
        }
        return fread_unlocked(destination, element_size, element_count, stream);
    }

    static char* sh_fgets_unlocked_chk(char* destination, size_t destination_size, int count, FILE* stream) {
        if (count > 0 && static_cast<size_t>(count) > destination_size) {
            sh_fortify_fail();
        }
        return fgets_unlocked(destination, count, stream);
    }

    static size_t sh_wcsrtombs_chk(char* destination, const wchar_t** source, size_t count, mbstate_t* state, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return wcsrtombs(destination, source, count, state);
    }

    static size_t sh_wcstombs_chk(char* destination, const wchar_t* source, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return wcstombs(destination, source, count);
    }

    static size_t sh_mbsnrtowcs_chk(wchar_t* destination, const char** source, size_t source_count, size_t count, mbstate_t* state, size_t destination_size) {
        if (count > destination_size / sizeof(wchar_t)) {
            sh_fortify_fail();
        }
        return mbsnrtowcs(destination, source, source_count, count, state);
    }

    static size_t sh_confstr_chk(int name, char* destination, size_t count, size_t destination_size) {
        if (count > destination_size) {
            sh_fortify_fail();
        }
        return confstr(name, destination, count);
    }

    // The argz vectors: NUL-separated strings in one malloc'd block.
    static int sh_argz_append(char** argz, size_t* length, const char* extra, size_t extraLength) {
        auto* grown = static_cast<char*>(realloc(*argz, *length + extraLength));

        if (!grown && *length + extraLength) {
            return ENOMEM;
        }
        memcpy(grown + *length, extra, extraLength);
        *argz = grown;
        *length += extraLength;

        return 0;
    }

    static int sh_argz_create_sep(const char* text, int separator, char** argz, size_t* length) {
        *argz = nullptr;
        *length = 0;

        auto size = strlen(text);

        if (!size) {
            return 0;
        }

        auto* block = static_cast<char*>(malloc(size + 1));

        if (!block) {
            return ENOMEM;
        }

        size_t used = 0;
        size_t start = 0;

        for (size_t index = 0; index <= size; ++index) {
            if (text[index] == separator || !text[index]) {
                if (index > start) {
                    memcpy(block + used, text + start, index - start);
                    used += index - start;
                    block[used++] = 0;
                }
                start = index + 1;
            }
        }
        *argz = block;
        *length = used;

        return 0;
    }

    static int sh_argz_insert(char** argz, size_t* length, char* before, const char* entry) {
        auto entryLength = strlen(entry) + 1;

        if (!before) {
            return sh_argz_append(argz, length, entry, entryLength);
        }

        auto offset = before - *argz;
        auto* grown = static_cast<char*>(realloc(*argz, *length + entryLength));

        if (!grown) {
            return ENOMEM;
        }
        memmove(grown + offset + entryLength, grown + offset, *length - offset);
        memcpy(grown + offset, entry, entryLength);
        *argz = grown;
        *length += entryLength;

        return 0;
    }

    static void sh_argz_stringify(char* argz, size_t length, int separator) {
        for (size_t index = 0; index + 1 < length; ++index) {
            if (!argz[index]) {
                argz[index] = (char)separator;
            }
        }
    }

    // argp's error reporting without argp's parser: the program name and the
    // message are what callers rely on.
    static void sh_argp_failure(void* state, int status, int number, const char* format, ...) {
        (void)state;
        fprintf(stderr, "%s: ", program_invocation_short_name);

        va_list arguments;

        va_start(arguments, format);
        vfprintf(stderr, format, arguments);
        va_end(arguments);
        if (number) {
            fprintf(stderr, ": %s", strerror(number));
        }
        fputc('\n', stderr);
        if (status) {
            exit(status);
        }
    }

    [[noreturn]] static void sh_argp_error(void* state, const char* format, ...) {
        (void)state;
        fprintf(stderr, "%s: ", program_invocation_short_name);

        va_list arguments;

        va_start(arguments, format);
        vfprintf(stderr, format, arguments);
        va_end(arguments);
        fputc('\n', stderr);
        exit(64);
    }

    // GNU obstacks, by the book: the struct layout is public ABI, and gmp's
    // formatted output grows through these two entry points.
    struct GlibcObstackChunk {
        char* limit;
        GlibcObstackChunk* previous;
    };

    struct GlibcObstack {
        long chunkSize;
        GlibcObstackChunk* chunk;
        char* objectBase;
        char* nextFree;
        char* chunkLimit;
        union {
            uintptr_t number;
            void* pointer;
        } temporary;
        int alignmentMask;
        void* (*allocate)(void*, long);
        void (*release)(void*, void*);
        void* extraArgument;
        unsigned useExtraArgument : 1;
        unsigned maybeEmptyObject : 1;
        unsigned allocationFailed : 1;
    };

    static void* obstackAllocate(GlibcObstack* obstack, long size) {
        if (obstack->useExtraArgument) {
            return obstack->allocate(obstack->extraArgument, size);
        }

        return reinterpret_cast<void* (*)(long)>(reinterpret_cast<uintptr_t>(obstack->allocate))(size);
    }

    static void obstackRelease(GlibcObstack* obstack, GlibcObstackChunk* chunk) {
        if (obstack->useExtraArgument) {
            obstack->release(obstack->extraArgument, chunk);
        } else {
            reinterpret_cast<void (*)(void*)>(reinterpret_cast<uintptr_t>(obstack->release))(chunk);
        }
    }

    static int obstackStart(GlibcObstack* obstack, int size, int alignment) {
        if (!alignment) {
            alignment = alignof(max_align_t);
        }
        if (!size) {
            size = 4096;
        }
        obstack->chunkSize = size;
        obstack->alignmentMask = alignment - 1;
        obstack->maybeEmptyObject = 0;
        obstack->allocationFailed = 0;

        auto* chunk = static_cast<GlibcObstackChunk*>(obstackAllocate(obstack, size));

        if (!chunk) {
            fputs("glibc bridge: obstack allocation failed\n", stderr);
            abort();
        }
        obstack->chunk = chunk;
        obstack->chunkLimit = chunk->limit = reinterpret_cast<char*>(chunk) + size;
        obstack->objectBase = obstack->nextFree = reinterpret_cast<char*>(chunk + 1);
        chunk->previous = nullptr;

        return 1;
    }

    static int sh_obstack_begin(GlibcObstack* obstack, int size, int alignment, void* (*allocate)(long), void (*release)(void*)) {
        obstack->allocate = reinterpret_cast<void* (*)(void*, long)>(reinterpret_cast<uintptr_t>(allocate));
        obstack->release = reinterpret_cast<void (*)(void*, void*)>(reinterpret_cast<uintptr_t>(release));
        obstack->useExtraArgument = 0;

        return obstackStart(obstack, size, alignment);
    }

    static int sh_obstack_begin_1(GlibcObstack* obstack, int size, int alignment, void* (*allocate)(void*, long), void (*release)(void*, void*), void* argument) {
        obstack->allocate = allocate;
        obstack->release = release;
        obstack->extraArgument = argument;
        obstack->useExtraArgument = 1;

        return obstackStart(obstack, size, alignment);
    }

    // Releases every chunk above the one holding the object and rewinds to
    // it; a null object releases everything. A pointer in no chunk is the
    // caller's bug, and glibc aborts the same way.
    static void sh_obstack_free(GlibcObstack* obstack, void* object) {
        auto* chunk = obstack->chunk;

        while (chunk && (static_cast<void*>(chunk) >= object || static_cast<void*>(chunk->limit) < object)) {
            auto* previous = chunk->previous;

            obstackRelease(obstack, chunk);
            chunk = previous;
            obstack->maybeEmptyObject = 1;
        }
        if (chunk) {
            obstack->objectBase = obstack->nextFree = static_cast<char*>(object);
            obstack->chunkLimit = chunk->limit;
            obstack->chunk = chunk;
        } else if (object) {
            abort();
        }
    }

    static int sh_obstack_memory_used(GlibcObstack* obstack) {
        auto total = 0l;

        for (auto* chunk = obstack->chunk; chunk; chunk = chunk->previous) {
            total += chunk->limit - reinterpret_cast<char*>(chunk);
        }

        return static_cast<int>(total);
    }

    static void sh_obstack_newchunk(GlibcObstack* obstack, int length) {
        auto objectSize = obstack->nextFree - obstack->objectBase;
        auto needed = objectSize + length + (objectSize >> 3) + obstack->alignmentMask + 100;
        auto size = needed > obstack->chunkSize ? needed : obstack->chunkSize;
        auto* fresh = static_cast<GlibcObstackChunk*>(obstackAllocate(obstack, size + (long)sizeof(GlibcObstackChunk)));

        if (!fresh) {
            fputs("glibc bridge: obstack allocation failed\n", stderr);
            abort();
        }
        fresh->previous = obstack->chunk;
        fresh->limit = reinterpret_cast<char*>(fresh) + size + sizeof(GlibcObstackChunk);

        auto* base = reinterpret_cast<char*>(fresh + 1);

        base += (reinterpret_cast<uintptr_t>(base) + obstack->alignmentMask & ~(uintptr_t)obstack->alignmentMask) - reinterpret_cast<uintptr_t>(base);
        memcpy(base, obstack->objectBase, objectSize);
        obstack->chunk = fresh;
        obstack->chunkLimit = fresh->limit;
        obstack->objectBase = base;
        obstack->nextFree = base + objectSize;
    }

    static int sh_obstack_vprintf(GlibcObstack* obstack, const char* format, va_list arguments) {
        char* text = nullptr;
        auto length = vasprintf(&text, format, arguments);

        if (length < 0) {
            return -1;
        }
        if (obstack->nextFree + length > obstack->chunkLimit) {
            sh_obstack_newchunk(obstack, length);
        }
        memcpy(obstack->nextFree, text, length);
        obstack->nextFree += length;
        free(text);

        return length;
    }

    // The fortified spellings glibc's obstack.h emits under _FORTIFY_SOURCE;
    // the flag only selects the checking mode, the growth is the same.
    static int sh_obstack_vprintf_chk(GlibcObstack* obstack, int flag, const char* format, va_list arguments) {
        (void)flag;

        return sh_obstack_vprintf(obstack, format, arguments);
    }

    static int sh_obstack_printf_chk(GlibcObstack* obstack, int flag, const char* format, ...) {
        (void)flag;

        va_list arguments;
        va_start(arguments, format);
        auto length = sh_obstack_vprintf(obstack, format, arguments);
        va_end(arguments);

        return length;
    }

    // A well-formed, honestly empty malloc_info document.
    static int sh_malloc_info(int options, FILE* stream) {
        (void)options;
        fputs("<malloc version=\"1\"></malloc>\n", stream);

        return 0;
    }

    static const char* sh_strerrordesc_np(int number) {
        return strerror(number);
    }

    // Without NSS there are no netgroups: nothing is ever a member.
    static int sh_innetgr(const char* group, const char* host, const char* user, const char* domain) {
        (void)group;
        (void)host;
        (void)user;
        (void)domain;

        return 0;
    }

    // glibc's utmp and utmpx are the same 384-byte record on both supported
    // architectures.
    static void sh_getutmpx(const void* utmp, void* utmpx) {
        memcpy(utmpx, utmp, 384);
    }

    static void sh_getutmp(const void* utmpx, void* utmp) {
        memcpy(utmp, utmpx, 384);
    }

    static unsigned sh_gnu_dev_major(unsigned long long device) {
        return ((device >> 31 >> 1) & 0xfffff000) | ((device >> 8) & 0xfff);
    }

    static unsigned sh_gnu_dev_minor(unsigned long long device) {
        return ((device >> 12) & 0xffffff00) | (device & 0xff);
    }

    static uint32_t sh_arc4random_uniform(uint32_t bound) {
        if (bound < 2) {
            return 0;
        }

        // Rejection sampling over getrandom keeps the distribution exact.
        auto limit = -bound % bound;

        for (;;) {
            uint32_t value;

            if (getrandom(&value, sizeof(value), 0) != sizeof(value)) {
                continue;
            }
            if (value >= limit) {
                return value % bound;
            }
        }
    }

    // The printf-hook registry has no musl counterpart, and the API allows
    // registration to fail; callers (libquadmath's constructor) must cope.
    static int sh_register_printf_failure(void) {
        errno = ENOSYS;

        return -1;
    }

    // The high end of the initial thread's stack, like ld.so publishes it;
    // conservative stack scanners read this. Filled at adapter startup from
    // the maps.
    static void* sh_libc_stack_end = nullptr;

    // The gettext catalog change counter; nothing invalidates.
    static int sh_nl_msg_cat_cntr = 0;

    static void* findStackEnd() {
        auto* maps = fopen("/proc/self/maps", "r");
        char line[256];
        unsigned long end = 0;

        while (maps && fgets(line, sizeof(line), maps)) {
            unsigned long low = 0;
            unsigned long high = 0;

            if (strstr(line, "[stack]") && sscanf(line, "%lx-%lx", &low, &high) == 2) {
                end = high;
                break;
            }
        }
        if (maps) {
            fclose(maps);
        }

        return reinterpret_cast<void*>(end);
    }

    // The startup call of a guest executable's own _start. The crt has read
    // argc and argv off the process stack solo built; running the guest's
    // initializers and main from here means the whole startup protocol of
    // glibc's libc.so.6 collapses into one adapter. Pre-2.34 crts pass their
    // __libc_csu_init, which runs the executable's init arrays itself; 2.34+
    // crts pass null and leave that to libc. The executable's fini arrays
    // need no registration here: the loader's exit hook runs every image's
    // finalizers, the guest's included.
    static int sh_libc_start_main(int (*guestMain)(int, char**, char**), int argc, char** argv, void (*init)(int, char**, char**), void (*fini)(), void (*rtldFini)(), void* stackEnd) {
        (void)fini;
        (void)rtldFini;

        auto** envp = argv + argc + 1;

        if (stackEnd) {
            sh_libc_stack_end = stackEnd;
        }
        soloPrepareStdout();
        runExecutableInitializers(argc, argv, envp, init);

        exit(guestMain(argc, argv, envp));
    }

    // makecontext against the same glibc ucontext_t the assembly reads: the
    // caller has already run getcontext on it, per the contract, so only the
    // stack, the entry point, the register arguments, and the trampoline's
    // successor pointer are written here.
    static void sh_makecontext(void* context, void (*function)(), int argc, ...) {
        auto* bytes = static_cast<char*>(context);
        auto* link = *reinterpret_cast<void**>(bytes + 8);
        auto* stackBase = *reinterpret_cast<char**>(bytes + 16);
        auto stackSize = *reinterpret_cast<size_t*>(bytes + 32);
        auto top = (reinterpret_cast<uintptr_t>(stackBase) + stackSize) & ~uintptr_t(15);

        uint64_t arguments[8] = {};
        va_list list;

        va_start(list, argc);
        for (int index = 0; index < argc && index < 8; ++index) {
            arguments[index] = va_arg(list, long);
        }
        va_end(list);

#if defined(__x86_64__)
        auto* gregs = reinterpret_cast<uint64_t*>(bytes + 40);

        // The synthetic call frame: at entry the return slot holds the
        // trampoline, and %rsp is 8 mod 16, like after a real call.
        top -= 8;
        *reinterpret_cast<uint64_t*>(top) = reinterpret_cast<uint64_t>(soloStartContext);
        gregs[16] = reinterpret_cast<uint64_t>(function);
        gregs[15] = top;
        gregs[11] = reinterpret_cast<uint64_t>(link);
        gregs[8] = arguments[0];
        gregs[9] = arguments[1];
        gregs[12] = arguments[2];
        gregs[14] = arguments[3];
        gregs[0] = arguments[4];
        gregs[1] = arguments[5];
#elif defined(__aarch64__)
        auto* registers = reinterpret_cast<uint64_t*>(bytes + 184);

        for (int index = 0; index < 8; ++index) {
            registers[index] = arguments[index];
        }
        registers[19] = reinterpret_cast<uint64_t>(link);
        registers[30] = reinterpret_cast<uint64_t>(soloStartContext);
        *reinterpret_cast<uint64_t*>(bytes + 440) = reinterpret_cast<uint64_t>(function);
        *reinterpret_cast<uint64_t*>(bytes + 432) = top;
#endif
    }

    // The version of the glibc whose inventory the bridge was generated
    // from; sanitizer runtimes gate feature probes on it.
    static const char* sh_gnu_get_libc_version(void) {
#if defined(__x86_64__)
        return "2.44";
#elif defined(__aarch64__)
        return "2.42";
#endif
    }

    // The allocation half of glibc's CPU_ALLOC/CPU_FREE macros: a bitmask of
    // count CPUs in 64-bit words.
    static void* sh_sched_cpualloc(size_t count) {
        return malloc((count + 63) / 64 * 8);
    }

    static void sh_sched_cpufree(void* set) {
        free(set);
    }

    // glibc reads /etc/ttys, which Linux systems do not ship, so every
    // lookup fails; a machine that actually has the file deserves a loud
    // stop instead of invented entries.
    static void* sh_getttynam(const char* name) {
        (void)name;
        if (access("/etc/ttys", F_OK) == 0) {
            fputs("glibc bridge: getttynam: /etc/ttys exists but is not supported\n", stderr);
            abort();
        }

        return nullptr;
    }

    static int sh_creat64(const char* path, mode_t mode) {
        return creat(path, mode);
    }

    static int sh_fallocate64(int descriptor, int mode, off_t offset, off_t size) {
        return fallocate(descriptor, mode, offset, size);
    }

    static FILE* sh_freopen64(const char* path, const char* mode, FILE* stream) {
        return freopen(path, mode, stream);
    }

    static int sh_statvfs64(const char* path, struct statvfs* status) {
        return statvfs(path, status);
    }

    static int sh_fstatvfs64(int descriptor, struct statvfs* status) {
        return fstatvfs(descriptor, status);
    }

    static int sh_getrlimit64(int resource, struct rlimit* limit) {
        return getrlimit(resource, limit);
    }

    static int sh_setrlimit64(int resource, const struct rlimit* limit) {
        return setrlimit(resource, limit);
    }

    static int sh_posix_fadvise64(int descriptor, off_t offset, off_t size, int advice) {
        return posix_fadvise(descriptor, offset, size, advice);
    }

    static int sh_versionsort64(const struct dirent** left, const struct dirent** right) {
        return versionsort(left, right);
    }

    static int sh_scandirat64(int directory, const char* path, struct dirent*** entries, int (*filter)(const struct dirent*), int (*compare)(const struct dirent**, const struct dirent**)) {
        if (!path || path[0] == '/' || directory == AT_FDCWD) {
            return scandir(path, entries, filter, compare);
        }

        char resolved[PATH_MAX];

        snprintf(resolved, sizeof(resolved), "/proc/self/fd/%d/%s", directory, path);
        return scandir(resolved, entries, filter, compare);
    }

    static int sh_malloc_trim(size_t pad) {
        (void)pad;
        return 0;
    }

    struct ShMallinfo2 {
        size_t values[10];
    };

    static ShMallinfo2 sh_mallinfo2(void) {
        return {};
    }

    // The classic int-field spelling, honestly empty like mallinfo2 above;
    // NVIDIA's gpu compiler blob still calls it.
    struct ShMallinfo {
        int values[10];
    };

    static ShMallinfo sh_mallinfo(void) {
        return {};
    }

    static const char* sh_strerrorname_np(int error) {
        (void)error;
        return nullptr;
    }

    static int sh_rpmatch(const char* response) {
        if (response && (*response == 'y' || *response == 'Y')) {
            return 1;
        }
        if (response && (*response == 'n' || *response == 'N')) {
            return 0;
        }
        return -1;
    }

    static int sh_getsgnam_r(const char* name, void* record, char* buffer, size_t size, void** result) {
        (void)name;
        (void)record;
        (void)buffer;
        (void)size;
        if (result) {
            *result = nullptr;
        }
        return 0;
    }

    // The res_n* API over musl's stateless resolver: the glibc res_state is
    // opaque to us and stays untouched.
    static int sh_res_ninit(void* state) {
        (void)state;
        return 0;
    }

    static void sh_res_nclose(void* state) {
        (void)state;
    }

    static int sh_res_nquery(void* state, const char* name, int record_class, int type, unsigned char* answer, int length) {
        (void)state;
        return res_query(name, record_class, type, answer, length);
    }

    static int sh_res_nsearch(void* state, const char* name, int record_class, int type, unsigned char* answer, int length) {
        (void)state;
        return res_search(name, record_class, type, answer, length);
    }

    static int sh_res_nsend(void* state, const unsigned char* message, int messageLength, unsigned char* answer, int length) {
        (void)state;
        return res_send(message, messageLength, answer, length);
    }

    static int sh_res_nmkquery(void* state, int operation, const char* name, int record_class, int type, const unsigned char* data, int dataLength, const unsigned char* record, unsigned char* buffer, int length) {
        (void)state;
        return res_mkquery(operation, name, record_class, type, data, dataLength, record, buffer, length);
    }

    // The gshadow records musl has no reader for: parse and print the
    // colon-separated line format directly.
    static struct {
        char line[512];
        char* administrators[33];
        char* members[33];
        void* record[4];
    } sgentState;

    static char** splitList(char* text, char** list, size_t limit) {
        size_t count = 0;

        while (text && *text && count < limit - 1) {
            list[count++] = text;

            auto* comma = strchr(text, ',');

            if (comma) {
                *comma = 0;
            }
            text = comma ? comma + 1 : nullptr;
        }
        list[count] = nullptr;

        return list;
    }

    static void* sh_fgetsgent(FILE* stream) {
        if (!stream || !fgets(sgentState.line, sizeof(sgentState.line), stream)) {
            return nullptr;
        }
        sgentState.line[strcspn(sgentState.line, "\n")] = 0;

        char* fields[4] = {};
        char* cursor = sgentState.line;

        for (int index = 0; index < 4 && cursor; ++index) {
            fields[index] = cursor;

            auto* colon = strchr(cursor, ':');

            if (colon) {
                *colon = 0;
            }
            cursor = colon ? colon + 1 : nullptr;
        }
        if (!fields[3]) {
            return nullptr;
        }
        sgentState.record[0] = fields[0];
        sgentState.record[1] = fields[1];
        sgentState.record[2] = splitList(fields[2], sgentState.administrators, 33);
        sgentState.record[3] = splitList(fields[3], sgentState.members, 33);

        return sgentState.record;
    }

    static int sh_putsgent(const void* record, FILE* stream) {
        auto* fields = static_cast<void* const*>(record);
        auto* name = static_cast<const char*>(fields[0]);
        auto* password = static_cast<const char*>(fields[1]);

        if (fprintf(stream, "%s:%s:", name ? name : "", password ? password : "") < 0) {
            return -1;
        }
        for (int field = 2; field < 4; ++field) {
            auto* list = static_cast<char* const*>(fields[field]);

            for (int index = 0; list && list[index]; ++index) {
                if (fprintf(stream, "%s%s", index ? "," : "", list[index]) < 0) {
                    return -1;
                }
            }
            if (fputc(field == 2 ? ':' : '\n', stream) == EOF) {
                return -1;
            }
        }

        return 0;
    }

    static size_t sh_parse_printf_format(const char* format, size_t count, int* types) {
        enum {
            PaInt,
            PaChar,
            PaWchar,
            PaString,
            PaWstring,
            PaPointer,
            PaFloat,
            PaDouble,
            PaFlagLongLong = 0x100,
            PaFlagLong = 0x200,
            PaFlagShort = 0x400,
            PaFlagPtr = 0x800,
        };
        size_t used = 0;
        auto emit = [&](int type) {
            if (used < count) {
                types[used] = type;
            }
            ++used;
        };

        for (const char* cursor = format; *cursor; ++cursor) {
            if (*cursor != '%') {
                continue;
            }
            ++cursor;
            if (*cursor == '%') {
                continue;
            }
            while (*cursor == '-' || *cursor == '+' || *cursor == ' ' || *cursor == '#' || *cursor == '0' || *cursor == '\'' || *cursor == 'I') {
                ++cursor;
            }
            if (*cursor == '*') {
                emit(PaInt);
                ++cursor;
            } else {
                while (isdigit((unsigned char)*cursor)) {
                    ++cursor;
                }
            }
            if (*cursor == '.') {
                ++cursor;
                if (*cursor == '*') {
                    emit(PaInt);
                    ++cursor;
                } else {
                    while (isdigit((unsigned char)*cursor)) {
                        ++cursor;
                    }
                }
            }
            int flags = 0;
            for (;;) {
                if (*cursor == 'h') {
                    flags = PaFlagShort;
                    ++cursor;
                    if (*cursor == 'h') {
                        ++cursor;
                    }
                } else if (*cursor == 'l') {
                    flags = PaFlagLong;
                    ++cursor;
                    if (*cursor == 'l') {
                        flags = PaFlagLongLong;
                        ++cursor;
                    }
                } else if (*cursor == 'j' || *cursor == 'z' || *cursor == 't' || *cursor == 'q' || *cursor == 'L') {
                    flags = PaFlagLongLong;
                    ++cursor;
                } else {
                    break;
                }
            }
            if (!*cursor) {
                break;
            }
            switch (*cursor) {
                case 'd':
                case 'i':
                case 'u':
                case 'o':
                case 'x':
                case 'X':
                    emit(PaInt | flags);
                    break;
                case 'c':
                    emit(flags & PaFlagLong ? PaWchar : PaChar);
                    break;
                case 's':
                    emit(flags & PaFlagLong ? PaWstring : PaString);
                    break;
                case 'p':
                    emit(PaPointer);
                    break;
                case 'f':
                case 'F':
                case 'e':
                case 'E':
                case 'g':
                case 'G':
                case 'a':
                case 'A':
                    emit(PaDouble | flags);
                    break;
                case 'n':
                    emit(PaInt | PaFlagPtr);
                    break;
                default:
                    break;
            }
        }

        return used;
    }

    // glibc's iconv is the gconv framework, and programs lean on corners of
    // it musl's converter does not share. A code may carry //TRANSLIT and
    // //IGNORE — or any other suffix, which glibc disregards — where musl
    // rejects the name outright. A character the target lacks fails with
    // EILSEQ at that character, where musl writes '*' and counts an
    // irreversible conversion; //IGNORE drops it, and invalid input with it,
    // and reports EILSEQ once the buffer is through; //TRANSLIT writes '?'.
    // UTF-16 and UTF-32 without a byte order mean a BOM and the host's order
    // on output and the host's order on unmarked input, where musl means
    // big-endian throughout, and UCS-2 is the host's order outright.
    //
    // The bridge's descriptor wraps musl's. Unicode targets convert directly;
    // the others convert a character at a time through wchar_t, which is
    // where the bridge sees each '*' musl substitutes.
    struct GlibcIconv {
        iconv_t direct;
        iconv_t decode;
        iconv_t encode;
        // The source code unit //IGNORE steps over invalid input by.
        size_t unit;
        // The width of the BOM the target writes before its first
        // character, and whether it still owes one.
        size_t bomSize;
        bool bomOwed;
        // A UTF-16 or UTF-32 source settles its byte order from a BOM.
        size_t detect;
        bool detected;
        bool lossy;
        bool narrow;
        bool ignore;
        bool translit;
        char from[64];
        char to[64];
    };

    // musl's charset matching: case and punctuation do not count.
    static void sh_iconv_normalize(const char* name, char* normal, size_t size) {
        size_t length = 0;

        for (; *name && length + 1 < size; ++name) {
            if (isalnum((unsigned char)*name)) {
                normal[length++] = (char)tolower((unsigned char)*name);
            }
        }
        normal[length] = 0;
    }

    // Splits "NAME//SUFFIX,SUFFIX" into the bare name and the error modes;
    // false for a name no charset musl knows comes close to.
    static bool sh_iconv_parse(const char* code, char* name, size_t size, bool* ignore, bool* translit) {
        const char* suffix = strstr(code, "//");
        size_t length = suffix ? (size_t)(suffix - code) : strlen(code);

        if (length >= size) {
            return false;
        }
        memcpy(name, code, length);
        name[length] = 0;
        for (const char* word = suffix; word && *word;) {
            word += strspn(word, "/,");

            size_t span = strcspn(word, "/,");

            if (span == 8 && !strncasecmp(word, "TRANSLIT", 8)) {
                *translit = true;
            } else if (span == 6 && !strncasecmp(word, "IGNORE", 6)) {
                *ignore = true;
            }
            word += span;
        }

        return true;
    }

    static void sh_iconv_close_all(GlibcIconv* descriptor) {
        for (auto inner : {descriptor->direct, descriptor->decode, descriptor->encode}) {
            if (inner != (iconv_t)-1) {
                iconv_close(inner);
            }
        }
        free(descriptor);
    }

    // (Re)opens musl's descriptors for the current source order.
    static bool sh_iconv_open_inner(GlibcIconv* descriptor) {
        for (auto* inner : {&descriptor->direct, &descriptor->decode, &descriptor->encode}) {
            if (*inner != (iconv_t)-1) {
                iconv_close(*inner);
                *inner = (iconv_t)-1;
            }
        }
        descriptor->direct = iconv_open(descriptor->to, descriptor->from);
        if (descriptor->direct == (iconv_t)-1) {
            return false;
        }
        if (descriptor->lossy) {
            descriptor->decode = iconv_open("WCHAR_T", descriptor->from);
            descriptor->encode = iconv_open(descriptor->to, "WCHAR_T");
            if (descriptor->decode == (iconv_t)-1 || descriptor->encode == (iconv_t)-1) {
                return false;
            }
        }

        return true;
    }

    static iconv_t sh_iconv_open(const char* to, const char* from) {
        auto* descriptor = static_cast<GlibcIconv*>(calloc(1, sizeof(GlibcIconv)));

        if (!descriptor) {
            errno = ENOMEM;
            return (iconv_t)-1;
        }
        descriptor->direct = descriptor->decode = descriptor->encode = (iconv_t)-1;

        // glibc reads the error modes from the target alone.
        bool sourceIgnore = false;
        bool sourceTranslit = false;
        char normal[64];

        if (!sh_iconv_parse(to, descriptor->to, sizeof(descriptor->to), &descriptor->ignore, &descriptor->translit) || !sh_iconv_parse(from, descriptor->from, sizeof(descriptor->from), &sourceIgnore, &sourceTranslit)) {
            sh_iconv_close_all(descriptor);
            errno = EINVAL;
            return (iconv_t)-1;
        }
        sh_iconv_normalize(descriptor->to, normal, sizeof(normal));
        if (!strcmp(normal, "utf16") || !strcmp(normal, "unicode")) {
            strcpy(descriptor->to, "UTF-16LE");
            descriptor->bomSize = 2;
        } else if (!strcmp(normal, "utf32")) {
            strcpy(descriptor->to, "UTF-32LE");
            descriptor->bomSize = 4;
        } else if (!strcmp(normal, "ucs2")) {
            strcpy(descriptor->to, "UCS-2LE");
        } else if (!strcmp(normal, "ucs4")) {
            strcpy(descriptor->to, "UTF-32BE");
        }
        descriptor->bomOwed = descriptor->bomSize != 0;
        descriptor->narrow = !strncmp(normal, "ucs2", 4);

        static const char* const unicode[] = {"", "utf8", "utf16", "utf16le", "utf16be", "unicode", "utf32", "utf32le", "utf32be", "ucs4", "ucs4le", "ucs4be", "wchart"};

        descriptor->lossy = true;
        for (auto* name : unicode) {
            if (!strcmp(normal, name)) {
                descriptor->lossy = false;
            }
        }

        sh_iconv_normalize(descriptor->from, normal, sizeof(normal));
        if (!strcmp(normal, "utf16") || !strcmp(normal, "unicode")) {
            strcpy(descriptor->from, "UTF-16LE");
            descriptor->detect = 2;
        } else if (!strcmp(normal, "utf32")) {
            strcpy(descriptor->from, "UTF-32LE");
            descriptor->detect = 4;
        } else if (!strcmp(normal, "ucs2")) {
            strcpy(descriptor->from, "UCS-2LE");
        } else if (!strcmp(normal, "ucs4")) {
            strcpy(descriptor->from, "UTF-32BE");
        }
        descriptor->unit = 1;
        if (!strncmp(normal, "utf16", 5) || !strncmp(normal, "ucs2", 4) || !strcmp(normal, "unicode")) {
            descriptor->unit = 2;
        } else if (!strncmp(normal, "utf32", 5) || !strncmp(normal, "ucs4", 4) || !strcmp(normal, "wchart")) {
            descriptor->unit = 4;
        }
        if (!sh_iconv_open_inner(descriptor)) {
            int error = errno;

            sh_iconv_close_all(descriptor);
            errno = error;
            return (iconv_t)-1;
        }

        return descriptor;
    }

    static int sh_iconv_close(iconv_t handle) {
        sh_iconv_close_all(static_cast<GlibcIconv*>(handle));

        return 0;
    }

    // An unmarked UTF-16 or UTF-32 source is little-endian; a BOM picks the
    // order and is consumed.
    static void sh_iconv_detect(GlibcIconv* descriptor, char** input, size_t* inputLeft) {
        if (*inputLeft < descriptor->detect) {
            return;
        }
        descriptor->detected = true;

        auto* bytes = reinterpret_cast<const unsigned char*>(*input);
        bool little = descriptor->detect == 2 ? bytes[0] == 0xff && bytes[1] == 0xfe : !memcmp(bytes, "\xff\xfe\0\0", 4);
        bool big = descriptor->detect == 2 ? bytes[0] == 0xfe && bytes[1] == 0xff : !memcmp(bytes, "\0\0\xfe\xff", 4);

        if (!little && !big) {
            return;
        }
        if (big) {
            strcpy(descriptor->from, descriptor->detect == 2 ? "UTF-16BE" : "UTF-32BE");
            sh_iconv_open_inner(descriptor);
        }
        *input += descriptor->detect;
        *inputLeft -= descriptor->detect;
    }

    static void sh_iconv_reset(GlibcIconv* descriptor) {
        if (descriptor->detect && strcmp(descriptor->from, descriptor->detect == 2 ? "UTF-16LE" : "UTF-32LE")) {
            strcpy(descriptor->from, descriptor->detect == 2 ? "UTF-16LE" : "UTF-32LE");
            sh_iconv_open_inner(descriptor);
        }
        descriptor->detected = false;
        descriptor->bomOwed = descriptor->bomSize != 0;
        for (auto inner : {descriptor->direct, descriptor->decode, descriptor->encode}) {
            if (inner != (iconv_t)-1) {
                iconv(inner, nullptr, nullptr, nullptr, nullptr);
            }
        }
    }

    // One character through wchar_t; returns false with errno set when the
    // conversion stops at it.
    static bool sh_iconv_character(GlibcIconv* descriptor, char** input, size_t* inputLeft, char** output, size_t* outputLeft, size_t* irreversible, bool* ignored) {
        char* start = *input;
        size_t startLeft = *inputLeft;
        wchar_t character;
        size_t wideLeft;
        size_t span = std::min(descriptor->unit, startLeft);

        // A one-wchar output buffer does not stop musl from inspecting the
        // next input or consuming a following shift sequence. Grow the input
        // prefix only until one complete character or shift can be consumed.
        // Shifts commit separately, so retrying a character after E2BIG or
        // EILSEQ sees the same decoder state as its original attempt.
        for (;;) {
            char* next = start;
            size_t left = span;
            char* wide = reinterpret_cast<char*>(&character);

            wideLeft = sizeof(character);

            size_t result = iconv(descriptor->decode, &next, &left, &wide, &wideLeft);

            if (result == (size_t)-1 && errno == EINVAL && span < startLeft) {
                span += std::min(descriptor->unit, startLeft - span);
                continue;
            }
            *input = next;
            *inputLeft = startLeft - (next - start);
            if (result == (size_t)-1) {
                if (errno != EILSEQ || !descriptor->ignore) {
                    return false;
                }

                size_t skip = std::min(descriptor->unit, *inputLeft);

                *input += skip;
                *inputLeft -= skip;
                *ignored = true;
                return true;
            }
            break;
        }
        if (wideLeft) {
            // Input consumed without a character: a BOM or a shift sequence.
            return true;
        }

        char* mark = *output;
        size_t markLeft = *outputLeft;
        char* source = reinterpret_cast<char*>(&character);
        size_t sourceLeft = sizeof(character);

        if (iconv(descriptor->encode, &source, &sourceLeft, output, outputLeft) == (size_t)-1) {
            *input = start;
            *inputLeft = startLeft;
            return false;
        }

        bool substituted = descriptor->narrow ? character > 0xffff : character != L'*' && *output - mark == 1 && *mark == '*';

        if (!substituted) {
            return true;
        }
        *output = mark;
        *outputLeft = markLeft;
        if (descriptor->translit) {
            wchar_t question = L'?';

            source = reinterpret_cast<char*>(&question);
            sourceLeft = sizeof(question);
            if (iconv(descriptor->encode, &source, &sourceLeft, output, outputLeft) == (size_t)-1) {
                *input = start;
                *inputLeft = startLeft;
                return false;
            }
            ++*irreversible;
            return true;
        }
        if (descriptor->ignore) {
            *ignored = true;
            return true;
        }
        *input = start;
        *inputLeft = startLeft;
        errno = EILSEQ;
        return false;
    }

    static size_t sh_iconv(iconv_t handle, char** input, size_t* inputLeft, char** output, size_t* outputLeft) {
        auto* descriptor = static_cast<GlibcIconv*>(handle);

        if (!input || !*input) {
            sh_iconv_reset(descriptor);
            return 0;
        }
        if (descriptor->detect && !descriptor->detected) {
            sh_iconv_detect(descriptor, input, inputLeft);
        }

        size_t irreversible = 0;
        bool ignored = false;

        while (*inputLeft) {
            if (descriptor->bomOwed) {
                if (*outputLeft < descriptor->bomSize) {
                    errno = E2BIG;
                    return (size_t)-1;
                }
                memcpy(*output, "\xff\xfe\0\0", descriptor->bomSize);
                *output += descriptor->bomSize;
                *outputLeft -= descriptor->bomSize;
                descriptor->bomOwed = false;
            }
            if (descriptor->lossy) {
                if (!sh_iconv_character(descriptor, input, inputLeft, output, outputLeft, &irreversible, &ignored)) {
                    return (size_t)-1;
                }
                continue;
            }

            size_t result = iconv(descriptor->direct, input, inputLeft, output, outputLeft);

            if (result != (size_t)-1) {
                irreversible += result;
                break;
            }
            if (errno != EILSEQ || !descriptor->ignore) {
                return (size_t)-1;
            }

            size_t skip = std::min(descriptor->unit, *inputLeft);

            *input += skip;
            *inputLeft -= skip;
            ignored = true;
        }
        if (ignored) {
            errno = EILSEQ;
            return (size_t)-1;
        }

        return irreversible;
    }

    // glibc regmatch_t holds int offsets while musl's are 64-bit
    // (dev/abi-diff.txt), so the regex family cannot pass through: the musl
    // object lives behind the buffer field of the caller's glibc regex_t, and
    // matches are converted. The remaining fields are glibc's re_pattern_buffer,
    // field for field — the GNU re_* entry points below read and write them.
    struct GlibcRegex {
        regex_t* shadow;
        unsigned long allocated;
        unsigned long used;
        unsigned long syntax;
        char* fastmap;
        const unsigned char* translate;
        size_t re_nsub;
        // glibc's bit-field byte: can_be_null, regs_allocated (two bits),
        // fastmap_accurate, no_sub, not_bol, not_eol, newline_anchor.
        unsigned long flags;
    };

    static constexpr unsigned long SH_RE_REGS_MASK = 3ul << 1;
    static constexpr unsigned long SH_RE_REGS_REALLOCATE = 1ul << 1;
    static constexpr unsigned long SH_RE_REGS_FIXED = 2ul << 1;
    static constexpr unsigned long SH_RE_FASTMAP_ACCURATE = 1ul << 3;
    static constexpr unsigned long SH_RE_NO_SUB = 1ul << 4;
    static constexpr unsigned long SH_RE_NOT_BOL = 1ul << 5;
    static constexpr unsigned long SH_RE_NOT_EOL = 1ul << 6;
    static constexpr unsigned long SH_RE_NEWLINE_ANCHOR = 1ul << 7;

    // The re_syntax_options dialect bits that change how a pattern reads;
    // glibc's values. The rest of the word tunes corner semantics the
    // rewrite below does not reach.
    static constexpr unsigned long SH_RE_SYNTAX_BK_PLUS_QM = 1ul << 1;
    static constexpr unsigned long SH_RE_SYNTAX_INTERVALS = 1ul << 9;
    static constexpr unsigned long SH_RE_SYNTAX_LIMITED_OPS = 1ul << 10;
    static constexpr unsigned long SH_RE_SYNTAX_NEWLINE_ALT = 1ul << 11;
    static constexpr unsigned long SH_RE_SYNTAX_NO_BK_BRACES = 1ul << 12;
    static constexpr unsigned long SH_RE_SYNTAX_NO_BK_PARENS = 1ul << 13;
    static constexpr unsigned long SH_RE_SYNTAX_NO_BK_VBAR = 1ul << 15;
    static constexpr unsigned long SH_RE_SYNTAX_ICASE = 1ul << 22;
    static constexpr unsigned long SH_RE_SYNTAX_NO_SUB = 1ul << 25;

    struct GlibcRegmatch {
        int rm_so;
        int rm_eo;
    };

    static_assert(sizeof(GlibcRegex) == sizeof(regex_t));

    static int sh_regcomp(GlibcRegex* compiled, const char* pattern, int cflags) {
        auto* shadow = static_cast<regex_t*>(calloc(1, sizeof(regex_t)));

        if (!shadow) {
            return REG_ESPACE;
        }
        if (int result = regcomp(shadow, pattern, cflags)) {
            free(shadow);
            return result;
        }

        compiled->shadow = shadow;
        compiled->re_nsub = shadow->re_nsub;
        return 0;
    }

    static int sh_regexec(const GlibcRegex* compiled, const char* string, size_t nmatch, GlibcRegmatch* pmatch, int eflags) {
        regmatch_t buffer[16];
        regmatch_t* matches = buffer;

        if (nmatch > 16) {
            matches = static_cast<regmatch_t*>(calloc(nmatch, sizeof(regmatch_t)));
            if (!matches) {
                return REG_ESPACE;
            }
        }

        int result = regexec(compiled->shadow, string, nmatch, matches, eflags);

        if (result == 0) {
            for (size_t index = 0; index < nmatch; ++index) {
                pmatch[index] = {(int)matches[index].rm_so, (int)matches[index].rm_eo};
            }
        }
        if (matches != buffer) {
            free(matches);
        }
        return result;
    }

    static size_t sh_regerror(int code, const GlibcRegex* compiled, char* buffer, size_t size) {
        return regerror(code, compiled && compiled->shadow ? compiled->shadow : nullptr, buffer, size);
    }

    static void sh_regfree(GlibcRegex* compiled) {
        if (compiled && compiled->shadow) {
            regfree(compiled->shadow);
            free(compiled->shadow);
            compiled->shadow = nullptr;
        }
    }

    // The GNU re_* layer over the same shadow: glibc's re_pattern_buffer is
    // its regex_t. GNU regex arrives in whichever dialect re_syntax_options
    // selects, and musl's regcomp speaks POSIX extended, so the pattern is
    // rewritten: the operator or literal role of (){}| + ? flips between the
    // dialects, newline-as-alternation becomes |, and everything else —
    // anchors, brackets, the GNU word escapes musl's TRE already knows —
    // passes through.
    static unsigned long sh_re_syntax_options;

    static unsigned long sh_re_set_syntax(unsigned long syntax) {
        auto previous = sh_re_syntax_options;

        sh_re_syntax_options = syntax;

        return previous;
    }

    static std::string sh_re_rewrite(const char* pattern, size_t length, unsigned long syntax) {
        // The dialect family, by who owns the parentheses: musl's extended
        // dialect compiles the egrep/awk side, its basic dialect — with the
        // GNU extensions TRE speaks natively — the grep/sed/emacs side,
        // backreferences included.
        auto extended = (syntax & SH_RE_SYNTAX_NO_BK_PARENS) != 0;
        std::string rewritten;

        rewritten.reserve(length + 8);

        // Inside a bracket expression everything is literal until the closing
        // bracket; content marks where a ] would already close it.
        auto bracket = false;
        size_t content = 0;

        for (size_t index = 0; index < length; ++index) {
            auto character = pattern[index];

            if (bracket) {
                // [: :], [. .], and [= =] carry a ] in their terminator that
                // must not close the bracket expression.
                if (character == '[' && index + 1 < length && (pattern[index + 1] == ':' || pattern[index + 1] == '.' || pattern[index + 1] == '=')) {
                    auto kind = pattern[index + 1];

                    rewritten.push_back('[');
                    rewritten.push_back(kind);
                    index += 2;
                    while (index + 1 < length && !(pattern[index] == kind && pattern[index + 1] == ']')) {
                        rewritten.push_back(pattern[index]);
                        ++index;
                    }
                    if (index + 1 < length) {
                        rewritten.push_back(kind);
                        rewritten.push_back(']');
                        ++index;
                    }
                    continue;
                }
                rewritten.push_back(character);
                if (character == ']' && index >= content) {
                    bracket = false;
                }
                continue;
            }

            if (character == '[') {
                bracket = true;
                content = index + 1;
                if (content < length && pattern[content] == '^') {
                    ++content;
                }
                if (content < length && pattern[content] == ']') {
                    ++content;
                }
                rewritten.push_back(character);
                continue;
            }

            if (character == '\\' && index + 1 < length) {
                auto escaped = pattern[++index];

                // \+ and \? are the GNU basic-dialect operators, which
                // musl's basic dialect also speaks; a dialect reserving them
                // as literals gets the plain literal instead. Everything
                // else escaped passes through: groups, intervals,
                // alternation, backreferences, and the GNU word escapes all
                // mean the same thing to musl's TRE.
                if (extended || (escaped != '+' && escaped != '?') || (syntax & SH_RE_SYNTAX_BK_PLUS_QM)) {
                    rewritten.push_back('\\');
                }
                rewritten.push_back(escaped);
                continue;
            }

            if (!extended && (character == '+' || character == '?')) {
                // Plain + and ? are operators unless the dialect reserves
                // them for the backslashed forms or drops them entirely;
                // musl's basic dialect wants its operators backslashed.
                if (!(syntax & (SH_RE_SYNTAX_BK_PLUS_QM | SH_RE_SYNTAX_LIMITED_OPS))) {
                    rewritten.push_back('\\');
                }
                rewritten.push_back(character);
            } else if (character == '\n' && (syntax & SH_RE_SYNTAX_NEWLINE_ALT)) {
                if (!extended) {
                    rewritten.push_back('\\');
                }
                rewritten.push_back('|');
            } else {
                rewritten.push_back(character);
            }
        }

        return rewritten;
    }

    static const char* sh_re_error(int code) {
        switch (code) {
            case REG_ESPACE:
                return "Memory exhausted";
            case REG_EBRACK:
                return "Unmatched [ or [^";
            case REG_EPAREN:
                return "Unmatched ( or \\(";
            case REG_EBRACE:
                return "Unmatched \\{";
            case REG_ERANGE:
                return "Invalid range end";
            case REG_ESUBREG:
                return "Invalid back reference";
            case REG_ECOLLATE:
                return "Invalid collation character";
            case REG_ECTYPE:
                return "Invalid character class name";
            case REG_BADRPT:
                return "Invalid preceding regular expression";
        }

        return "Invalid regular expression";
    }

    static const char* sh_re_compile_pattern(const char* pattern, size_t length, GlibcRegex* compiled) {
        auto rewritten = sh_re_rewrite(pattern, length, sh_re_syntax_options);
        // A translate table in the buffer is grep -i's case fold; musl folds
        // itself.
        auto cflags = (sh_re_syntax_options & SH_RE_SYNTAX_NO_BK_PARENS) ? REG_EXTENDED : 0;

        if ((sh_re_syntax_options & SH_RE_SYNTAX_ICASE) || compiled->translate) {
            cflags |= REG_ICASE;
        }

        compiled->syntax = sh_re_syntax_options;
        // glibc resets the buffer's mode bits here, and callers rely on it:
        // the rest of the bit-field byte is often uninitialized stack.
        compiled->flags &= ~(SH_RE_REGS_MASK | SH_RE_NO_SUB);
        compiled->flags |= SH_RE_NEWLINE_ANCHOR;
        if (sh_re_syntax_options & SH_RE_SYNTAX_NO_SUB) {
            compiled->flags |= SH_RE_NO_SUB;
        }
        if (auto result = sh_regcomp(compiled, rewritten.c_str(), cflags)) {
            return sh_re_error(result);
        }

        return nullptr;
    }

    struct GlibcReRegisters {
        unsigned count;
        int* start;
        int* end;
    };

    // glibc's register protocol: an unallocated set is malloc'd here and
    // marked for reallocation, a fixed set keeps its size, and unmatched
    // groups read -1.
    static void sh_re_registers(GlibcRegex* compiled, GlibcReRegisters* registers, const regmatch_t* matches, size_t groups, int offset) {
        if (!registers || (compiled->flags & SH_RE_NO_SUB)) {
            return;
        }

        auto need = static_cast<unsigned>(compiled->re_nsub + 1);
        auto allocation = compiled->flags & SH_RE_REGS_MASK;

        if (allocation != SH_RE_REGS_FIXED && (allocation != SH_RE_REGS_REALLOCATE || registers->count < need)) {
            auto* start = static_cast<int*>(realloc(allocation == SH_RE_REGS_REALLOCATE ? registers->start : nullptr, need * sizeof(int)));
            auto* end = static_cast<int*>(realloc(allocation == SH_RE_REGS_REALLOCATE ? registers->end : nullptr, need * sizeof(int)));

            if (!start || !end) {
                free(start);
                free(end);
                registers->count = 0;
                return;
            }
            registers->start = start;
            registers->end = end;
            registers->count = need;
            compiled->flags = (compiled->flags & ~SH_RE_REGS_MASK) | SH_RE_REGS_REALLOCATE;
        }
        for (unsigned index = 0; index < registers->count; ++index) {
            if (index < groups && matches[index].rm_so >= 0) {
                registers->start[index] = static_cast<int>(matches[index].rm_so) + offset;
                registers->end[index] = static_cast<int>(matches[index].rm_eo) + offset;
            } else {
                registers->start[index] = -1;
                registers->end[index] = -1;
            }
        }
    }

    // The shared body of re_match and re_search: one regexec over the tail
    // of the string starting at position, on a NUL-terminated copy — the
    // caller's buffer is length-delimited and musl has no REG_STARTEND.
    // Leftmost-longest answers both questions: the leftmost match starts at
    // the position exactly when an anchored match exists there.
    static int sh_re_execute(GlibcRegex* compiled, const char* string, int size, int position, regmatch_t* matches, size_t groups) {
        auto* copy = static_cast<char*>(malloc(size - position + 1));

        if (!copy) {
            return -2;
        }
        memcpy(copy, string + position, size - position);
        copy[size - position] = 0;

        auto eflags = 0;

        if (position > 0 || (compiled->flags & SH_RE_NOT_BOL)) {
            eflags |= REG_NOTBOL;
        }
        if (compiled->flags & SH_RE_NOT_EOL) {
            eflags |= REG_NOTEOL;
        }

        auto result = regexec(compiled->shadow, copy, groups, matches, eflags);

        free(copy);

        return result ? -1 : 0;
    }

    static int sh_re_match(GlibcRegex* compiled, const char* string, int size, int start, GlibcReRegisters* registers) {
        if (!compiled || !compiled->shadow || size < 0 || start < 0 || start > size) {
            return -2;
        }

        regmatch_t buffer[16];
        auto groups = compiled->re_nsub + 1;
        auto* matches = groups <= 16 ? buffer : static_cast<regmatch_t*>(calloc(groups, sizeof(regmatch_t)));

        if (!matches) {
            return -2;
        }

        auto result = sh_re_execute(compiled, string, size, start, matches, groups);

        if (!result && matches[0].rm_so != 0) {
            result = -1;
        }
        if (!result) {
            sh_re_registers(compiled, registers, matches, groups, start);
            result = static_cast<int>(matches[0].rm_eo);
        }
        if (matches != buffer) {
            free(matches);
        }

        return result;
    }

    static int sh_re_search(GlibcRegex* compiled, const char* string, int size, int start, int range, GlibcReRegisters* registers) {
        if (!compiled || !compiled->shadow || size < 0 || start < 0 || start > size) {
            return -2;
        }

        regmatch_t buffer[16];
        auto groups = compiled->re_nsub + 1;
        auto* matches = groups <= 16 ? buffer : static_cast<regmatch_t*>(calloc(groups, sizeof(regmatch_t)));

        if (!matches) {
            return -2;
        }

        auto found = -1;

        if (range >= 0) {
            // Forward: the leftmost match, accepted while it starts within
            // range of the start position.
            auto limit = range > size - start ? size - start : range;
            auto result = sh_re_execute(compiled, string, size, start, matches, groups);

            if (result == -2) {
                found = -2;
            } else if (!result && matches[0].rm_so <= limit) {
                found = start + static_cast<int>(matches[0].rm_so);
                sh_re_registers(compiled, registers, matches, groups, start);
            }
        } else {
            // Backward: the closest position at or below start where a match
            // begins.
            auto floor = start + range < 0 ? 0 : start + range;

            for (auto position = start; position >= floor; --position) {
                auto result = sh_re_execute(compiled, string, size, position, matches, groups);

                if (result == -2) {
                    found = -2;
                    break;
                }
                if (!result && matches[0].rm_so == 0) {
                    found = position;
                    sh_re_registers(compiled, registers, matches, groups, position);
                    break;
                }
            }
        }
        if (matches != buffer) {
            free(matches);
        }

        return found;
    }

    // The fastmap is a skip-ahead hint; every byte marked viable keeps the
    // search correct and merely unoptimized.
    static int sh_re_compile_fastmap(GlibcRegex* compiled) {
        if (compiled && compiled->fastmap) {
            memset(compiled->fastmap, 1, 256);
            compiled->flags |= SH_RE_FASTMAP_ACCURATE;
        }

        return 0;
    }

    // musl's FTW_* type codes are glibc's plus one (dev/abi-diff.txt), so the
    // callback sees translated codes; the flags match.
    using NftwCallback = int (*)(const char*, const struct stat*, int, struct FTW*);

    static int sh_nftw_trampoline(const char* path, const struct stat* status, int type, struct FTW* info) {
        return reinterpret_cast<NftwCallback>(*ThreadTls::current()->nftwCallback())(path, status, type - 1, info);
    }

    static int sh_nftw(const char* path, NftwCallback callback, int descriptors, int flags) {
        auto** slot = ThreadTls::current()->nftwCallback();
        auto* previous = *slot;

        *slot = reinterpret_cast<void*>(callback);
        int result = nftw(path, sh_nftw_trampoline, descriptors, flags);
        *slot = previous;
        return result;
    }

    // C23 sized deallocation: the sizes are advisory.
    static void sh_free_sized(void* pointer, size_t size) {
        (void)size;
        free(pointer);
    }

    static void sh_free_aligned_sized(void* pointer, size_t alignment, size_t size) {
        (void)alignment;
        (void)size;
        free(pointer);
    }

    __attribute__((noreturn)) static void sh_stack_chk_fail(void) {
        fputs("*** stack smashing detected ***: terminated\n", stderr);
        abort();
    }

    static void sh_cxa_finalize(void* handle) {
        (void)handle;
    }

    static int sh_cxa_atexit(void (*function)(void*), void* argument, void* dso) {
        return __cxa_atexit(function, argument, dso);
    }

    static int sh_cxa_at_quick_exit(void (*function)(), void* dso) {
        (void)dso;

        return at_quick_exit(function);
    }

    struct GlibcProvider {
        std::string_view name;
        std::string_view version;
        void* address;
    };

    struct GlibcNameProvider {
        std::string_view name;
        void* address;
    };

    struct GlibcProviders {
        std::vector<GlibcProvider> byVersion;
        std::vector<GlibcNameProvider> byName;
    };

    static void* findVersionProvider(const GlibcProviders& providers, std::string_view name, std::string_view version) noexcept {
        auto entry = std::lower_bound(providers.byVersion.begin(), providers.byVersion.end(), std::pair{name, version}, [](const GlibcProvider& provider, const std::pair<std::string_view, std::string_view>& key) {
            if (provider.name != key.first) {
                return provider.name < key.first;
            }
            return provider.version < key.second;
        });

        if (entry == providers.byVersion.end() || entry->name != name || entry->version != version) {
            return nullptr;
        }
        return entry->address;
    }

    static void* findNameProvider(const GlibcProviders& providers, std::string_view name) noexcept {
        auto entry = std::lower_bound(providers.byName.begin(), providers.byName.end(), name, [](const GlibcNameProvider& provider, const std::string_view& value) {
            return provider.name < value;
        });

        if (entry == providers.byName.end() || entry->name != name) {
            return nullptr;
        }
        return entry->address;
    }

    struct GlibcHandle;

    // glibc's locale_t points at a public struct — the old xlocale.h
    // __locale_struct: thirteen per-category data pointers, the three ctype
    // tables, and the category names. libstdc++ builds its classic-locale
    // ctype facets by reading the table pointers straight out of the
    // struct, so the bridge cannot hand guests musl's opaque locale
    // objects: every locale a guest sees is this wrapper, the musl locale
    // riding in the first category slot and the bridge's tables — the same
    // ones __ctype_b_loc serves — in their ABI positions. musl speaks the C
    // locales only, so one set of tables fits every wrapper.
    struct GlibcLocale {
        void* categories[13];
        const unsigned short* ctypeClass;
        const int* ctypeToLower;
        const int* ctypeToUpper;
        const char* names[13];
    };

    struct GlibcAdapter {
        GlibcAdapter();

        static GlibcAdapter& instance();

        const int** ctypeTolower();
        const int** ctypeToupper();
        const unsigned short** ctypeFlags();
        void* libcSingleThreaded();

        bool hasSymbolVersion(std::string_view name, std::string_view version) const;
        void* findOverride(std::string_view name, std::string_view version) const;
        void* findFallback(std::string_view name, std::string_view version) const;
        void* resolveSymbol(std::string_view name, std::string_view version, bool weak);

        GlibcHandle* handleFor(void* stubHandle, bool runtime);
        GlibcHandle* defaultHandle();

        // The locale_t facade: a glibc-shaped wrapper per musl locale, and
        // back. forgetLocale drops the wrapper of a locale musl released.
        locale_t wrapLocale(locale_t locale);
        locale_t unwrapLocale(locale_t locale);
        void forgetLocale(locale_t locale);

        unsigned char libcSingleThreaded_;
        int tolowerTable_[384];
        const int* tolowerPointer_;
        int toupperTable_[384];
        const int* toupperPointer_;
        unsigned short ctypeTable_[384];
        const unsigned short* ctypePointer_;

        GlibcProviders providers_;
        std::unordered_set<std::string_view> overrideNames_;
        std::mutex handleMutex_;
        std::unordered_map<void*, GlibcHandle*> handles_;
        GlibcHandle* lastHandle_ = nullptr;
        // Both directions in O(1): the musl locale to its wrapper for
        // wrapping, and the wrapper set for recognizing one on the way back —
        // the wrapper itself carries its musl locale in the first slot.
        std::mutex localeMutex_;
        std::unordered_map<locale_t, GlibcLocale*> locales_;
        std::unordered_set<GlibcLocale*> wrappers_;
    };

    static const int** sh_ctype_tolower_loc(void) {
        return GlibcAdapter::instance().ctypeTolower();
    }

    static const int** sh_ctype_toupper_loc(void) {
        return GlibcAdapter::instance().ctypeToupper();
    }

    static const unsigned short** sh_ctype_b_loc(void) {
        return GlibcAdapter::instance().ctypeFlags();
    }

    static size_t sh_ctype_get_mb_cur_max(void) {
        return MB_CUR_MAX;
    }

    static size_t sh_wcrtomb_chk(char* destination, wchar_t character, mbstate_t* state, size_t destinationSize) {
        char encoded[MB_LEN_MAX];
        const size_t size = wcrtomb(encoded, character, state);
        if (size != static_cast<size_t>(-1)) {
            if (size > destinationSize) {
                sh_fortify_fail();
            }
            if (destination != nullptr) {
                memcpy(destination, encoded, size);
            }
        }
        return size;
    }

    [[noreturn]] static void sh_assert_fail(const char* assertion, const char* file, unsigned line, const char* function) {
        fprintf(stderr, "%s:%u: %s: assertion `%s' failed\n", file, line, function, assertion);
        abort();
    }

    static int sh_sched_cpucount(size_t size, const cpu_set_t* set) {
        const auto* bytes = reinterpret_cast<const unsigned char*>(set);
        int result = 0;
        for (size_t index = 0; index < size; ++index) {
            result += __builtin_popcount(bytes[index]);
        }
        return result;
    }

    static char* sh_xpg_basename(char* path) {
        return basename(path);
    }

    static void* sh_rawmemchr(const void* memory, int character) {
        const auto* cursor = static_cast<const unsigned char*>(memory);
        const unsigned char wanted = static_cast<unsigned char>(character);
        while (*cursor != wanted) {
            ++cursor;
        }
        return const_cast<unsigned char*>(cursor);
    }

    static const void* sh_memrchr(const void* memory, int character, size_t size) {
        return memrchr(memory, character, size);
    }

    static const char* sh_strchrnul(const char* string, int character) {
        return strchrnul(string, character);
    }

    static const char* sh_strchr(const char* string, int character) {
        return strchr(string, character);
    }

    static const char* sh_strrchr(const char* string, int character) {
        return strrchr(string, character);
    }

    static const char* sh_strstr(const char* haystack, const char* needle) {
        return strstr(haystack, needle);
    }

    static int sh_register_atfork(void (*prepare)(), void (*parent)(), void (*child)(), void* dso) {
        static_cast<void>(dso);
        return pthread_atfork(prepare, parent, child);
    }

    static void sh_syslog_chk(int priority, int flag, const char* format, ...) {
        static_cast<void>(flag);
        va_list arguments;
        va_start(arguments, format);
        vsyslog(priority, format, arguments);
        va_end(arguments);
    }

    struct ShDlIterateContext: public ElfProgramHeaderCallback {
        ShDlIterateContext(int (*callback)(dl_phdr_info*, size_t, void*), void* data, unsigned long long hostCount);

        int call(const ElfProgramHeaders& image) override;

        int (*callback)(dl_phdr_info*, size_t, void*);
        void* data;
        unsigned long long hostCount;
    };

    struct GlibcDlFindObject {
        uint64_t flags;
        void* mapStart;
        void* mapEnd;
        void* linkMap;
        void* ehFrame;
        void* sframe;
        uint64_t reserved[6];
    };

    static_assert(sizeof(GlibcDlFindObject) == 96);

    struct ShDlFindObjectContext: public ElfProgramHeaderCallback {
        ShDlFindObjectContext(const void* address, GlibcDlFindObject* result);

        int call(const ElfProgramHeaders& image) override;

        uintptr_t address;
        GlibcDlFindObject* result;
        bool found;
    };
}

ShDlIterateContext::ShDlIterateContext(int (*callback)(dl_phdr_info*, size_t, void*), void* data, unsigned long long hostCount)
    : callback(callback)
    , data(data)
    , hostCount(hostCount)
{
}

int ShDlIterateContext::call(const ElfProgramHeaders& image) {
    dl_phdr_info info{};
    info.dlpi_addr = image.base;
    info.dlpi_name = image.path;
    info.dlpi_phdr = image.headers;
    info.dlpi_phnum = image.count;
    info.dlpi_tls_modid = image.tlsModule;
    info.dlpi_tls_data = image.tlsData;
    info.dlpi_adds = image.adds + hostCount;

    return callback(&info, sizeof(info), data);
}

ShDlFindObjectContext::ShDlFindObjectContext(const void* address, GlibcDlFindObject* result)
    : address(reinterpret_cast<uintptr_t>(address))
    , result(result)
    , found(false)
{
}

int ShDlFindObjectContext::call(const ElfProgramHeaders& image) {
    uintptr_t mapStart = UINTPTR_MAX;
    uintptr_t mapEnd = 0;
    void* ehFrame = nullptr;

    for (Elf64_Half index = 0; index < image.count; ++index) {
        const auto& header = image.headers[index];

        if (header.p_type == PT_LOAD) {
            mapStart = std::min(mapStart, image.base + header.p_vaddr);
            mapEnd = std::max(mapEnd, image.base + header.p_vaddr + header.p_memsz);
        } else if (header.p_type == PT_GNU_EH_FRAME) {
            ehFrame = reinterpret_cast<void*>(image.base + header.p_vaddr);
        }
    }
    if (address < mapStart || address >= mapEnd) {
        return 0;
    }

    *result = {};
    result->mapStart = reinterpret_cast<void*>(mapStart);
    result->mapEnd = reinterpret_cast<void*>(mapEnd);
    result->ehFrame = ehFrame;
    found = true;
    return 1;
}

namespace {
    // The bridge's own image is no object ld.so loaded: its dynamic section
    // still holds the link-time offsets its static-PIE startup relocated
    // from, which walkers would take for the addresses ld.so leaves there.
    // Its entries go out with that header blanked to PT_NULL.
    struct HostHeaders {
        std::once_flag once;
        // Kept for process lifetime: callbacks can retain these pointers.
        const Elf64_Phdr* copy = nullptr;
    };

    static const Elf64_Phdr* hostHeaders(HostHeaders& host, const Elf64_Phdr* headers, Elf64_Half count) {
        std::call_once(host.once, [&host, headers, count] {
            auto* copy = new Elf64_Phdr[count];

            for (Elf64_Half index = 0; index < count; ++index) {
                copy[index] = headers[index];
                if (copy[index].p_type == PT_DYNAMIC) {
                    copy[index].p_type = PT_NULL;
                }
            }
            host.copy = copy;
        });

        return host.copy;
    }

    static constinit HostHeaders mainHostHeaders;
    static constinit HostHeaders interpreterHostHeaders;

    static int iterateMainProgramHeaders(int (*callback)(dl_phdr_info*, size_t, void*), void* data, unsigned long long hostCount) {
        const auto program = elfMainProgram();

        if (program.count && !program.adopted) {
            const Elf64_Phdr* tls = nullptr;
            for (Elf64_Half index = 0; index < program.count; ++index) {
                if (program.headers[index].p_type == PT_TLS) {
                    tls = &program.headers[index];
                }
            }

            dl_phdr_info info{};
            info.dlpi_addr = program.base;
            info.dlpi_name = "/proc/self/exe";
            info.dlpi_phdr = hostHeaders(mainHostHeaders, program.headers, program.count);
            info.dlpi_phnum = program.count;
            info.dlpi_tls_modid = tls ? 1 : 0;
            info.dlpi_adds = ElfImage::loadCount() + hostCount;
            if (const int result = callback(&info, sizeof(info), data); result) {
                return result;
            }
        }

        // In interpreter mode the auxiliary vector's program is the adopted
        // guest, walked with the loader's images; the interpreter itself —
        // this code — is what no list carries, and the guest's unwinder
        // needs its frames.
        if (const auto interpreter = elfInterpreterImage(); interpreter.count) {
            dl_phdr_info info{};
            info.dlpi_addr = interpreter.base;
            info.dlpi_name = "solo";
            info.dlpi_phdr = hostHeaders(interpreterHostHeaders, interpreter.headers, interpreter.count);
            info.dlpi_phnum = interpreter.count;
            info.dlpi_adds = ElfImage::loadCount() + hostCount;
            return callback(&info, sizeof(info), data);
        }

        return 0;
    }

    static int findObjectProgramHeaders(dl_phdr_info* info, size_t size, void* data) {
        static_cast<void>(size);
        auto* context = static_cast<ShDlFindObjectContext*>(data);
        const ElfProgramHeaders image{
            info->dlpi_name,
            info->dlpi_addr,
            info->dlpi_phdr,
            info->dlpi_phnum,
            info->dlpi_tls_modid,
            info->dlpi_tls_data,
        };

        return context->call(image);
    }

    static int shFindObject(void* address, GlibcDlFindObject* result) {
        if (!result) {
            return -1;
        }

        ShDlFindObjectContext context(address, result);
        dl_iterate_phdr(findObjectProgramHeaders, &context);

        return context.found ? 0 : -1;
    }
}

// dlpi_adds counts every object that ever joined the list and dlpi_subs those
// that left it; memprof and sysprof compare the former against what they
// already dumped to find new libraries. Nothing unloads, so subs stays zero.
extern "C" int dl_iterate_phdr(int (*callback)(dl_phdr_info*, size_t, void*), void* data) {
    const auto program = elfMainProgram();
    const unsigned long long hostCount = (program.count && !program.adopted) + (elfInterpreterImage().count != 0);

    const int hostResult = iterateMainProgramHeaders(callback, data, hostCount);
    if (hostResult) {
        return hostResult;
    }

    ShDlIterateContext context(callback, data, hostCount);
    return ElfImage::iterateProgramHeaders(context);
}

// The unwinder linked into the static executable calls _dl_find_object through
// the linker rather than through the bridge table, so this definition stays
// global and interposes the one in the process libc: that is what lets an
// exception unwind through an image SoLo mapped.
extern "C" int _dl_find_object(void* address, GlibcDlFindObject* result) {
    return shFindObject(address, result);
}

namespace {
    static int sh_dl_iterate_phdr(int (*callback)(dl_phdr_info*, size_t, void*), void* data) {
        return dl_iterate_phdr(callback, data);
    }

    // musl sizes its synchronization objects to the glibc ABI of every
    // architecture it supports, so a loaded DSO and the process libc describe
    // the same storage. The bridge therefore works in the caller's object
    // instead of shadowing it: both worlds then see one lock, an object that is
    // never destroyed cannot leak a shadow, and a freed address cannot hand its
    // state to whatever is allocated there next.
    static_assert(sizeof(pthread_t) == 8);
    static_assert(sizeof(pthread_mutex_t) == 40 && alignof(pthread_mutex_t) == 8);
    static_assert(sizeof(pthread_cond_t) == 48 && alignof(pthread_cond_t) == 8);
    static_assert(sizeof(pthread_rwlock_t) == 56 && alignof(pthread_rwlock_t) == 8);
    static_assert(sizeof(pthread_barrier_t) == 32 && alignof(pthread_barrier_t) == 8);
    static_assert(sizeof(pthread_attr_t) == 56 && alignof(pthread_attr_t) == 8);
    static_assert(sizeof(pthread_once_t) == 4 && alignof(pthread_once_t) == 4);
    static_assert(sizeof(pthread_mutexattr_t) == 4);
    static_assert(sizeof(pthread_condattr_t) == 4);

    static constexpr int SH_GLIBC_MUTEX_RECURSIVE = 1;
    static constexpr int SH_GLIBC_MUTEX_ERRORCHECK = 2;

    static int sh_host_mutex_type(int glibcKind) {
        if (glibcKind == SH_GLIBC_MUTEX_RECURSIVE) {
            return PTHREAD_MUTEX_RECURSIVE;
        }
        if (glibcKind == SH_GLIBC_MUTEX_ERRORCHECK) {
            return PTHREAD_MUTEX_ERRORCHECK;
        }

        return PTHREAD_MUTEX_DEFAULT;
    }

    // A statically initialized glibc mutex is all zeroes unless it uses one of
    // the recursive or error-check initializers, which encode __kind at byte
    // offset 16. musl keeps its own type in the first word and never writes
    // that slot, so the kind survives and can be adopted once, on first use.
    static void sh_adopt_static_mutex(void* foreign) {
        auto* words = static_cast<int*>(foreign);
        const int kind = __atomic_load_n(&words[4], __ATOMIC_RELAXED) & 3;

        if (kind != SH_GLIBC_MUTEX_RECURSIVE && kind != SH_GLIBC_MUTEX_ERRORCHECK) {
            return;
        }

        int normal = 0;
        __atomic_compare_exchange_n(&words[0], &normal, kind, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    }

    static int sh_pthread_mutexattr_init(void* foreign_attributes) {
        *(int*)foreign_attributes = 0;
        return 0;
    }

    static int sh_pthread_mutexattr_settype(void* foreign_attributes, int type) {
        *(int*)foreign_attributes = type;
        return 0;
    }

    static int sh_pthread_mutex_init(void* foreign, const void* foreign_attributes) {
        const int kind = foreign_attributes ? *static_cast<const int*>(foreign_attributes) & 3 : 0;
        pthread_mutexattr_t attributes;
        int result = pthread_mutexattr_init(&attributes);

        if (result == 0 && kind) {
            result = pthread_mutexattr_settype(&attributes, sh_host_mutex_type(kind));
        }
        if (result == 0) {
            result = pthread_mutex_init(static_cast<pthread_mutex_t*>(foreign), &attributes);
        }
        pthread_mutexattr_destroy(&attributes);

        return result;
    }

    static int sh_pthread_mutex_destroy(void* foreign) {
        if (!foreign) {
            return EINVAL;
        }

        return pthread_mutex_destroy(static_cast<pthread_mutex_t*>(foreign));
    }

    // A null mutex is EINVAL, the error POSIX names for a value that does
    // not refer to an initialized mutex, not a fault: NVIDIA's finalizers
    // are reported to reach here with one when teardown races their worker
    // threads.
    static int sh_pthread_mutex_lock(void* foreign) {
        if (!foreign) {
            return EINVAL;
        }
        sh_adopt_static_mutex(foreign);

        return pthread_mutex_lock(static_cast<pthread_mutex_t*>(foreign));
    }

    static int sh_pthread_mutex_trylock(void* foreign) {
        if (!foreign) {
            return EINVAL;
        }
        sh_adopt_static_mutex(foreign);

        return pthread_mutex_trylock(static_cast<pthread_mutex_t*>(foreign));
    }

    static int sh_pthread_mutex_timedlock(void* foreign, const struct timespec* deadline) {
        if (!foreign) {
            return EINVAL;
        }
        sh_adopt_static_mutex(foreign);

        return pthread_mutex_timedlock(static_cast<pthread_mutex_t*>(foreign), deadline);
    }

    static int sh_pthread_mutex_unlock(void* foreign) {
        if (!foreign) {
            return EINVAL;
        }

        return pthread_mutex_unlock(static_cast<pthread_mutex_t*>(foreign));
    }

    static int sh_pthread_mutexattr_destroy(void* foreign_attributes) {
        (void)foreign_attributes;
        return 0;
    }

    static int sh_trace_enabled(void) {
        return debugFlag("bridge");
    }

    static int sh_pthread_once(void* foreign, void (*initialize)(void)) {
        if (sh_trace_enabled()) {
            fprintf(stderr, "glibc bridge: pthread_once(%p, %p)\n", foreign, (void*)(uintptr_t)initialize);
        }

        return pthread_once(static_cast<pthread_once_t*>(foreign), initialize);
    }

    static int sh_pthread_condattr_init(void* foreign_attributes) {
        *(int*)foreign_attributes = CLOCK_REALTIME;
        return 0;
    }

    static int sh_pthread_condattr_setclock(void* foreign_attributes, clockid_t clock) {
        *(int*)foreign_attributes = clock;
        return 0;
    }

    static int sh_pthread_condattr_destroy(void* foreign_attributes) {
        (void)foreign_attributes;
        return 0;
    }

    static int sh_pthread_cond_init(void* foreign, const void* foreign_attributes) {
        pthread_condattr_t attributes;
        bool attributesInitialized = false;
        int result = 0;

        if (foreign_attributes) {
            result = pthread_condattr_init(&attributes);
            attributesInitialized = result == 0;
            if (result == 0) {
                result = pthread_condattr_setclock(&attributes, *static_cast<const int*>(foreign_attributes));
            }
        }
        if (result == 0) {
            result = pthread_cond_init(static_cast<pthread_cond_t*>(foreign), attributesInitialized ? &attributes : nullptr);
        }
        if (attributesInitialized) {
            pthread_condattr_destroy(&attributes);
        }

        return result;
    }

    static int sh_pthread_cond_destroy(void* foreign) {
        return pthread_cond_destroy(static_cast<pthread_cond_t*>(foreign));
    }

    static int sh_pthread_cond_signal(void* foreign) {
        return pthread_cond_signal(static_cast<pthread_cond_t*>(foreign));
    }

    static int sh_pthread_cond_broadcast(void* foreign) {
        return pthread_cond_broadcast(static_cast<pthread_cond_t*>(foreign));
    }

    static int sh_pthread_cond_wait(void* foreign_condition, void* foreign_mutex) {
        sh_adopt_static_mutex(foreign_mutex);

        return pthread_cond_wait(static_cast<pthread_cond_t*>(foreign_condition), static_cast<pthread_mutex_t*>(foreign_mutex));
    }

    static int sh_pthread_cond_timedwait(void* foreign_condition, void* foreign_mutex, const struct timespec* deadline) {
        sh_adopt_static_mutex(foreign_mutex);

        return pthread_cond_timedwait(static_cast<pthread_cond_t*>(foreign_condition), static_cast<pthread_mutex_t*>(foreign_mutex), deadline);
    }

    static int sh_pthread_rwlock_init(void* foreign, const void* attributes) {
        (void)attributes;
        return pthread_rwlock_init(static_cast<pthread_rwlock_t*>(foreign), nullptr);
    }

    static int sh_pthread_rwlock_destroy(void* foreign) {
        return pthread_rwlock_destroy(static_cast<pthread_rwlock_t*>(foreign));
    }

    static int sh_pthread_rwlock_rdlock(void* foreign) {
        return pthread_rwlock_rdlock(static_cast<pthread_rwlock_t*>(foreign));
    }

    static int sh_pthread_rwlock_wrlock(void* foreign) {
        return pthread_rwlock_wrlock(static_cast<pthread_rwlock_t*>(foreign));
    }

    static int sh_pthread_rwlock_unlock(void* foreign) {
        return pthread_rwlock_unlock(static_cast<pthread_rwlock_t*>(foreign));
    }

    static int sh_pthread_barrier_init(void* foreign, const void* attributes, unsigned count) {
        (void)attributes;
        return pthread_barrier_init(static_cast<pthread_barrier_t*>(foreign), nullptr, count);
    }

    static int sh_pthread_barrier_wait(void* foreign) {
        return pthread_barrier_wait(static_cast<pthread_barrier_t*>(foreign));
    }

    static int sh_pthread_barrier_destroy(void* foreign) {
        return pthread_barrier_destroy(static_cast<pthread_barrier_t*>(foreign));
    }

    static int sh_pthread_attr_init(void* foreign) {
        return pthread_attr_init(static_cast<pthread_attr_t*>(foreign));
    }

    static int sh_pthread_attr_destroy(void* foreign) {
        return pthread_attr_destroy(static_cast<pthread_attr_t*>(foreign));
    }

    static int sh_pthread_attr_setstacksize(void* foreign, size_t size) {
        return pthread_attr_setstacksize(static_cast<pthread_attr_t*>(foreign), size);
    }

    // glibc sizes a thread's default stack from the soft RLIMIT_STACK
    // (8 MiB when unlimited); guest code is written against that, and
    // musl's 128 KiB default overflows under it (lttng-ust's listener
    // thread, for one).
    static size_t sh_default_thread_stack(void) {
        rlimit limit;

        if (getrlimit(RLIMIT_STACK, &limit) == 0 && limit.rlim_cur != RLIM_INFINITY && limit.rlim_cur >= PTHREAD_STACK_MIN) {
            return limit.rlim_cur;
        }

        return 8 << 20;
    }

    static int sh_pthread_create(uintptr_t* foreign_thread, const void* foreign_attributes, void* (*start)(void*), void* argument) {
        if (sh_trace_enabled()) {
            fprintf(stderr, "glibc bridge: pthread_create(start=%p, argument=%p)\n", (void*)(uintptr_t)start, argument);
        }

        // The guest's attribute object was built through the bridged attr
        // calls, so it is a musl attribute; only a stack size the guest never
        // chose (musl's own default, from the bridged pthread_attr_init) is
        // replaced with the glibc-sized one.
        pthread_attr_t attributes;
        size_t musl_default = 0;
        size_t stack_size = 0;

        pthread_attr_init(&attributes);
        pthread_attr_getstacksize(&attributes, &musl_default);
        if (foreign_attributes) {
            attributes = *static_cast<const pthread_attr_t*>(foreign_attributes);
        }
        pthread_attr_getstacksize(&attributes, &stack_size);
        if (stack_size == musl_default) {
            pthread_attr_setstacksize(&attributes, sh_default_thread_stack());
        }

        pthread_t thread;
        const int result = pthread_create(&thread, &attributes, start, argument);

        if (result == 0) {
            *foreign_thread = (uintptr_t)thread;
        }

        return result;
    }

    static int sh_pthread_join(uintptr_t thread, void** result) {
        return pthread_join((pthread_t)thread, result);
    }

    static int sh_pthread_detach(uintptr_t thread) {
        return pthread_detach((pthread_t)thread);
    }

    static int sh_pthread_cancel(uintptr_t thread) {
        return pthread_cancel((pthread_t)thread);
    }

    static uintptr_t sh_pthread_self(void) {
        return (uintptr_t)pthread_self();
    }

    static int sh_pthread_getname_np(uintptr_t thread, char* name, size_t size) {
        return pthread_getname_np((pthread_t)thread, name, size);
    }

    static int sh_pthread_setname_np(uintptr_t thread, const char* name) {
        return pthread_setname_np((pthread_t)thread, name);
    }

    static int sh_pthread_getaffinity_np(uintptr_t thread, size_t size, cpu_set_t* set) {
        return pthread_getaffinity_np((pthread_t)thread, size, set);
    }

    static int sh_pthread_setaffinity_np(uintptr_t thread, size_t size, const cpu_set_t* set) {
        return pthread_setaffinity_np((pthread_t)thread, size, set);
    }

    static int sh_pthread_setschedparam(uintptr_t thread, int policy, const struct sched_param* parameters) {
        return pthread_setschedparam((pthread_t)thread, policy, parameters);
    }

    // The glibc sched_param is a bare int while musl pads its own to 48 bytes
    // (dev/abi-diff.txt); whenever musl copies the whole struct, go through a
    // local one and move only the priority.
    static int sh_pthread_getschedparam(uintptr_t thread, int* policy, int* priority) {
        struct sched_param parameters = {};
        int result = pthread_getschedparam((pthread_t)thread, policy, &parameters);

        if (result == 0) {
            *priority = parameters.sched_priority;
        }
        return result;
    }

    static int sh_pthread_attr_setschedparam(void* attributes, const int* priority) {
        struct sched_param parameters = {};

        parameters.sched_priority = *priority;
        return pthread_attr_setschedparam(static_cast<pthread_attr_t*>(attributes), &parameters);
    }

    static int sh_pthread_attr_getschedparam(const void* attributes, int* priority) {
        struct sched_param parameters = {};
        int result = pthread_attr_getschedparam(static_cast<const pthread_attr_t*>(attributes), &parameters);

        if (result == 0) {
            *priority = parameters.sched_priority;
        }
        return result;
    }

    static int sh_cxa_thread_atexit_impl(void (*function)(void*), void* argument, void* dso_handle) {
        (void)dso_handle;
        ThreadTls::current()->registerDtor(function, argument);
        return 0;
    }

    static FILE* sh_fopen64(const char* path, const char* mode) {
        return fopen(path, mode);
    }

    static int sh_fseeko64(FILE* stream, off_t offset, int origin) {
        return fseeko(stream, offset, origin);
    }

    static off_t sh_ftello64(FILE* stream) {
        return ftello(stream);
    }

    static int sh_open64(const char* path, int flags, ...) {
        if (flags & (O_CREAT | O_TMPFILE)) {
            va_list arguments;
            va_start(arguments, flags);
            mode_t mode = (mode_t)va_arg(arguments, int);
            va_end(arguments);
            return open(path, flags, mode);
        }
        return open(path, flags);
    }

    static int sh_openat64(int directory, const char* path, int flags, ...) {
        if (flags & (O_CREAT | O_TMPFILE)) {
            va_list arguments;
            va_start(arguments, flags);
            mode_t mode = (mode_t)va_arg(arguments, int);
            va_end(arguments);
            return openat(directory, path, flags, mode);
        }
        return openat(directory, path, flags);
    }

    static int sh_open64_2(const char* path, int flags) {
        return open(path, flags);
    }

    static int sh_openat64_2(int directory, const char* path, int flags) {
        return openat(directory, path, flags);
    }

    static int sh_fcntl64(int descriptor, int command, ...) {
        switch (command) {
            case F_GETFD:
            case F_GETFL:
            case F_GETOWN:
                return fcntl(descriptor, command);
            default: {
                va_list arguments;
                va_start(arguments, command);
                uintptr_t argument = va_arg(arguments, uintptr_t);
                va_end(arguments);
                return fcntl(descriptor, command, argument);
            }
        }
    }

    static int sh_stat64(const char* path, struct stat* status) {
        return stat(path, status);
    }

    static int sh_lstat64(const char* path, struct stat* status) {
        return lstat(path, status);
    }

    static int sh_fstat64(int descriptor, struct stat* status) {
        return fstat(descriptor, status);
    }

    static int sh_fstatat64(int directory, const char* path, struct stat* status, int flags) {
        return fstatat(directory, path, status, flags);
    }

    // The pre-2.33 stat ABI: glibc inlined stat() into __xstat(_STAT_VER, ...)
    // until 2.32, so binaries built against an older glibc — NVIDIA's driver
    // blobs among them — import these. On both supported architectures the
    // glibc layouts are the kernel's, same as musl's, so the version argument
    // selects nothing and is ignored, like glibc's own compat entries do.
    static int sh_xstat(int version, const char* path, struct stat* status) {
        (void)version;

        return stat(path, status);
    }

    static int sh_lxstat(int version, const char* path, struct stat* status) {
        (void)version;

        return lstat(path, status);
    }

    static int sh_fxstat(int version, int descriptor, struct stat* status) {
        (void)version;

        return fstat(descriptor, status);
    }

    static int sh_fxstatat(int version, int directory, const char* path, struct stat* status, int flags) {
        (void)version;

        return fstatat(directory, path, status, flags);
    }

    // The mknod pair of the same era passes the device by pointer.
    static int sh_xmknod(int version, const char* path, mode_t mode, dev_t* device) {
        (void)version;

        return mknod(path, mode, device ? *device : 0);
    }

    static int sh_xmknodat(int version, int directory, const char* path, mode_t mode, dev_t* device) {
        (void)version;

        return mknodat(directory, path, mode, device ? *device : 0);
    }

    static int sh_statfs64(const char* path, struct statfs* status) {
        return statfs(path, status);
    }

    static int sh_fstatfs64(int descriptor, struct statfs* status) {
        return fstatfs(descriptor, status);
    }

    static off_t sh_lseek64(int descriptor, off_t offset, int origin) {
        return lseek(descriptor, offset, origin);
    }

    static ssize_t sh_pread64(int descriptor, void* destination, size_t size, off_t offset) {
        return pread(descriptor, destination, size, offset);
    }

    static ssize_t sh_pwrite64(int descriptor, const void* source, size_t size, off_t offset) {
        return pwrite(descriptor, source, size, offset);
    }

    static int sh_ftruncate64(int descriptor, off_t size) {
        return ftruncate(descriptor, size);
    }

    static int sh_posix_fallocate64(int descriptor, off_t offset, off_t size) {
        return posix_fallocate(descriptor, offset, size);
    }

    static void* sh_mmap64(void* address, size_t size, int protection, int flags, int descriptor, off_t offset) {
        return mmap(address, size, protection, flags, descriptor, offset);
    }

    static int sh_mkstemp64(char* path_template) {
        return mkstemp(path_template);
    }

    static int sh_mkostemp64(char* path_template, int flags) {
        return mkostemp(path_template, flags);
    }

    static int sh_mkstemps64(char* path_template, int suffix_length) {
        return mkstemps(path_template, suffix_length);
    }

    static struct dirent* sh_readdir64(DIR* directory) {
        return readdir(directory);
    }

    static int sh_alphasort64(const struct dirent** left, const struct dirent** right) {
        return alphasort(left, right);
    }

    static int sh_scandir64(const char* path, struct dirent*** entries, int (*filter)(const struct dirent*), int (*compare)(const struct dirent**, const struct dirent**)) {
        return scandir(path, entries, filter, compare);
    }

    struct GlibcDlInfo {
        const char* filename;
        void* base;
        const char* symbol_name;
        void* symbol_address;
    };

    // The handle sh_glibc_dlopen returns. Its head matches the public prefix
    // of the glibc link_map, because real code casts the handle and walks
    // these fields; the handles chain in load order.
    struct GlibcHandle {
        uintptr_t l_addr = 0;
        const char* l_name = "";
        const void* l_ld = nullptr;
        GlibcHandle* l_next = nullptr;
        GlibcHandle* l_prev = nullptr;

        void* stubHandle = nullptr;
        // A runtime provider bridges the glibc ABI, so overrides come first;
        // a loaded ELF image serves its own symbols first.
        bool runtime = false;

        void* lookup(std::string_view name, std::string_view version) const;
    };

    static void consumeStubError() noexcept {
        stub_dlerror();
    }

    // Leave a pending error for dlerror(): the one the stubs raised, or the
    // fallback when they raised none.
    static void copyStubError(std::string_view fallback) {
        auto* tls = ThreadTls::current();

        if (auto* error = tls->takeDlError(); error) {
            tls->setDlError(error);
        } else {
            tls->setDlError(fallback);
        }
    }

    static void* lookupStub(void* handle, std::string_view name) {
        std::string symbol(name);

        return stub_dlsym(handle, symbol.c_str());
    }

    static void* lookupLibc(std::string_view name) {
        auto* handle = stub_dlopen("c", RTLD_LOCAL);

        return handle ? lookupStub(handle, name) : nullptr;
    }
}

namespace {
    static uintptr_t mainProgramBase() {
        return elfMainProgram().base;
    }
}

GlibcHandle* GlibcAdapter::handleFor(void* stubHandle, bool runtime) {
    std::lock_guard lock(handleMutex_);
    auto& slot = handles_[stubHandle];

    if (!slot) {
        auto* handle = new GlibcHandle();

        handle->stubHandle = stubHandle;
        handle->runtime = runtime;
        // The path view of a loaded image is NUL-terminated and lives as long
        // as the image, which is forever.
        if (auto* image = cast<ElfImage>(static_cast<IfaceHandle*>(stubHandle))) {
            handle->l_addr = image->base();
            handle->l_name = image->path().data();
            handle->l_ld = image->dynamicSection();
        }
        handle->l_prev = lastHandle_;
        if (lastHandle_) {
            lastHandle_->l_next = handle;
        }
        lastHandle_ = handle;
        slot = handle;
    }

    return slot;
}

locale_t GlibcAdapter::wrapLocale(locale_t locale) {
    if (!locale || locale == LC_GLOBAL_LOCALE) {
        return locale;
    }

    std::lock_guard lock(localeMutex_);
    auto& wrapper = locales_[locale];

    if (!wrapper) {
        wrapper = new GlibcLocale{};
        wrapper->categories[0] = locale;
        wrapper->ctypeClass = ctypePointer_;
        wrapper->ctypeToLower = tolowerPointer_;
        wrapper->ctypeToUpper = toupperPointer_;
        for (auto& name : wrapper->names) {
            name = "C";
        }
        wrappers_.insert(wrapper);
    }

    return reinterpret_cast<locale_t>(wrapper);
}

locale_t GlibcAdapter::unwrapLocale(locale_t locale) {
    if (!locale || locale == LC_GLOBAL_LOCALE) {
        return locale;
    }

    auto* wrapper = reinterpret_cast<GlibcLocale*>(locale);
    std::lock_guard lock(localeMutex_);

    if (wrappers_.contains(wrapper)) {
        return static_cast<locale_t>(wrapper->categories[0]);
    }

    return locale;
}

void GlibcAdapter::forgetLocale(locale_t locale) {
    if (!locale || locale == LC_GLOBAL_LOCALE) {
        return;
    }

    std::lock_guard lock(localeMutex_);

    if (auto wrapper = locales_.find(locale); wrapper != locales_.end()) {
        wrappers_.erase(wrapper->second);
        delete wrapper->second;
        locales_.erase(wrapper);
    }
}

GlibcHandle* GlibcAdapter::defaultHandle() {
    auto* handle = handleFor(stub_dlopen("", RTLD_LOCAL), true);

    if (!handle->l_name[0]) {
        handle->l_addr = mainProgramBase();
        handle->l_name = "/proc/self/exe";
    }

    return handle;
}

void* GlibcHandle::lookup(std::string_view name, std::string_view version) const {
    auto& adapter = GlibcAdapter::instance();

    if (runtime) {
        if (!version.empty() && !adapter.hasSymbolVersion(name, version)) {
            return nullptr;
        }
        if (auto* address = adapter.findOverride(name, version); address) {
            return address;
        }
    }
    if (!runtime && (!version.empty() || name == "errno")) {
        // Exact versions and libc's per-thread errno must stay in this
        // image's dependency scope, without the general libc fallback.
        if (auto* image = cast<ElfImage>(static_cast<IfaceHandle*>(stubHandle))) {
            return image->lookupVersion(name, version);
        }
    }
    if (auto* address = lookupStub(stubHandle, name); address) {
        return address;
    }
    consumeStubError();
    if (!runtime) {
        if (auto* address = adapter.findOverride(name, version); address) {
            return address;
        }
    }
    if (auto* address = lookupLibc(name); address) {
        return address;
    }
    consumeStubError();

    return adapter.findFallback(name, version);
}

namespace {
    static const char* baseName(const char* path) noexcept {
        if (auto* slash = strrchr(path, '/'); slash) {
            return slash + 1;
        }

        return path;
    }

    static const char* runtimeProvider(const char* path) noexcept {
        auto* name = baseName(path);

        if (strcmp(name, "libdl.so.2") == 0) {
            return "dl";
        }
        if (strcmp(name, "libc.so.6") == 0 || strcmp(name, "libpthread.so.0") == 0 || strcmp(name, "libm.so.6") == 0 || strcmp(name, "librt.so.1") == 0 || strcmp(name, "ld-linux-x86-64.so.2") == 0) {
            return "c";
        }

        return nullptr;
    }

    static int sh_translate_dlopen_flags(int flags) {
        enum {
            SH_GLIBC_RTLD_LAZY = 0x00001,
            SH_GLIBC_RTLD_NOW = 0x00002,
            SH_GLIBC_RTLD_NOLOAD = 0x00004,
            SH_GLIBC_RTLD_DEEPBIND = 0x00008,
            SH_GLIBC_RTLD_GLOBAL = 0x00100,
            SH_GLIBC_RTLD_NODELETE = 0x01000,
        };

        int translated = 0;
        translated |= flags & SH_GLIBC_RTLD_LAZY ? RTLD_LAZY : 0;
        translated |= flags & SH_GLIBC_RTLD_NOW ? RTLD_NOW : 0;
        translated |= flags & SH_GLIBC_RTLD_GLOBAL ? RTLD_GLOBAL : RTLD_LOCAL;
        translated |= flags & SH_GLIBC_RTLD_NODELETE ? RTLD_NODELETE : 0;
        translated |= flags & SH_GLIBC_RTLD_NOLOAD ? RTLD_NOLOAD : 0;
        translated |= flags & SH_GLIBC_RTLD_DEEPBIND ? RTLD_DEEPBIND : 0;
        return translated;
    }

    // No issuing image: dlopen reached outside a caller-pool entry (the
    // shared adapter a dlsym lookup hands out, or dlopen(NULL)).
    constexpr unsigned SH_NO_CALLER = ~0u;

    static void* sh_glibc_dlopenFrom(unsigned caller, const char* path, int flags) {
        ThreadTls::current()->clearDlError();

        try {
            if (!path) {
                return GlibcAdapter::instance().defaultHandle();
            }

            auto* provider = runtimeProvider(path);
            auto* handle = stub_dlopen_caller(caller, provider ? provider : path, sh_translate_dlopen_flags(flags));

            if (!handle) {
                copyStubError("library not found");
                return nullptr;
            }

            return GlibcAdapter::instance().handleFor(handle, provider != nullptr);
        } catch (const std::exception& error) {
            ThreadTls::current()->setDlError(error.what());
        } catch (...) {
            ThreadTls::current()->setDlError("unknown dlopen error");
        }

        return nullptr;
    }

    static void* sh_glibc_dlopen(const char* path, int flags) {
        return sh_glibc_dlopenFrom(SH_NO_CALLER, path, flags);
    }

    static int sh_dladdr1(const void* address, Dl_info* information, void** extra, int flags) {
        if (!stub_dladdr(address, information)) {
            return 0;
        }
        // RTLD_DL_LINKMAP: the link_map facade of the containing image.
        if (flags == 2 && extra) {
            auto* handle = stub_dlopen(information->dli_fname, RTLD_NOLOAD | RTLD_LOCAL);

            if (!handle) {
                return 0;
            }
            *extra = GlibcAdapter::instance().handleFor(handle, false);
        }

        return 1;
    }

    // The base namespace is plain dlopen; new link-map namespaces stay an
    // explicit non-goal, declined through dlerror rather than an abort —
    // libcuda imports the symbol.
    static void* sh_glibc_dlmopenFrom(unsigned caller, long namespace_id, const char* path, int flags) {
        if (namespace_id != 0) {
            ThreadTls::current()->setDlError("dlmopen: link-map namespaces are not supported");

            return nullptr;
        }

        return sh_glibc_dlopenFrom(caller, path, flags);
    }

    static void* sh_glibc_dlmopen(long namespace_id, const char* path, int flags) {
        return sh_glibc_dlmopenFrom(SH_NO_CALLER, namespace_id, path, flags);
    }

    // The dlopen caller pool: the loader binds a guest image's dlopen and
    // dlmopen imports to one instantiation per image, so the issuing image
    // is a template argument fixed at relocation time — no return-address
    // inspection, correct even under a guest's tail call.
    template <size_t Caller>
    static void* sh_glibc_dlopen_caller(const char* path, int flags) {
        return sh_glibc_dlopenFrom(Caller, path, flags);
    }

    template <size_t Caller>
    static void* sh_glibc_dlmopen_caller(long namespace_id, const char* path, int flags) {
        return sh_glibc_dlmopenFrom(Caller, namespace_id, path, flags);
    }

    template <size_t... Callers>
    static constexpr auto makeDlopenCallers(std::index_sequence<Callers...>) {
        return std::array<void* (*)(const char*, int), sizeof...(Callers)>{&sh_glibc_dlopen_caller<Callers>...};
    }

    template <size_t... Callers>
    static constexpr auto makeDlmopenCallers(std::index_sequence<Callers...>) {
        return std::array<void* (*)(long, const char*, int), sizeof...(Callers)>{&sh_glibc_dlmopen_caller<Callers>...};
    }

    constexpr auto shDlopenCallers = makeDlopenCallers(std::make_index_sequence<512>{});
    constexpr auto shDlmopenCallers = makeDlmopenCallers(std::make_index_sequence<512>{});

    static void* sh_glibc_dlsym(void* handle, const char* name) {
        ThreadTls::current()->clearDlError();

        if (!name) {
            ThreadTls::current()->setDlError("symbol name is null");
            return nullptr;
        }

        void* address = nullptr;

        if (handle == (void*)(uintptr_t)-1) {
            // RTLD_NEXT: the images loaded after the caller's one, and then
            // the bridge — the guest's libc sits after every image, which is
            // where dlsym(RTLD_NEXT, "getcwd")-style interposer bypasses
            // expect to find it.
            address = ElfImage::lookupNext(__builtin_return_address(0), name, {});
            if (!address) {
                address = resolveGlibcSymbol(name, {}, true);
            }
        } else if (!handle) {
            address = GlibcAdapter::instance().defaultHandle()->lookup(name, {});
        } else {
            address = reinterpret_cast<GlibcHandle*>(handle)->lookup(name, {});
        }
        if (!address) {
            copyStubError("symbol not found");
        } else {
            consumeStubError();
        }

        return address;
    }

    static void* sh_glibc_dlvsym(void* handle, const char* name, const char* version) {
        ThreadTls::current()->clearDlError();

        if (!name || !version) {
            ThreadTls::current()->setDlError("symbol name or version is null");
            return nullptr;
        }

        void* address = nullptr;

        if (handle == (void*)(uintptr_t)-1) {
            address = ElfImage::lookupNext(__builtin_return_address(0), name, version);
            if (!address) {
                address = resolveGlibcSymbol(name, version, true);
            }
        } else if (!handle) {
            address = GlibcAdapter::instance().defaultHandle()->lookup(name, version);
        } else {
            address = reinterpret_cast<GlibcHandle*>(handle)->lookup(name, version);
        }
        if (!address) {
            copyStubError("versioned symbol not found");
        } else {
            consumeStubError();
        }

        return address;
    }

    static int sh_glibc_dlclose(void* handle) {
        ThreadTls::current()->clearDlError();

        if (!handle || handle == (void*)(uintptr_t)-1) {
            ThreadTls::current()->setDlError("invalid handle");
            return -1;
        }

        // Handles are owned by the registry; a load-once runtime keeps them.
        return 0;
    }

    static int sh_glibc_dlinfo(void* handle, int request, void* information) {
        ThreadTls::current()->clearDlError();

        if (!handle || handle == (void*)(uintptr_t)-1) {
            ThreadTls::current()->setDlError("invalid handle");
            return -1;
        }
        // RTLD_DI_LINKMAP: the handle already is the link_map facade.
        if (request == 2) {
            *static_cast<void**>(information) = handle;
            return 0;
        }

        ThreadTls::current()->setDlError("unsupported dlinfo request");
        return -1;
    }

    static locale_t sh_wrap_locale(locale_t locale) {
        return GlibcAdapter::instance().wrapLocale(locale);
    }

    static locale_t sh_unwrap_locale(locale_t locale) {
        return GlibcAdapter::instance().unwrapLocale(locale);
    }

    static locale_t sh_newlocale(int mask, const char* name, locale_t base) {
        auto unwrapped = sh_unwrap_locale(base);
        auto fresh = newlocale(mask, name, unwrapped);

        // glibc absorbs the base object; a reallocation strands its wrapper.
        if (fresh && fresh != unwrapped) {
            GlibcAdapter::instance().forgetLocale(unwrapped);
        }

        return sh_wrap_locale(fresh);
    }

    static locale_t sh_duplocale(locale_t locale) {
        return sh_wrap_locale(duplocale(sh_unwrap_locale(locale)));
    }

    static void sh_freelocale(locale_t locale) {
        auto unwrapped = sh_unwrap_locale(locale);

        GlibcAdapter::instance().forgetLocale(unwrapped);
        freelocale(unwrapped);
    }

    static locale_t sh_uselocale(locale_t locale) {
        return sh_wrap_locale(uselocale(sh_unwrap_locale(locale)));
    }

    static char* sh_nl_langinfo_l(nl_item item, locale_t locale) {
        return nl_langinfo_l(item, sh_unwrap_locale(locale));
    }

    static wctype_t sh_wctype_l(const char* name, locale_t locale) {
        return wctype_l(name, sh_unwrap_locale(locale));
    }

    static int sh_iswctype_l(wint_t character, wctype_t type, locale_t locale) {
        return iswctype_l(character, type, sh_unwrap_locale(locale));
    }

    static wint_t sh_towlower_l(wint_t character, locale_t locale) {
        return towlower_l(character, sh_unwrap_locale(locale));
    }

    static wint_t sh_towupper_l(wint_t character, locale_t locale) {
        return towupper_l(character, sh_unwrap_locale(locale));
    }

    static wctrans_t sh_wctrans_l(const char* name, locale_t locale) {
        return wctrans_l(name, sh_unwrap_locale(locale));
    }

    static wint_t sh_towctrans_l(wint_t character, wctrans_t transform, locale_t locale) {
        return towctrans_l(character, transform, sh_unwrap_locale(locale));
    }

    static float sh_strtof_l(const char* text, char** end, locale_t locale) {
        return strtof_l(text, end, sh_unwrap_locale(locale));
    }

    static double sh_strtod_l(const char* text, char** end, locale_t locale) {
        return strtod_l(text, end, sh_unwrap_locale(locale));
    }

    static long double sh_strtold_l(const char* text, char** end, locale_t locale) {
        return strtold_l(text, end, sh_unwrap_locale(locale));
    }

    static int sh_strcoll_l(const char* left, const char* right, locale_t locale) {
        return strcoll_l(left, right, sh_unwrap_locale(locale));
    }

    static size_t sh_strxfrm_l(char* destination, const char* source, size_t count, locale_t locale) {
        return strxfrm_l(destination, source, count, sh_unwrap_locale(locale));
    }

    static size_t sh_strftime_l(char* destination, size_t count, const char* format, const struct tm* time, locale_t locale) {
        return strftime_l(destination, count, format, time, sh_unwrap_locale(locale));
    }

    static int sh_wcscoll_l(const wchar_t* left, const wchar_t* right, locale_t locale) {
        return wcscoll_l(left, right, sh_unwrap_locale(locale));
    }

    static size_t sh_wcsxfrm_l(wchar_t* destination, const wchar_t* source, size_t count, locale_t locale) {
        return wcsxfrm_l(destination, source, count, sh_unwrap_locale(locale));
    }

    static size_t sh_wcsftime_l(wchar_t* destination, size_t count, const wchar_t* format, const struct tm* time, locale_t locale) {
        return wcsftime_l(destination, count, format, time, sh_unwrap_locale(locale));
    }

    static char* sh_strerror_l(int error, locale_t locale) {
        return strerror_l(error, sh_unwrap_locale(locale));
    }

    static int sh_glibc_dladdr(const void* address, GlibcDlInfo* glibc_info) {
        Dl_info info;
        int result = stub_dladdr(address, &info);
        if (result && glibc_info) {
            glibc_info->filename = info.dli_fname;
            glibc_info->base = info.dli_fbase;
            glibc_info->symbol_name = info.dli_sname;
            glibc_info->symbol_address = info.dli_saddr;
        }
        return result;
    }

    static const GlibcSymbol sh_glibc_symbols[] = {
        SH_FUNCTION("bcmp", "GLIBC_2.2.5", sh_bcmp),
        SH_FUNCTION("__getdelim", "GLIBC_2.2.5", getdelim),
        SH_FUNCTION("statfs", "GLIBC_2.2.5", statfs),
        SH_FUNCTION("fstatfs", "GLIBC_2.2.5", fstatfs),
        SH_FUNCTION("sigaction", "GLIBC_2.2.5", sigaction),
        SH_FUNCTION("nl_langinfo", "GLIBC_2.2.5", nl_langinfo),
        SH_FUNCTION("wctob", "GLIBC_2.2.5", wctob),
        SH_FUNCTION("btowc", "GLIBC_2.2.5", btowc),
        SH_FUNCTION("getauxval", "GLIBC_2.16", getauxval),
        // aarch64 libgcc probes the LSE hwcap through the internal alias.
        SH_FUNCTION("__getauxval", "GLIBC_2.16", getauxval),
        SH_FUNCTION("__wcrtomb_chk", "GLIBC_2.4", sh_wcrtomb_chk),
        SH_FUNCTION("__ctype_b_loc", "GLIBC_2.3", sh_ctype_b_loc),
        SH_FUNCTION("__ctype_toupper_loc", "GLIBC_2.3", sh_ctype_toupper_loc),
        SH_FUNCTION("__ctype_get_mb_cur_max", "GLIBC_2.2.5", sh_ctype_get_mb_cur_max),
        SH_FUNCTION("ftello", "GLIBC_2.2.5", ftello),
        SH_FUNCTION("lseek", "GLIBC_2.2.5", lseek),
        SH_FUNCTION("__assert_fail", "GLIBC_2.2.5", sh_assert_fail),
        SH_FUNCTION("endpwent", "GLIBC_2.2.5", endpwent),
        SH_FUNCTION("fdopen", "GLIBC_2.2.5", fdopen),
        SH_FUNCTION("fseeko", "GLIBC_2.2.5", fseeko),
        SH_FUNCTION("qsort_r", "GLIBC_2.8", qsort_r),
        SH_FUNCTION("__strtof_l", "GLIBC_2.2.5", sh_strtof_l),
        SH_FUNCTION("__strtod_l", "GLIBC_2.2.5", sh_strtod_l),
        SH_FUNCTION("__strtold_l", "GLIBC_2.2.5", sh_strtold_l),
        SH_FUNCTION("__strcoll_l", "GLIBC_2.2.5", sh_strcoll_l),
        SH_FUNCTION("__strftime_l", "GLIBC_2.3", sh_strftime_l),
        SH_FUNCTION("__strxfrm_l", "GLIBC_2.2.5", sh_strxfrm_l),
        SH_FUNCTION("__wcsxfrm_l", "GLIBC_2.2.5", sh_wcsxfrm_l),
        SH_FUNCTION("__wcscoll_l", "GLIBC_2.2.5", sh_wcscoll_l),
        SH_FUNCTION("__wcsftime_l", "GLIBC_2.3", sh_wcsftime_l),
        SH_FUNCTION("strtof_l", "GLIBC_2.3", sh_strtof_l),
        SH_FUNCTION("strtod_l", "GLIBC_2.3", sh_strtod_l),
        SH_FUNCTION("strtold_l", "GLIBC_2.3", sh_strtold_l),
        SH_FUNCTION("strcoll_l", "GLIBC_2.3", sh_strcoll_l),
        SH_FUNCTION("strftime_l", "GLIBC_2.3", sh_strftime_l),
        SH_FUNCTION("strxfrm_l", "GLIBC_2.3", sh_strxfrm_l),
        SH_FUNCTION("wcsxfrm_l", "GLIBC_2.3", sh_wcsxfrm_l),
        SH_FUNCTION("wcscoll_l", "GLIBC_2.3", sh_wcscoll_l),
        SH_FUNCTION("wcsftime_l", "GLIBC_2.3", sh_wcsftime_l),
        SH_FUNCTION("strerror_l", "GLIBC_2.6", sh_strerror_l),
        SH_FUNCTION("__strerror_l", "GLIBC_2.6", sh_strerror_l),
        SH_FUNCTION("tzset", "GLIBC_2.2.5", sh_tzset),
        SH_FUNCTION("localtime_r", "GLIBC_2.2.5", localtime_r),
        SH_FUNCTION("gmtime_r", "GLIBC_2.2.5", gmtime_r),
        SH_FUNCTION("__isoc99_sscanf", "GLIBC_2.7", sscanf),
        SH_FUNCTION("mprotect", "GLIBC_2.2.5", mprotect),
        SH_FUNCTION("_Exit", "GLIBC_2.2.5", _Exit),
        SH_FUNCTION("__sched_cpucount", "GLIBC_2.6", sh_sched_cpucount),
        SH_FUNCTION("__xpg_basename", "GLIBC_2.2.5", sh_xpg_basename),
        SH_FUNCTION("rawmemchr", "GLIBC_2.2.5", sh_rawmemchr),
        SH_FUNCTION("mremap", "GLIBC_2.2.5", mremap),
        SH_FUNCTION("memrchr", "GLIBC_2.2.5", sh_memrchr),
        SH_FUNCTION("__isoc99_fscanf", "GLIBC_2.7", fscanf),
        SH_FUNCTION("reallocarray", "GLIBC_2.26", reallocarray),
        SH_FUNCTION("strchrnul", "GLIBC_2.2.5", sh_strchrnul),
        SH_FUNCTION("stpcpy", "GLIBC_2.2.5", stpcpy),
        SH_FUNCTION("__register_atfork", "GLIBC_2.3.2", sh_register_atfork),
        SH_FUNCTION("malloc_usable_size", "GLIBC_2.2.5", malloc_usable_size),
        SH_FUNCTION("__fsetlocking", "GLIBC_2.2.5", __fsetlocking),
        SH_FUNCTION("statx", "GLIBC_2.28", statx),
        SH_FUNCTION("__syslog_chk", "GLIBC_2.4", sh_syslog_chk),
        SH_FUNCTION("clock_nanosleep", "GLIBC_2.17", clock_nanosleep),
        SH_FUNCTION("dl_iterate_phdr", "GLIBC_2.2.5", sh_dl_iterate_phdr),
        SH_FUNCTION("_dl_find_object", "GLIBC_2.35", _dl_find_object),
        // _Unwind_Context is private to the unwinder that created it, so loaded C++ runtimes must use the host unwinder.
        SH_FUNCTION("_Unwind_DeleteException", "GCC_3.0", _Unwind_DeleteException),
        SH_FUNCTION("_Unwind_GetDataRelBase", "GCC_3.0", _Unwind_GetDataRelBase),
        SH_FUNCTION("_Unwind_GetIPInfo", "GCC_4.2.0", _Unwind_GetIPInfo),
        SH_FUNCTION("_Unwind_GetLanguageSpecificData", "GCC_3.0", _Unwind_GetLanguageSpecificData),
        SH_FUNCTION("_Unwind_GetRegionStart", "GCC_3.0", _Unwind_GetRegionStart),
        SH_FUNCTION("_Unwind_GetTextRelBase", "GCC_3.0", _Unwind_GetTextRelBase),
        SH_FUNCTION("_Unwind_RaiseException", "GCC_3.0", _Unwind_RaiseException),
        SH_FUNCTION("_Unwind_Resume", "GCC_3.0", _Unwind_Resume),
        SH_FUNCTION("_Unwind_Resume_or_Rethrow", "GCC_3.3", _Unwind_Resume_or_Rethrow),
        SH_FUNCTION("_Unwind_SetGR", "GCC_3.0", _Unwind_SetGR),
        SH_FUNCTION("_Unwind_SetIP", "GCC_3.0", _Unwind_SetIP),
        SH_FUNCTION("_Unwind_GetCFA", "GCC_3.3", _Unwind_GetCFA),
        SH_FUNCTION("_Unwind_GetIP", "GCC_3.0", _Unwind_GetIP),
        SH_FUNCTION("_Unwind_GetGR", "GCC_3.0", _Unwind_GetGR),
        SH_FUNCTION("_Unwind_ForcedUnwind", "GCC_3.0", _Unwind_ForcedUnwind),
        SH_FUNCTION("_Unwind_Backtrace", "GCC_3.3", _Unwind_Backtrace),
        SH_FUNCTION("_Unwind_FindEnclosingFunction", "GCC_3.3", _Unwind_FindEnclosingFunction),
        SH_FUNCTION("_Unwind_Find_FDE", "GCC_3.0", _Unwind_Find_FDE),
        // Unwind info registered for generated code must land in the
        // unwinder that walks it.
        SH_FUNCTION("__register_frame", "GCC_3.0", sh_register_frame),
        SH_FUNCTION("__deregister_frame", "GCC_3.0", sh_deregister_frame),
#if defined(__aarch64__)
        // AArch64 libgcc exports these two entry points as GLIBC_2.0.
        // They must still register with the host unwinder used above.
        SH_FUNCTION("__register_frame", "GLIBC_2.0", sh_register_frame),
        SH_FUNCTION("__deregister_frame", "GLIBC_2.0", sh_deregister_frame),
#endif
        SH_FUNCTION("_setjmp", "GLIBC_2.2.5", _setjmp),
        SH_FUNCTION("__longjmp_chk", "GLIBC_2.11", _longjmp),
        SH_OBJECT("__timezone", "GLIBC_2.2.5", timezone),
        SH_OBJECT("tzname", "GLIBC_2.2.5", tzname),
        SH_OBJECT("environ", "GLIBC_2.2.5", environ),
        SH_OBJECT("program_invocation_name", "GLIBC_2.2.5", program_invocation_name),
        SH_OBJECT("program_invocation_short_name", "GLIBC_2.2.5", program_invocation_short_name),
        SH_FUNCTION("__newlocale", "GLIBC_2.2.5", sh_newlocale),
        SH_FUNCTION("__duplocale", "GLIBC_2.2.5", sh_duplocale),
        SH_FUNCTION("__freelocale", "GLIBC_2.2.5", sh_freelocale),
        SH_FUNCTION("__uselocale", "GLIBC_2.3", sh_uselocale),
        SH_FUNCTION("__nl_langinfo_l", "GLIBC_2.2.5", sh_nl_langinfo_l),
        SH_FUNCTION("newlocale", "GLIBC_2.3", sh_newlocale),
        SH_FUNCTION("duplocale", "GLIBC_2.3", sh_duplocale),
        SH_FUNCTION("freelocale", "GLIBC_2.3", sh_freelocale),
        SH_FUNCTION("uselocale", "GLIBC_2.3", sh_uselocale),
        SH_FUNCTION("nl_langinfo_l", "GLIBC_2.3", sh_nl_langinfo_l),
        SH_FUNCTION("__wctype_l", "GLIBC_2.2.5", sh_wctype_l),
        SH_FUNCTION("__iswctype_l", "GLIBC_2.2.5", sh_iswctype_l),
        SH_FUNCTION("__towlower_l", "GLIBC_2.2.5", sh_towlower_l),
        SH_FUNCTION("__towupper_l", "GLIBC_2.2.5", sh_towupper_l),
        SH_FUNCTION("__wctrans_l", "GLIBC_2.2.5", sh_wctrans_l),
        SH_FUNCTION("__towctrans_l", "GLIBC_2.2.5", sh_towctrans_l),
        SH_FUNCTION("wctype_l", "GLIBC_2.3", sh_wctype_l),
        SH_FUNCTION("iswctype_l", "GLIBC_2.3", sh_iswctype_l),
        SH_FUNCTION("towlower_l", "GLIBC_2.3", sh_towlower_l),
        SH_FUNCTION("towupper_l", "GLIBC_2.3", sh_towupper_l),
        SH_FUNCTION("wctrans_l", "GLIBC_2.3", sh_wctrans_l),
        SH_FUNCTION("towctrans_l", "GLIBC_2.3", sh_towctrans_l),
        SH_FUNCTION("__strcat_chk", "GLIBC_2.3.4", sh_strcat_chk),
        SH_FUNCTION("getenv", "GLIBC_2.2.5", sh_getenv),
        SH_FUNCTION("setenv", "GLIBC_2.2.5", sh_setenv),
        SH_FUNCTION("unsetenv", "GLIBC_2.2.5", sh_unsetenv),
        SH_FUNCTION("putenv", "GLIBC_2.2.5", sh_putenv),
        SH_FUNCTION("clearenv", "GLIBC_2.2.5", sh_clearenv),
        SH_FUNCTION("execv", "GLIBC_2.2.5", sh_execv),
        SH_FUNCTION("execvp", "GLIBC_2.2.5", sh_execvp),
        SH_FUNCTION("execvpe", "GLIBC_2.11", sh_execvpe),
        SH_FUNCTION("execl", "GLIBC_2.2.5", sh_execl),
        SH_FUNCTION("execlp", "GLIBC_2.2.5", sh_execlp),
        SH_FUNCTION("system", "GLIBC_2.2.5", sh_system),
        SH_FUNCTION("popen", "GLIBC_2.2.5", sh_popen),
        SH_FUNCTION("__isoc23_strtoul", "GLIBC_2.38", sh_isoc23_strtoul),
        SH_FUNCTION("__snprintf_chk", "GLIBC_2.3.4", sh_snprintf_chk),
        SH_FUNCTION("dlerror", "GLIBC_2.34", stub_dlerror),
        SH_FUNCTION("free", "GLIBC_2.2.5", free),
        SH_FUNCTION("free_sized", "GLIBC_2.43", sh_free_sized),
        SH_FUNCTION("free_aligned_sized", "GLIBC_2.43", sh_free_aligned_sized),
        SH_FUNCTION("__fdelt_chk", "GLIBC_2.15", sh_fdelt_chk),
        SH_FUNCTION("__fgets_chk", "GLIBC_2.4", sh_fgets_chk),
        SH_FUNCTION("__getcwd_chk", "GLIBC_2.4", sh_getcwd_chk),
        SH_FUNCTION("__getgroups_chk", "GLIBC_2.4", sh_getgroups_chk),
        SH_FUNCTION("__inet_pton_chk", "GLIBC_2.42", sh_inet_pton_chk),
        SH_FUNCTION("__mempcpy_chk", "GLIBC_2.3.4", sh_mempcpy_chk),
        SH_FUNCTION("__open_2", "GLIBC_2.7", sh_open64_2),
        SH_FUNCTION("__poll_chk", "GLIBC_2.16", sh_poll_chk),
        SH_FUNCTION("__stpcpy_chk", "GLIBC_2.3.4", sh_stpcpy_chk),
        SH_FUNCTION("__vsyslog_chk", "GLIBC_2.4", sh_vsyslog_chk),
        SH_FUNCTION("__mbrlen", "GLIBC_2.2.5", mbrlen),
        SH_FUNCTION("__sysconf", "GLIBC_2.2.5", sysconf),
        SH_FUNCTION("__isoc23_strtoimax", "GLIBC_2.38", sh_isoc23_strtoimax),
        SH_FUNCTION("__isoc23_strtoumax", "GLIBC_2.38", sh_isoc23_strtoumax),
        SH_FUNCTION("__isoc23_strtoll_l", "GLIBC_2.38", sh_isoc23_strtoll_l),
        SH_FUNCTION("__isoc23_strtoull_l", "GLIBC_2.38", sh_isoc23_strtoull_l),
        SH_FUNCTION("__isoc23_vfscanf", "GLIBC_2.38", sh_isoc23_vfscanf),
        SH_FUNCTION("close_range", "GLIBC_2.34", sh_close_range),
        SH_FUNCTION("closefrom", "GLIBC_2.34", sh_closefrom),
        SH_FUNCTION("open_tree", "GLIBC_2.36", sh_open_tree),
        SH_FUNCTION("move_mount", "GLIBC_2.36", sh_move_mount),
        SH_FUNCTION("fsopen", "GLIBC_2.36", sh_fsopen),
        SH_FUNCTION("fsconfig", "GLIBC_2.36", sh_fsconfig),
        SH_FUNCTION("fsmount", "GLIBC_2.36", sh_fsmount),
        SH_FUNCTION("fspick", "GLIBC_2.36", sh_fspick),
        SH_FUNCTION("mount_setattr", "GLIBC_2.36", sh_mount_setattr),
        SH_FUNCTION("pidfd_open", "GLIBC_2.36", sh_pidfd_open),
        SH_FUNCTION("gnu_get_libc_version", "GLIBC_2.2.5", sh_gnu_get_libc_version),
        SH_FUNCTION("getcontext", "GLIBC_2.2.5", soloGetcontext),
        SH_FUNCTION("setcontext", "GLIBC_2.2.5", soloSetcontext),
        SH_FUNCTION("swapcontext", "GLIBC_2.2.5", soloSwapcontext),
        SH_FUNCTION("makecontext", "GLIBC_2.2.5", sh_makecontext),
        SH_FUNCTION("backtrace", "GLIBC_2.2.5", sh_backtrace),
        SH_FUNCTION("backtrace_symbols", "GLIBC_2.2.5", sh_backtrace_symbols),
        SH_FUNCTION("backtrace_symbols_fd", "GLIBC_2.2.5", sh_backtrace_symbols_fd),
        SH_FUNCTION("__dprintf_chk", "GLIBC_2.8", sh_dprintf_chk),
        SH_FUNCTION("__vdprintf_chk", "GLIBC_2.8", sh_vdprintf_chk),
        SH_FUNCTION("__vprintf_chk", "GLIBC_2.3.4", sh_vprintf_chk),
        SH_FUNCTION("__swprintf_chk", "GLIBC_2.4", sh_swprintf_chk),
        SH_FUNCTION("__vswprintf_chk", "GLIBC_2.4", sh_vswprintf_chk),
        SH_FUNCTION("__wctomb_chk", "GLIBC_2.4", sh_wctomb_chk),
        SH_FUNCTION("__readlink_chk", "GLIBC_2.4", sh_readlink_chk),
        SH_FUNCTION("__recv_chk", "GLIBC_2.4", sh_recv_chk),
        SH_FUNCTION("__recvfrom_chk", "GLIBC_2.4", sh_recvfrom_chk),
        SH_FUNCTION("__gethostname_chk", "GLIBC_2.4", sh_gethostname_chk),
        SH_FUNCTION("__inet_ntop_chk", "GLIBC_2.42", sh_inet_ntop_chk),
        SH_FUNCTION("sendfile64", "GLIBC_2.3", sh_sendfile64),
        SH_FUNCTION("renameat2", "GLIBC_2.28", sh_renameat2),
        SH_FUNCTION("prlimit64", "GLIBC_2.13", sh_prlimit64),
        SH_FUNCTION("truncate64", "GLIBC_2.2.5", sh_truncate64),
        SH_FUNCTION("tmpfile64", "GLIBC_2.2.5", sh_tmpfile64),
        SH_FUNCTION("pwritev64", "GLIBC_2.10", sh_pwritev64),
        SH_FUNCTION("readdir64_r", "GLIBC_2.2.5", sh_readdir64_r),
        SH_FUNCTION("getdents64", "GLIBC_2.30", sh_getdents64),
        SH_FUNCTION("canonicalize_file_name", "GLIBC_2.2.5", sh_canonicalize_file_name),
        SH_FUNCTION("pidfd_getpid", "GLIBC_2.39", sh_pidfd_getpid),
        SH_FUNCTION("pidfd_spawnp", "GLIBC_2.39", sh_pidfd_spawnp),
        SH_FUNCTION("pkey_alloc", "GLIBC_2.27", sh_pkey_alloc),
        SH_FUNCTION("pkey_free", "GLIBC_2.27", sh_pkey_free),
        SH_FUNCTION("pkey_mprotect", "GLIBC_2.27", sh_pkey_mprotect),
        SH_FUNCTION("pkey_set", "GLIBC_2.27", sh_pkey_set),
        SH_FUNCTION("pkey_get", "GLIBC_2.27", sh_pkey_get),
        SH_FUNCTION("glob64", "GLIBC_2.27", sh_glob64),
        // The pre-2.27 glob64 differs only in GLOB_ALTDIRFUNC's gl_lstat,
        // which musl's glob does not implement either.
        SH_FUNCTION("glob64", "GLIBC_2.2.5", sh_glob64),
        SH_FUNCTION("globfree64", "GLIBC_2.2.5", sh_globfree64),
        SH_FUNCTION("glob_pattern_p", "GLIBC_2.2.5", sh_glob_pattern_p),
        SH_FUNCTION("isnanf", "GLIBC_2.2.5", sh_isnanf),
        SH_FUNCTION("isinff", "GLIBC_2.2.5", sh_isinff),
        SH_FUNCTION("gamma", "GLIBC_2.2.5", sh_gamma),
        SH_FUNCTION("strtof128", "GLIBC_2.26", sh_strtof128),
        SH_FUNCTION("strfromf128", "GLIBC_2.26", sh_strfromf128),
        SH_FUNCTION("logf128", "GLIBC_2.26", sh_logf128),
        SH_FUNCTION("initstate_r", "GLIBC_2.2.5", sh_initstate_r),
        SH_FUNCTION("random_r", "GLIBC_2.2.5", sh_random_r),
        SH_FUNCTION("srandom_r", "GLIBC_2.2.5", sh_srandom_r),
        SH_FUNCTION("getprotobyname_r", "GLIBC_2.2.5", sh_getprotobyname_r),
        SH_FUNCTION("getprotobynumber_r", "GLIBC_2.2.5", sh_getprotobynumber_r),
        SH_FUNCTION("getprotoent_r", "GLIBC_2.2.5", sh_getprotoent_r),
        SH_FUNCTION("getservent_r", "GLIBC_2.2.5", sh_getservent_r),
        SH_FUNCTION("getnetent_r", "GLIBC_2.2.5", sh_getnetent_r),
        SH_FUNCTION("getnetbyname_r", "GLIBC_2.2.5", sh_getnetbyname_r),
        SH_FUNCTION("getnetbyaddr_r", "GLIBC_2.2.5", sh_getnetbyaddr_r),
        SH_FUNCTION("gethostent_r", "GLIBC_2.2.5", sh_gethostent_r),
        SH_FUNCTION("getpwent_r", "GLIBC_2.2.5", sh_getpwent_r),
        SH_FUNCTION("getgrent_r", "GLIBC_2.2.5", sh_getgrent_r),
        // Binaries linked before glibc 2.34 import the libpthread versions
        // of these; the ABI did not change when they moved into libc.
        // pthread_attr_setaffinity_np@GLIBC_2.3.3 is the one exception: it
        // predates the cpusetsize argument and stays unadapted.
        SH_FUNCTION("sem_clockwait", "GLIBC_2.34", sh_sem_clockwait),
        SH_FUNCTION("sem_clockwait", "GLIBC_2.30", sh_sem_clockwait),
        SH_FUNCTION("__isoc23_wcstoll", "GLIBC_2.38", sh_isoc23_wcstoll),
        SH_FUNCTION("__isoc23_wcstoull", "GLIBC_2.38", sh_isoc23_wcstoull),
        SH_FUNCTION("wcslcpy", "GLIBC_2.38", sh_wcslcpy),
        SH_FUNCTION("wcslcat", "GLIBC_2.38", sh_wcslcat),
        SH_FUNCTION("pthread_cond_clockwait", "GLIBC_2.34", sh_pthread_cond_clockwait),
        SH_FUNCTION("pthread_cond_clockwait", "GLIBC_2.30", sh_pthread_cond_clockwait),
        SH_FUNCTION("pthread_mutex_clocklock", "GLIBC_2.34", sh_pthread_mutex_clocklock),
        SH_FUNCTION("pthread_mutex_clocklock", "GLIBC_2.30", sh_pthread_mutex_clocklock),
        SH_FUNCTION("pthread_clockjoin_np", "GLIBC_2.34", sh_pthread_clockjoin_np),
        SH_FUNCTION("pthread_clockjoin_np", "GLIBC_2.31", sh_pthread_clockjoin_np),
        SH_FUNCTION("pthread_rwlockattr_setkind_np", "GLIBC_2.34", sh_pthread_rwlockattr_setkind_np),
        SH_FUNCTION("pthread_rwlockattr_setkind_np", "GLIBC_2.2.5", sh_pthread_rwlockattr_setkind_np),
        SH_FUNCTION("pthread_attr_setaffinity_np", "GLIBC_2.32", sh_pthread_attr_setaffinity_np),
        SH_FUNCTION("pthread_attr_setaffinity_np", "GLIBC_2.3.4", sh_pthread_attr_setaffinity_np),
        SH_FUNCTION("__pthread_register_cancel", "GLIBC_2.34", sh_pthread_register_cancel),
        SH_FUNCTION("__pthread_register_cancel", "GLIBC_2.3.3", sh_pthread_register_cancel),
        SH_FUNCTION("__pthread_unregister_cancel", "GLIBC_2.34", sh_pthread_unregister_cancel),
        SH_FUNCTION("__pthread_unregister_cancel", "GLIBC_2.3.3", sh_pthread_unregister_cancel),
        SH_FUNCTION("__pthread_unwind_next", "GLIBC_2.34", sh_pthread_unwind_next),
        SH_FUNCTION("__pthread_unwind_next", "GLIBC_2.3.3", sh_pthread_unwind_next),
        SH_FUNCTION("error", "GLIBC_2.2.5", sh_error),
        SH_FUNCTION("argz_append", "GLIBC_2.2.5", sh_argz_append),
        SH_FUNCTION("argz_create_sep", "GLIBC_2.2.5", sh_argz_create_sep),
        SH_FUNCTION("argz_insert", "GLIBC_2.2.5", sh_argz_insert),
        SH_FUNCTION("argz_stringify", "GLIBC_2.2.5", sh_argz_stringify),
        SH_FUNCTION("argp_failure", "GLIBC_2.2.5", sh_argp_failure),
        SH_FUNCTION("argp_error", "GLIBC_2.2.5", sh_argp_error),
        SH_FUNCTION("_obstack_begin", "GLIBC_2.2.5", sh_obstack_begin),
        SH_FUNCTION("_obstack_newchunk", "GLIBC_2.2.5", sh_obstack_newchunk),
        SH_FUNCTION("obstack_vprintf", "GLIBC_2.2.5", sh_obstack_vprintf),
        SH_FUNCTION("__obstack_vprintf_chk", "GLIBC_2.8", sh_obstack_vprintf_chk),
        SH_FUNCTION("__obstack_printf_chk", "GLIBC_2.8", sh_obstack_printf_chk),
        SH_FUNCTION("malloc_info", "GLIBC_2.10", sh_malloc_info),
        SH_FUNCTION("strerrordesc_np", "GLIBC_2.32", sh_strerrordesc_np),
        SH_FUNCTION("innetgr", "GLIBC_2.2.5", sh_innetgr),
        SH_FUNCTION("getutmpx", "GLIBC_2.2.5", sh_getutmpx),
        SH_FUNCTION("getutmp", "GLIBC_2.2.5", sh_getutmp),
        SH_FUNCTION("gnu_dev_major", "GLIBC_2.3.3", sh_gnu_dev_major),
        SH_FUNCTION("gnu_dev_minor", "GLIBC_2.3.3", sh_gnu_dev_minor),
        SH_FUNCTION("arc4random_uniform", "GLIBC_2.36", sh_arc4random_uniform),
        SH_FUNCTION("fgetsgent", "GLIBC_2.10", sh_fgetsgent),
        SH_FUNCTION("putsgent", "GLIBC_2.10", sh_putsgent),
        SH_FUNCTION("re_compile_pattern", "GLIBC_2.2.5", sh_re_compile_pattern),
        SH_FUNCTION("re_match", "GLIBC_2.2.5", sh_re_match),
        SH_FUNCTION("re_search", "GLIBC_2.2.5", sh_re_search),
        SH_FUNCTION("re_set_syntax", "GLIBC_2.2.5", sh_re_set_syntax),
        SH_FUNCTION("re_compile_fastmap", "GLIBC_2.2.5", sh_re_compile_fastmap),
        SH_OBJECT("re_syntax_options", "GLIBC_2.2.5", sh_re_syntax_options),
        SH_FUNCTION("_obstack_begin_1", "GLIBC_2.2.5", sh_obstack_begin_1),
        SH_FUNCTION("_obstack_free", "GLIBC_2.2.5", sh_obstack_free),
        SH_FUNCTION("obstack_free", "GLIBC_2.2.5", sh_obstack_free),
        SH_FUNCTION("_obstack_memory_used", "GLIBC_2.2.5", sh_obstack_memory_used),
        SH_FUNCTION("error_at_line", "GLIBC_2.2.5", sh_error_at_line),
        // The -ffinite-math-only ABI: the plain functions under the names
        // glibc gives callers built with __FINITE_MATH_ONLY__.
        SH_FUNCTION("__acos_finite", "GLIBC_2.15", static_cast<double (*)(double)>(acos)),
        SH_FUNCTION("__acosf_finite", "GLIBC_2.15", static_cast<float (*)(float)>(acosf)),
        SH_FUNCTION("__acosl_finite", "GLIBC_2.15", static_cast<long double (*)(long double)>(acosl)),
        SH_FUNCTION("__acosh_finite", "GLIBC_2.15", static_cast<double (*)(double)>(acosh)),
        SH_FUNCTION("__acoshf_finite", "GLIBC_2.15", static_cast<float (*)(float)>(acoshf)),
        SH_FUNCTION("__acoshl_finite", "GLIBC_2.15", static_cast<long double (*)(long double)>(acoshl)),
        SH_FUNCTION("__asin_finite", "GLIBC_2.15", static_cast<double (*)(double)>(asin)),
        SH_FUNCTION("__asinf_finite", "GLIBC_2.15", static_cast<float (*)(float)>(asinf)),
        SH_FUNCTION("__asinl_finite", "GLIBC_2.15", static_cast<long double (*)(long double)>(asinl)),
        SH_FUNCTION("__atanh_finite", "GLIBC_2.15", static_cast<double (*)(double)>(atanh)),
        SH_FUNCTION("__atanhf_finite", "GLIBC_2.15", static_cast<float (*)(float)>(atanhf)),
        SH_FUNCTION("__atanhl_finite", "GLIBC_2.15", static_cast<long double (*)(long double)>(atanhl)),
        SH_FUNCTION("__cosh_finite", "GLIBC_2.15", static_cast<double (*)(double)>(cosh)),
        SH_FUNCTION("__coshf_finite", "GLIBC_2.15", static_cast<float (*)(float)>(coshf)),
        SH_FUNCTION("__coshl_finite", "GLIBC_2.15", static_cast<long double (*)(long double)>(coshl)),
        SH_FUNCTION("__exp_finite", "GLIBC_2.15", static_cast<double (*)(double)>(exp)),
        SH_FUNCTION("__expf_finite", "GLIBC_2.15", static_cast<float (*)(float)>(expf)),
        SH_FUNCTION("__expl_finite", "GLIBC_2.15", static_cast<long double (*)(long double)>(expl)),
        SH_FUNCTION("__exp2_finite", "GLIBC_2.15", static_cast<double (*)(double)>(exp2)),
        SH_FUNCTION("__exp2f_finite", "GLIBC_2.15", static_cast<float (*)(float)>(exp2f)),
        SH_FUNCTION("__exp2l_finite", "GLIBC_2.15", static_cast<long double (*)(long double)>(exp2l)),
        SH_FUNCTION("__exp10_finite", "GLIBC_2.15", static_cast<double (*)(double)>(exp10)),
        SH_FUNCTION("__exp10f_finite", "GLIBC_2.15", static_cast<float (*)(float)>(exp10f)),
        SH_FUNCTION("__exp10l_finite", "GLIBC_2.15", static_cast<long double (*)(long double)>(exp10l)),
        SH_FUNCTION("__log_finite", "GLIBC_2.15", static_cast<double (*)(double)>(log)),
        SH_FUNCTION("__logf_finite", "GLIBC_2.15", static_cast<float (*)(float)>(logf)),
        SH_FUNCTION("__logl_finite", "GLIBC_2.15", static_cast<long double (*)(long double)>(logl)),
        SH_FUNCTION("__log10_finite", "GLIBC_2.15", static_cast<double (*)(double)>(log10)),
        SH_FUNCTION("__log10f_finite", "GLIBC_2.15", static_cast<float (*)(float)>(log10f)),
        SH_FUNCTION("__log10l_finite", "GLIBC_2.15", static_cast<long double (*)(long double)>(log10l)),
        SH_FUNCTION("__log2_finite", "GLIBC_2.15", static_cast<double (*)(double)>(log2)),
        SH_FUNCTION("__log2f_finite", "GLIBC_2.15", static_cast<float (*)(float)>(log2f)),
        SH_FUNCTION("__log2l_finite", "GLIBC_2.15", static_cast<long double (*)(long double)>(log2l)),
        SH_FUNCTION("__sinh_finite", "GLIBC_2.15", static_cast<double (*)(double)>(sinh)),
        SH_FUNCTION("__sinhf_finite", "GLIBC_2.15", static_cast<float (*)(float)>(sinhf)),
        SH_FUNCTION("__sinhl_finite", "GLIBC_2.15", static_cast<long double (*)(long double)>(sinhl)),
        SH_FUNCTION("__sqrt_finite", "GLIBC_2.15", static_cast<double (*)(double)>(sqrt)),
        SH_FUNCTION("__sqrtf_finite", "GLIBC_2.15", static_cast<float (*)(float)>(sqrtf)),
        SH_FUNCTION("__sqrtl_finite", "GLIBC_2.15", static_cast<long double (*)(long double)>(sqrtl)),
        SH_FUNCTION("__atan2_finite", "GLIBC_2.15", static_cast<double (*)(double, double)>(atan2)),
        SH_FUNCTION("__atan2f_finite", "GLIBC_2.15", static_cast<float (*)(float, float)>(atan2f)),
        SH_FUNCTION("__atan2l_finite", "GLIBC_2.15", static_cast<long double (*)(long double, long double)>(atan2l)),
        SH_FUNCTION("__fmod_finite", "GLIBC_2.15", static_cast<double (*)(double, double)>(fmod)),
        SH_FUNCTION("__fmodf_finite", "GLIBC_2.15", static_cast<float (*)(float, float)>(fmodf)),
        SH_FUNCTION("__fmodl_finite", "GLIBC_2.15", static_cast<long double (*)(long double, long double)>(fmodl)),
        SH_FUNCTION("__hypot_finite", "GLIBC_2.15", static_cast<double (*)(double, double)>(hypot)),
        SH_FUNCTION("__hypotf_finite", "GLIBC_2.15", static_cast<float (*)(float, float)>(hypotf)),
        SH_FUNCTION("__hypotl_finite", "GLIBC_2.15", static_cast<long double (*)(long double, long double)>(hypotl)),
        SH_FUNCTION("__pow_finite", "GLIBC_2.15", static_cast<double (*)(double, double)>(pow)),
        SH_FUNCTION("__powf_finite", "GLIBC_2.15", static_cast<float (*)(float, float)>(powf)),
        SH_FUNCTION("__powl_finite", "GLIBC_2.15", static_cast<long double (*)(long double, long double)>(powl)),
        SH_FUNCTION("__remainder_finite", "GLIBC_2.15", static_cast<double (*)(double, double)>(remainder)),
        SH_FUNCTION("__remainderf_finite", "GLIBC_2.15", static_cast<float (*)(float, float)>(remainderf)),
        SH_FUNCTION("__remainderl_finite", "GLIBC_2.15", static_cast<long double (*)(long double, long double)>(remainderl)),
        SH_FUNCTION("__scalb_finite", "GLIBC_2.15", static_cast<double (*)(double, double)>(scalb)),
        SH_FUNCTION("__scalbf_finite", "GLIBC_2.15", static_cast<float (*)(float, float)>(scalbf)),
        SH_FUNCTION("__scalbl_finite", "GLIBC_2.15", sh_scalbl),
        SH_FUNCTION("scalbl", "GLIBC_2.2.5", sh_scalbl),
        SH_FUNCTION("__j0_finite", "GLIBC_2.15", static_cast<double (*)(double)>(j0)),
        SH_FUNCTION("__j0f_finite", "GLIBC_2.15", static_cast<float (*)(float)>(j0f)),
        SH_FUNCTION("__j0l_finite", "GLIBC_2.15", sh_j0l),
        SH_FUNCTION("j0l", "GLIBC_2.2.5", sh_j0l),
        SH_FUNCTION("__j1_finite", "GLIBC_2.15", static_cast<double (*)(double)>(j1)),
        SH_FUNCTION("__j1f_finite", "GLIBC_2.15", static_cast<float (*)(float)>(j1f)),
        SH_FUNCTION("__j1l_finite", "GLIBC_2.15", sh_j1l),
        SH_FUNCTION("j1l", "GLIBC_2.2.5", sh_j1l),
        SH_FUNCTION("__y0_finite", "GLIBC_2.15", static_cast<double (*)(double)>(y0)),
        SH_FUNCTION("__y0f_finite", "GLIBC_2.15", static_cast<float (*)(float)>(y0f)),
        SH_FUNCTION("__y0l_finite", "GLIBC_2.15", sh_y0l),
        SH_FUNCTION("y0l", "GLIBC_2.2.5", sh_y0l),
        SH_FUNCTION("__y1_finite", "GLIBC_2.15", static_cast<double (*)(double)>(y1)),
        SH_FUNCTION("__y1f_finite", "GLIBC_2.15", static_cast<float (*)(float)>(y1f)),
        SH_FUNCTION("__y1l_finite", "GLIBC_2.15", sh_y1l),
        SH_FUNCTION("y1l", "GLIBC_2.2.5", sh_y1l),
        SH_FUNCTION("__jn_finite", "GLIBC_2.15", static_cast<double (*)(int, double)>(jn)),
        SH_FUNCTION("__jnf_finite", "GLIBC_2.15", static_cast<float (*)(int, float)>(jnf)),
        SH_FUNCTION("__jnl_finite", "GLIBC_2.15", sh_jnl),
        SH_FUNCTION("jnl", "GLIBC_2.2.5", sh_jnl),
        SH_FUNCTION("__yn_finite", "GLIBC_2.15", static_cast<double (*)(int, double)>(yn)),
        SH_FUNCTION("__ynf_finite", "GLIBC_2.15", static_cast<float (*)(int, float)>(ynf)),
        SH_FUNCTION("__ynl_finite", "GLIBC_2.15", sh_ynl),
        SH_FUNCTION("ynl", "GLIBC_2.2.5", sh_ynl),
        SH_FUNCTION("__lgamma_r_finite", "GLIBC_2.15", static_cast<double (*)(double, int*)>(lgamma_r)),
        SH_FUNCTION("__gamma_r_finite", "GLIBC_2.15", static_cast<double (*)(double, int*)>(lgamma_r)),
        SH_FUNCTION("__lgammaf_r_finite", "GLIBC_2.15", static_cast<float (*)(float, int*)>(lgammaf_r)),
        SH_FUNCTION("__gammaf_r_finite", "GLIBC_2.15", static_cast<float (*)(float, int*)>(lgammaf_r)),
        SH_FUNCTION("__lgammal_r_finite", "GLIBC_2.15", static_cast<long double (*)(long double, int*)>(lgammal_r)),
        SH_FUNCTION("__gammal_r_finite", "GLIBC_2.15", static_cast<long double (*)(long double, int*)>(lgammal_r)),
        // The classification functions old binaries import as symbols.
        SH_FUNCTION("__isinf", "GLIBC_2.2.5", sh_isinf),
        SH_FUNCTION("isinf", "GLIBC_2.2.5", sh_isinf),
        SH_FUNCTION("__isinff", "GLIBC_2.2.5", sh_isinff),
        SH_FUNCTION("__isinfl", "GLIBC_2.2.5", sh_isinfl),
        SH_FUNCTION("isinfl", "GLIBC_2.2.5", sh_isinfl),
        SH_FUNCTION("__isnan", "GLIBC_2.2.5", sh_isnan),
        SH_FUNCTION("isnan", "GLIBC_2.2.5", sh_isnan),
        SH_FUNCTION("__isnanf", "GLIBC_2.2.5", sh_isnanf),
        SH_FUNCTION("__isnanl", "GLIBC_2.2.5", sh_isnanl),
        SH_FUNCTION("isnanl", "GLIBC_2.2.5", sh_isnanl),
        SH_FUNCTION("__finite", "GLIBC_2.2.5", sh_finite),
        SH_FUNCTION("__finitef", "GLIBC_2.2.5", sh_finitef),
        SH_FUNCTION("__finitel", "GLIBC_2.2.5", sh_finitel),
        SH_FUNCTION("finitel", "GLIBC_2.2.5", sh_finitel),
        // Floating environment traps, for real.
        SH_FUNCTION("feenableexcept", "GLIBC_2.2.5", sh_feenableexcept),
        SH_FUNCTION("fedisableexcept", "GLIBC_2.2.5", sh_fedisableexcept),
        SH_FUNCTION("fegetexcept", "GLIBC_2.2.5", sh_fegetexcept),
        // The reentrant database readers and the rest of the LSB tail.
        SH_FUNCTION("fgetpwent_r", "GLIBC_2.2.5", sh_fgetpwent_r),
        SH_FUNCTION("fgetgrent_r", "GLIBC_2.2.5", sh_fgetgrent_r),
        SH_FUNCTION("setstate_r", "GLIBC_2.2.5", sh_setstate_r),
        SH_FUNCTION("getutent_r", "GLIBC_2.2.5", sh_getutent_r),
        SH_FUNCTION("__dn_expand", "GLIBC_2.2.5", sh_dn_expand),
        SH_FUNCTION("__res_nquery", "GLIBC_2.2.5", sh_res_nquery),
        SH_FUNCTION("__res_search", "GLIBC_2.2.5", sh_res_nsearch),
        SH_FUNCTION("__xpg_sigpause", "GLIBC_2.2.5", sh_xpg_sigpause),
        SH_FUNCTION("__cmsg_nxthdr", "GLIBC_2.2.5", sh_cmsg_nxthdr),
        SH_FUNCTION("pthread_yield", "GLIBC_2.2.5", sh_pthread_yield),
        SH_FUNCTION("pthread_mutexattr_getkind_np", "GLIBC_2.2.5", sh_mutexattr_getkind),
        SH_FUNCTION("pthread_mutexattr_setkind_np", "GLIBC_2.2.5", sh_mutexattr_setkind),
        SH_FUNCTION("tmpnam_r", "GLIBC_2.2.5", sh_tmpnam_r),
        SH_FUNCTION("_IO_feof", "GLIBC_2.2.5", sh_io_feof),
        SH_FUNCTION("_IO_puts", "GLIBC_2.2.5", sh_io_puts),
        SH_FUNCTION("group_member", "GLIBC_2.2.5", sh_group_member),
        SH_FUNCTION("gnu_dev_makedev", "GLIBC_2.3.3", sh_gnu_dev_makedev),
        SH_FUNCTION("gnu_get_libc_release", "GLIBC_2.2.5", sh_gnu_get_libc_release),
        SH_FUNCTION("__getlogin_r_chk", "GLIBC_2.4", sh_getlogin_r_chk),
        SH_FUNCTION("__ttyname_r_chk", "GLIBC_2.4", sh_ttyname_r_chk),
        SH_FUNCTION("__chk_fail", "GLIBC_2.3.4", sh_fortify_fail),
        SH_FUNCTION("__fdelt_warn", "GLIBC_2.15", sh_fdelt_chk),
        SH_FUNCTION("__rawmemchr", "GLIBC_2.2.5", sh_rawmemchr),
        SH_FUNCTION("__strcspn_c2", "GLIBC_2.2.5", sh_strcspn_c2),
        SH_FUNCTION("memfrob", "GLIBC_2.2.5", sh_memfrob),
        SH_FUNCTION("strfry", "GLIBC_2.2.5", sh_strfry),
        SH_FUNCTION("__strdup", "GLIBC_2.2.5", strdup),
        SH_FUNCTION("__strndup", "GLIBC_2.2.5", strndup),
        SH_FUNCTION("__strsep_g", "GLIBC_2.2.5", strsep),
        SH_FUNCTION("__strtok_r", "GLIBC_2.2.5", strtok_r),
        SH_FUNCTION("__strtod_internal", "GLIBC_2.2.5", sh_strtod_internal),
        SH_FUNCTION("__strtof_internal", "GLIBC_2.2.5", sh_strtof_internal),
        SH_FUNCTION("__strtold_internal", "GLIBC_2.2.5", sh_strtold_internal),
        SH_FUNCTION("__strtol_internal", "GLIBC_2.2.5", sh_strtol_internal),
        SH_FUNCTION("__wcstol_internal", "GLIBC_2.2.5", sh_wcstol_internal),
        SH_FUNCTION("strtoq", "GLIBC_2.2.5", strtoll),
        SH_FUNCTION("strtouq", "GLIBC_2.2.5", strtoull),
        SH_FUNCTION("strtoll_l", "GLIBC_2.3.3", sh_strtoll_l),
        SH_FUNCTION("strtoull_l", "GLIBC_2.3.3", sh_strtoull_l),
        SH_FUNCTION("wcstod_l", "GLIBC_2.3", sh_wcstod_l),
        SH_FUNCTION("wcstol_l", "GLIBC_2.3", sh_wcstol_l),
        SH_FUNCTION("wcstoul_l", "GLIBC_2.3", sh_wcstoul_l),
        SH_FUNCTION("__secure_getenv", "GLIBC_2.2.5", sh_secure_getenv),
        SH_FUNCTION("__wcscpy_chk", "GLIBC_2.4", sh_wcscpy_chk),
        SH_FUNCTION("__wcscat_chk", "GLIBC_2.4", sh_wcscat_chk),
        SH_FUNCTION("__fwprintf_chk", "GLIBC_2.4", sh_fwprintf_chk),
        SH_FUNCTION("__vfwprintf_chk", "GLIBC_2.4", sh_vfwprintf_chk),
        SH_FUNCTION("__libc_malloc", "GLIBC_2.2.5", malloc),
        SH_FUNCTION("__libc_free", "GLIBC_2.2.5", free),
        SH_FUNCTION("__libc_calloc", "GLIBC_2.2.5", calloc),
        SH_FUNCTION("__libc_realloc", "GLIBC_2.2.5", realloc),
        SH_FUNCTION("__libc_memalign", "GLIBC_2.2.5", memalign),
        SH_FUNCTION("__sbrk", "GLIBC_2.2.5", sbrk),
        SH_FUNCTION("__close", "GLIBC_2.2.5", close),
        SH_FUNCTION("__getpgid", "GLIBC_2.2.5", getpgid),
        SH_FUNCTION("preadv64v2", "GLIBC_2.26", preadv2),
        SH_FUNCTION("pwritev64v2", "GLIBC_2.26", pwritev2),
        SH_FUNCTION("setvbuf", "GLIBC_2.2.5", sh_setvbuf),
        SH_FUNCTION("getaddrinfo", "GLIBC_2.2.5", sh_getaddrinfo),
        SH_FUNCTION("fgetpwent", "GLIBC_2.2.5", sh_fgetpwent),
        SH_FUNCTION("fgetgrent", "GLIBC_2.2.5", sh_fgetgrent),
        SH_FUNCTION("setbuf", "GLIBC_2.2.5", sh_setbuf),
        SH_FUNCTION("setbuffer", "GLIBC_2.2.5", sh_setbuffer),
        SH_FUNCTION("memset_explicit", "GLIBC_2.43", sh_memset_explicit),
        SH_FUNCTION("__memset_explicit_chk", "GLIBC_2.43", sh_memset_explicit_chk),
        SH_FUNCTION("getopt", "GLIBC_2.2.5", sh_getopt),
        SH_FUNCTION("__posix_getopt", "GLIBC_2.10", sh_posix_getopt),
        SH_FUNCTION("getopt_long", "GLIBC_2.2.5", sh_getopt_long),
        SH_FUNCTION("getopt_long_only", "GLIBC_2.2.5", sh_getopt_long_only),
        SH_OBJECT("_libc_intl_domainname", "GLIBC_2.2.5", sh_libc_intl_domainname),
        SH_FUNCTION("sigsetmask", "GLIBC_2.2.5", sh_sigsetmask),
        SH_FUNCTION("sigabbrev_np", "GLIBC_2.32", sh_sigabbrev_np),
        SH_FUNCTION("sigdescr_np", "GLIBC_2.32", sh_sigdescr_np),
        SH_FUNCTION("mtrace", "GLIBC_2.2.5", sh_mtrace),
        SH_FUNCTION("muntrace", "GLIBC_2.2.5", sh_muntrace),
        SH_FUNCTION("epoll_pwait2", "GLIBC_2.35", sh_epoll_pwait2),
        SH_FUNCTION("__fread_unlocked_chk", "GLIBC_2.7", sh_fread_unlocked_chk),
        SH_FUNCTION("__fgets_unlocked_chk", "GLIBC_2.4", sh_fgets_unlocked_chk),
        SH_FUNCTION("__wcsrtombs_chk", "GLIBC_2.4", sh_wcsrtombs_chk),
        SH_FUNCTION("__wcstombs_chk", "GLIBC_2.4", sh_wcstombs_chk),
        SH_FUNCTION("__mbsnrtowcs_chk", "GLIBC_2.4", sh_mbsnrtowcs_chk),
        SH_FUNCTION("__confstr_chk", "GLIBC_2.4", sh_confstr_chk),
        SH_FUNCTION("__dcgettext", "GLIBC_2.2.5", dcgettext),
        SH_FUNCTION("__stpcpy", "GLIBC_2.2.5", stpcpy),
        SH_FUNCTION("__mempcpy", "GLIBC_2.2.5", mempcpy),
        SH_FUNCTION("__getpagesize", "GLIBC_2.2.5", getpagesize),
        SH_FUNCTION("lockf64", "GLIBC_2.2.5", lockf),
        SH_FUNCTION("res_nsearch", "GLIBC_2.34", sh_res_nsearch),
        SH_FUNCTION("__res_nsearch", "GLIBC_2.2.5", sh_res_nsearch),
        SH_FUNCTION("res_nsend", "GLIBC_2.34", sh_res_nsend),
        SH_FUNCTION("__res_nsend", "GLIBC_2.2.5", sh_res_nsend),
        SH_FUNCTION("res_nmkquery", "GLIBC_2.34", sh_res_nmkquery),
        SH_FUNCTION("__res_nmkquery", "GLIBC_2.2.5", sh_res_nmkquery),
        SH_FUNCTION("__res_init", "GLIBC_2.2.5", res_init),
        SH_FUNCTION("dladdr1", "GLIBC_2.34", sh_dladdr1),
        SH_FUNCTION("dladdr1", "GLIBC_2.3.3", sh_dladdr1),
        SH_OBJECT("__libc_stack_end", "GLIBC_2.2.5", sh_libc_stack_end),
        // Both generations by hand: the 2.34 unification split this name in
        // the inventory, and a single entry would register only one of them.
        SH_FUNCTION("__libc_start_main", "GLIBC_2.34", sh_libc_start_main),
        SH_FUNCTION("__libc_start_main", "GLIBC_2.2.5", sh_libc_start_main),
        SH_OBJECT("_nl_msg_cat_cntr", "GLIBC_2.2.5", sh_nl_msg_cat_cntr),
        SH_FUNCTION("register_printf_function", "GLIBC_2.2.5", sh_register_printf_failure),
        SH_FUNCTION("register_printf_specifier", "GLIBC_2.10", sh_register_printf_failure),
        SH_FUNCTION("register_printf_modifier", "GLIBC_2.10", sh_register_printf_failure),
        SH_FUNCTION("register_printf_type", "GLIBC_2.10", sh_register_printf_failure),
        // libmvec under both vector ABI spellings; the platform inventory
        // supplies the right versions for whichever names it knows.
        SH_FUNCTION("_ZGVbN2v_cos", "GLIBC_2.22", sh_vector_cos),
        SH_FUNCTION("_ZGVbN2v_sin", "GLIBC_2.22", sh_vector_sin),
        SH_FUNCTION("_ZGVbN2v_log", "GLIBC_2.22", sh_vector_log),
        SH_FUNCTION("_ZGVbN2v_log2", "GLIBC_2.35", sh_vector_log2),
        SH_FUNCTION("_ZGVbN4v_cosf", "GLIBC_2.22", sh_vector_cosf),
        SH_FUNCTION("_ZGVbN4v_sinf", "GLIBC_2.22", sh_vector_sinf),
        SH_FUNCTION("_ZGVbN4v_acosf", "GLIBC_2.35", sh_vector_acosf),
        SH_FUNCTION("_ZGVbN4v_logf", "GLIBC_2.22", sh_vector_logf),
        SH_FUNCTION("_ZGVbN4v_expf", "GLIBC_2.22", sh_vector_expf),
        SH_FUNCTION("_ZGVnN2v_cos", "GLIBC_2.22", sh_vector_cos),
        SH_FUNCTION("_ZGVnN2v_sin", "GLIBC_2.22", sh_vector_sin),
        SH_FUNCTION("_ZGVnN2v_log", "GLIBC_2.22", sh_vector_log),
        SH_FUNCTION("_ZGVnN2v_log2", "GLIBC_2.35", sh_vector_log2),
        SH_FUNCTION("_ZGVnN4v_cosf", "GLIBC_2.22", sh_vector_cosf),
        SH_FUNCTION("_ZGVnN4v_sinf", "GLIBC_2.22", sh_vector_sinf),
        SH_FUNCTION("_ZGVnN4v_acosf", "GLIBC_2.35", sh_vector_acosf),
        SH_FUNCTION("_ZGVnN4v_logf", "GLIBC_2.22", sh_vector_logf),
        SH_FUNCTION("_ZGVnN4v_expf", "GLIBC_2.22", sh_vector_expf),
        SH_FUNCTION("__sched_cpualloc", "GLIBC_2.7", sh_sched_cpualloc),
        SH_FUNCTION("__sched_cpufree", "GLIBC_2.7", sh_sched_cpufree),
        SH_FUNCTION("getttynam", "GLIBC_2.2.5", sh_getttynam),
        SH_FUNCTION("fts_open", "GLIBC_2.2.5", ftsOpen),
        SH_FUNCTION("fts_read", "GLIBC_2.2.5", ftsRead),
        SH_FUNCTION("fts_set", "GLIBC_2.2.5", ftsSet),
        SH_FUNCTION("fts_close", "GLIBC_2.2.5", ftsClose),
        SH_FUNCTION("fts64_open", "GLIBC_2.23", ftsOpen),
        SH_FUNCTION("fts64_read", "GLIBC_2.23", ftsRead),
        SH_FUNCTION("fts64_set", "GLIBC_2.23", ftsSet),
        SH_FUNCTION("fts64_close", "GLIBC_2.23", ftsClose),
        SH_FUNCTION("creat64", "GLIBC_2.2.5", sh_creat64),
        SH_FUNCTION("fallocate64", "GLIBC_2.10", sh_fallocate64),
        SH_FUNCTION("freopen64", "GLIBC_2.2.5", sh_freopen64),
        SH_FUNCTION("statvfs64", "GLIBC_2.2.5", sh_statvfs64),
        SH_FUNCTION("fstatvfs64", "GLIBC_2.2.5", sh_fstatvfs64),
        SH_FUNCTION("getrlimit64", "GLIBC_2.2.5", sh_getrlimit64),
        SH_FUNCTION("setrlimit64", "GLIBC_2.2.5", sh_setrlimit64),
        SH_FUNCTION("posix_fadvise64", "GLIBC_2.2.5", sh_posix_fadvise64),
        SH_FUNCTION("versionsort64", "GLIBC_2.2.5", sh_versionsort64),
        SH_FUNCTION("scandirat64", "GLIBC_2.15", sh_scandirat64),
        SH_FUNCTION("scandirat", "GLIBC_2.15", sh_scandirat64),
        SH_FUNCTION("malloc_trim", "GLIBC_2.2.5", sh_malloc_trim),
        SH_FUNCTION("mallinfo2", "GLIBC_2.33", sh_mallinfo2),
        SH_FUNCTION("mallinfo", "GLIBC_2.2.5", sh_mallinfo),
        SH_FUNCTION("strerrorname_np", "GLIBC_2.32", sh_strerrorname_np),
        SH_FUNCTION("rpmatch", "GLIBC_2.2.5", sh_rpmatch),
        SH_FUNCTION("getsgnam_r", "GLIBC_2.10", sh_getsgnam_r),
        SH_FUNCTION("__res_ninit", "GLIBC_2.2.5", sh_res_ninit),
        SH_FUNCTION("__res_nclose", "GLIBC_2.2.5", sh_res_nclose),
        SH_FUNCTION("res_nquery", "GLIBC_2.34", sh_res_nquery),
        SH_FUNCTION("parse_printf_format", "GLIBC_2.2.5", sh_parse_printf_format),
        SH_FUNCTION("iconv_open", "GLIBC_2.2.5", sh_iconv_open),
        SH_FUNCTION("iconv", "GLIBC_2.2.5", sh_iconv),
        SH_FUNCTION("iconv_close", "GLIBC_2.2.5", sh_iconv_close),
        SH_FUNCTION("regcomp", "GLIBC_2.2.5", sh_regcomp),
        SH_FUNCTION("regexec", "GLIBC_2.2.5", sh_regexec),
        SH_FUNCTION("regexec", "GLIBC_2.3.4", sh_regexec),
        SH_FUNCTION("regerror", "GLIBC_2.2.5", sh_regerror),
        SH_FUNCTION("regfree", "GLIBC_2.2.5", sh_regfree),
        SH_FUNCTION("nftw", "GLIBC_2.2.5", sh_nftw),
        SH_FUNCTION("nftw", "GLIBC_2.3.3", sh_nftw),
        SH_FUNCTION("nftw64", "GLIBC_2.2.5", sh_nftw),
        SH_FUNCTION("nftw64", "GLIBC_2.3.3", sh_nftw),
        SH_FUNCTION("pthread_getschedparam", "GLIBC_2.2.5", sh_pthread_getschedparam),
        SH_FUNCTION("pthread_attr_setschedparam", "GLIBC_2.2.5", sh_pthread_attr_setschedparam),
        SH_FUNCTION("pthread_attr_getschedparam", "GLIBC_2.2.5", sh_pthread_attr_getschedparam),
        SH_FUNCTION("abort", "GLIBC_2.2.5", abort),
        SH_FUNCTION("__errno_location", "GLIBC_2.2.5", sh_errno_location),
        SH_FUNCTION("strncpy", "GLIBC_2.2.5", strncpy),
        SH_FUNCTION("strncmp", "GLIBC_2.2.5", strncmp),
        SH_FUNCTION("secure_getenv", "GLIBC_2.17", sh_secure_getenv),
        SH_FUNCTION("arc4random", "GLIBC_2.36", sh_arc4random),
        SH_FUNCTION("arc4random_buf", "GLIBC_2.36", sh_arc4random_buf),
        SH_FUNCTION("__isoc23_sscanf", "GLIBC_2.38", sh_isoc23_sscanf),
        SH_FUNCTION("__isoc23_fscanf", "GLIBC_2.38", sh_isoc23_fscanf),
        SH_FUNCTION("__isoc23_scanf", "GLIBC_2.38", sh_isoc23_scanf),
        SH_FUNCTION("__isoc23_vsscanf", "GLIBC_2.38", sh_isoc23_vsscanf),
        SH_FUNCTION("__isoc23_strtoll", "GLIBC_2.38", sh_isoc23_strtoll),
        SH_FUNCTION("__isoc23_strtoull", "GLIBC_2.38", sh_isoc23_strtoull),
        SH_FUNCTION("__isoc23_wcstol", "GLIBC_2.38", sh_isoc23_wcstol),
        SH_FUNCTION("qsort", "GLIBC_2.2.5", qsort),
        SH_FUNCTION("fread", "GLIBC_2.2.5", fread),
        SH_FUNCTION("strtod", "GLIBC_2.2.5", strtod),
        SH_FUNCTION("readlink", "GLIBC_2.2.5", readlink),
        SH_FUNCTION("fclose", "GLIBC_2.2.5", fclose),
        SH_FUNCTION("opendir", "GLIBC_2.2.5", opendir),
        SH_FUNCTION("strlen", "GLIBC_2.2.5", strlen),
        SH_FUNCTION("__stack_chk_fail", "GLIBC_2.4", sh_stack_chk_fail),
        SH_FUNCTION("dladdr", "GLIBC_2.34", sh_glibc_dladdr),
        SH_FUNCTION("strchr", "GLIBC_2.2.5", sh_strchr),
        SH_FUNCTION("pthread_mutex_destroy", "GLIBC_2.2.5", sh_pthread_mutex_destroy),
        SH_FUNCTION("snprintf", "GLIBC_2.2.5", snprintf),
        SH_FUNCTION("pthread_mutexattr_settype", "GLIBC_2.34", sh_pthread_mutexattr_settype),
        SH_FUNCTION("strrchr", "GLIBC_2.2.5", sh_strrchr),
        SH_FUNCTION("fputs", "GLIBC_2.2.5", fputs),
        SH_FUNCTION("memset", "GLIBC_2.2.5", memset),
        SH_FUNCTION("strncat", "GLIBC_2.2.5", strncat),
        SH_FUNCTION("closedir", "GLIBC_2.2.5", closedir),
        SH_FUNCTION("fputc", "GLIBC_2.2.5", fputc),
        SH_FUNCTION("strtok_r", "GLIBC_2.2.5", strtok_r),
        SH_FUNCTION("calloc", "GLIBC_2.2.5", calloc),
        SH_FUNCTION("posix_memalign", "GLIBC_2.2.5", posix_memalign),
        SH_FUNCTION("strcmp", "GLIBC_2.2.5", strcmp),
        SH_FUNCTION("dlopen", "GLIBC_2.34", sh_glibc_dlopen),
        SH_FUNCTION("dlopen", "GLIBC_2.2.5", sh_glibc_dlopen),
        SH_FUNCTION("dlmopen", "GLIBC_2.3.4", sh_glibc_dlmopen),
        SH_FUNCTION("__memcpy_chk", "GLIBC_2.3.4", sh_memcpy_chk),
        SH_FUNCTION("realpath", "GLIBC_2.3", realpath),
        SH_FUNCTION("memcpy", "GLIBC_2.14", memcpy),
        SH_FUNCTION("__isoc23_strtol", "GLIBC_2.38", sh_isoc23_strtol),
        SH_FUNCTION("fileno", "GLIBC_2.2.5", fileno),
        SH_FUNCTION("readdir", "GLIBC_2.2.5", readdir),
        SH_FUNCTION("pthread_mutex_unlock", "GLIBC_2.2.5", sh_pthread_mutex_unlock),
        SH_FUNCTION("malloc", "GLIBC_2.2.5", malloc),
        SH_FUNCTION("__vsnprintf_chk", "GLIBC_2.3.4", sh_vsnprintf_chk),
        SH_FUNCTION("__strncpy_chk", "GLIBC_2.3.4", sh_strncpy_chk),
        SH_FUNCTION("realloc", "GLIBC_2.2.5", realloc),
        SH_FUNCTION("memmove", "GLIBC_2.2.5", memmove),
        SH_FUNCTION("access", "GLIBC_2.2.5", access),
        SH_FUNCTION("fopen", "GLIBC_2.2.5", fopen),
        SH_FUNCTION("dlsym", "GLIBC_2.34", sh_glibc_dlsym),
        SH_FUNCTION("__memset_chk", "GLIBC_2.3.4", sh_memset_chk),
        SH_FUNCTION("__strncat_chk", "GLIBC_2.3.4", sh_strncat_chk),
        SH_FUNCTION("pthread_mutexattr_init", "GLIBC_2.34", sh_pthread_mutexattr_init),
        SH_FUNCTION("strerror", "GLIBC_2.2.5", strerror),
        SH_FUNCTION("dlclose", "GLIBC_2.34", sh_glibc_dlclose),
        SH_FUNCTION("dlvsym", "GLIBC_2.34", sh_glibc_dlvsym),
        SH_FUNCTION("dlinfo", "GLIBC_2.3.3", sh_glibc_dlinfo),
        SH_FUNCTION("dlinfo", "GLIBC_2.34", sh_glibc_dlinfo),
        SH_FUNCTION("pthread_mutex_init", "GLIBC_2.2.5", sh_pthread_mutex_init),
        SH_FUNCTION("fstat", "GLIBC_2.33", fstat),
        SH_FUNCTION("__cxa_finalize", "GLIBC_2.2.5", sh_cxa_finalize),
        SH_FUNCTION("__cxa_atexit", "GLIBC_2.2.5", sh_cxa_atexit),
        SH_FUNCTION("__cxa_at_quick_exit", "GLIBC_2.10", sh_cxa_at_quick_exit),
        SH_FUNCTION("strstr", "GLIBC_2.2.5", sh_strstr),
        SH_FUNCTION("pthread_mutex_lock", "GLIBC_2.2.5", sh_pthread_mutex_lock),
        SH_FUNCTION("pthread_mutex_trylock", "GLIBC_2.2.5", sh_pthread_mutex_trylock),
        SH_FUNCTION("pthread_mutex_timedlock", "GLIBC_2.2.5", sh_pthread_mutex_timedlock),
        SH_FUNCTION("__ctype_tolower_loc", "GLIBC_2.3", sh_ctype_tolower_loc),
        SH_FUNCTION("__tls_get_addr", "GLIBC_2.3", elfTlsAddress),
        SH_FUNCTION("__cxa_thread_atexit_impl", "GLIBC_2.18", sh_cxa_thread_atexit_impl),
        SH_FUNCTION("pthread_mutexattr_destroy", "GLIBC_2.34", sh_pthread_mutexattr_destroy),
        SH_FUNCTION("pthread_once", "GLIBC_2.34", sh_pthread_once),
        SH_FUNCTION("pthread_condattr_init", "GLIBC_2.2.5", sh_pthread_condattr_init),
        SH_FUNCTION("pthread_condattr_setclock", "GLIBC_2.34", sh_pthread_condattr_setclock),
        SH_FUNCTION("pthread_condattr_destroy", "GLIBC_2.2.5", sh_pthread_condattr_destroy),
        SH_FUNCTION("pthread_cond_init", "GLIBC_2.3.2", sh_pthread_cond_init),
        SH_FUNCTION("pthread_cond_destroy", "GLIBC_2.3.2", sh_pthread_cond_destroy),
        SH_FUNCTION("pthread_cond_signal", "GLIBC_2.3.2", sh_pthread_cond_signal),
        SH_FUNCTION("pthread_cond_broadcast", "GLIBC_2.3.2", sh_pthread_cond_broadcast),
        SH_FUNCTION("pthread_cond_wait", "GLIBC_2.3.2", sh_pthread_cond_wait),
        SH_FUNCTION("pthread_cond_timedwait", "GLIBC_2.3.2", sh_pthread_cond_timedwait),
        SH_FUNCTION("pthread_rwlock_init", "GLIBC_2.34", sh_pthread_rwlock_init),
        SH_FUNCTION("pthread_rwlock_destroy", "GLIBC_2.34", sh_pthread_rwlock_destroy),
        SH_FUNCTION("pthread_rwlock_rdlock", "GLIBC_2.34", sh_pthread_rwlock_rdlock),
        SH_FUNCTION("pthread_rwlock_wrlock", "GLIBC_2.34", sh_pthread_rwlock_wrlock),
        SH_FUNCTION("pthread_rwlock_unlock", "GLIBC_2.34", sh_pthread_rwlock_unlock),
        SH_FUNCTION("pthread_barrier_init", "GLIBC_2.34", sh_pthread_barrier_init),
        SH_FUNCTION("pthread_barrier_destroy", "GLIBC_2.34", sh_pthread_barrier_destroy),
        SH_FUNCTION("pthread_barrier_wait", "GLIBC_2.34", sh_pthread_barrier_wait),
        SH_FUNCTION("pthread_attr_init", "GLIBC_2.2.5", sh_pthread_attr_init),
        SH_FUNCTION("pthread_attr_destroy", "GLIBC_2.2.5", sh_pthread_attr_destroy),
        SH_FUNCTION("pthread_attr_setstacksize", "GLIBC_2.34", sh_pthread_attr_setstacksize),
        SH_FUNCTION("pthread_create", "GLIBC_2.34", sh_pthread_create),
        SH_FUNCTION("pthread_join", "GLIBC_2.34", sh_pthread_join),
        SH_FUNCTION("pthread_detach", "GLIBC_2.34", sh_pthread_detach),
        SH_FUNCTION("pthread_cancel", "GLIBC_2.34", sh_pthread_cancel),
        SH_FUNCTION("pthread_self", "GLIBC_2.2.5", sh_pthread_self),
        SH_FUNCTION("pthread_getname_np", "GLIBC_2.34", sh_pthread_getname_np),
        SH_FUNCTION("pthread_setname_np", "GLIBC_2.34", sh_pthread_setname_np),
        SH_FUNCTION("pthread_getaffinity_np", "GLIBC_2.32", sh_pthread_getaffinity_np),
        SH_FUNCTION("pthread_setaffinity_np", "GLIBC_2.34", sh_pthread_setaffinity_np),
        SH_FUNCTION("pthread_setschedparam", "GLIBC_2.2.5", sh_pthread_setschedparam),
        SH_FUNCTION("pthread_getspecific", "GLIBC_2.34", pthread_getspecific),
        SH_FUNCTION("pthread_setspecific", "GLIBC_2.34", pthread_setspecific),
        SH_FUNCTION("pthread_key_create", "GLIBC_2.34", pthread_key_create),
        // Both versions the name carries: the old-glibc spelling NVIDIA's
        // blobs import and the 2.34 unification the battery links against.
        SH_FUNCTION("__pthread_key_create", "GLIBC_2.2.5", pthread_key_create),
        SH_FUNCTION("__pthread_key_create", "GLIBC_2.34", pthread_key_create),
        SH_FUNCTION("pthread_key_delete", "GLIBC_2.34", pthread_key_delete),
        SH_FUNCTION("pthread_setcanceltype", "GLIBC_2.2.5", pthread_setcanceltype),
        SH_FUNCTION("pthread_sigmask", "GLIBC_2.32", pthread_sigmask),
        SH_FUNCTION("strerror_r", "GLIBC_2.2.5", sh_strerror_r),
        SH_FUNCTION("fopen64", "GLIBC_2.2.5", sh_fopen64),
        SH_FUNCTION("fseeko64", "GLIBC_2.2.5", sh_fseeko64),
        SH_FUNCTION("ftello64", "GLIBC_2.2.5", sh_ftello64),
        SH_FUNCTION("open64", "GLIBC_2.2.5", sh_open64),
        SH_FUNCTION("openat64", "GLIBC_2.4", sh_openat64),
        SH_FUNCTION("__open64_2", "GLIBC_2.7", sh_open64_2),
        SH_FUNCTION("__openat64_2", "GLIBC_2.7", sh_openat64_2),
        SH_FUNCTION("__openat_2", "GLIBC_2.7", sh_openat64_2),
        SH_FUNCTION("fcntl64", "GLIBC_2.28", sh_fcntl64),
        SH_FUNCTION("stat64", "GLIBC_2.33", sh_stat64),
        SH_FUNCTION("lstat64", "GLIBC_2.33", sh_lstat64),
        SH_FUNCTION("fstat64", "GLIBC_2.33", sh_fstat64),
        SH_FUNCTION("fstatat64", "GLIBC_2.33", sh_fstatat64),
        SH_FUNCTION("__xstat", "GLIBC_2.2.5", sh_xstat),
        SH_FUNCTION("__xstat64", "GLIBC_2.2.5", sh_xstat),
        SH_FUNCTION("__lxstat", "GLIBC_2.2.5", sh_lxstat),
        SH_FUNCTION("__lxstat64", "GLIBC_2.2.5", sh_lxstat),
        SH_FUNCTION("__fxstat", "GLIBC_2.2.5", sh_fxstat),
        SH_FUNCTION("__fxstat64", "GLIBC_2.2.5", sh_fxstat),
        SH_FUNCTION("__fxstatat", "GLIBC_2.4", sh_fxstatat),
        SH_FUNCTION("__fxstatat64", "GLIBC_2.4", sh_fxstatat),
        SH_FUNCTION("__xmknod", "GLIBC_2.2.5", sh_xmknod),
        SH_FUNCTION("__xmknodat", "GLIBC_2.4", sh_xmknodat),
        SH_FUNCTION("statfs64", "GLIBC_2.2.5", sh_statfs64),
        SH_FUNCTION("fstatfs64", "GLIBC_2.2.5", sh_fstatfs64),
        SH_FUNCTION("lseek64", "GLIBC_2.2.5", sh_lseek64),
        SH_FUNCTION("pread64", "GLIBC_2.2.5", sh_pread64),
        SH_FUNCTION("pwrite64", "GLIBC_2.2.5", sh_pwrite64),
        SH_FUNCTION("ftruncate64", "GLIBC_2.2.5", sh_ftruncate64),
        SH_FUNCTION("posix_fallocate64", "GLIBC_2.2.5", sh_posix_fallocate64),
        SH_FUNCTION("mmap64", "GLIBC_2.2.5", sh_mmap64),
        SH_FUNCTION("mkstemp64", "GLIBC_2.2.5", sh_mkstemp64),
        SH_FUNCTION("mkostemp64", "GLIBC_2.7", sh_mkostemp64),
        SH_FUNCTION("mkstemps64", "GLIBC_2.11", sh_mkstemps64),
        SH_FUNCTION("readdir64", "GLIBC_2.2.5", sh_readdir64),
        SH_FUNCTION("alphasort64", "GLIBC_2.2.5", sh_alphasort64),
        SH_FUNCTION("scandir64", "GLIBC_2.2.5", sh_scandir64),
        SH_FUNCTION("__printf_chk", "GLIBC_2.3.4", sh_printf_chk),
        SH_FUNCTION("__fprintf_chk", "GLIBC_2.3.4", sh_fprintf_chk),
        SH_FUNCTION("__vfprintf_chk", "GLIBC_2.3.4", sh_vfprintf_chk),
        SH_FUNCTION("__sprintf_chk", "GLIBC_2.3.4", sh_sprintf_chk),
        SH_FUNCTION("__vsprintf_chk", "GLIBC_2.3.4", sh_vsprintf_chk),
        SH_FUNCTION("__asprintf_chk", "GLIBC_2.8", sh_asprintf_chk),
        SH_FUNCTION("__vasprintf_chk", "GLIBC_2.8", sh_vasprintf_chk),
        SH_FUNCTION("__fread_chk", "GLIBC_2.7", sh_fread_chk),
        SH_FUNCTION("__memmove_chk", "GLIBC_2.3.4", sh_memmove_chk),
        SH_FUNCTION("__strcpy_chk", "GLIBC_2.3.4", sh_strcpy_chk),
        SH_FUNCTION("__strlcpy_chk", "GLIBC_2.38", sh_strlcpy_chk),
        SH_FUNCTION("__read_chk", "GLIBC_2.4", sh_read_chk),
        SH_FUNCTION("__pread_chk", "GLIBC_2.4", sh_pread_chk),
        SH_FUNCTION("__pread64_chk", "GLIBC_2.4", sh_pread_chk),
        SH_FUNCTION("__stpncpy_chk", "GLIBC_2.4", sh_stpncpy_chk),
        SH_FUNCTION("__readlinkat_chk", "GLIBC_2.5", sh_readlinkat_chk),
        SH_FUNCTION("__realpath_chk", "GLIBC_2.4", sh_realpath_chk),
        SH_FUNCTION("__explicit_bzero_chk", "GLIBC_2.25", sh_explicit_bzero_chk),
        SH_FUNCTION("__mbsrtowcs_chk", "GLIBC_2.4", sh_mbsrtowcs_chk),
        SH_FUNCTION("__mbstowcs_chk", "GLIBC_2.4", sh_mbstowcs_chk),
        SH_FUNCTION("__wcsncpy_chk", "GLIBC_2.4", sh_wcsncpy_chk),
        SH_FUNCTION("__wmemcpy_chk", "GLIBC_2.4", sh_wmemcpy_chk),
        SH_FUNCTION("__wmemset_chk", "GLIBC_2.4", sh_wmemset_chk),
    };
}

GlibcAdapter::GlibcAdapter()
    : libcSingleThreaded_(0)
    , tolowerPointer_(tolowerTable_ + 128)
    , toupperPointer_(toupperTable_ + 128)
    , ctypePointer_(ctypeTable_ + 128)
{
    for (int value = -128; value < 256; ++value) {
        const int index = value + 128;
        tolowerTable_[index] = value;
        toupperTable_[index] = value;
        ctypeTable_[index] = 0;

        if (value >= 'A' && value <= 'Z') {
            tolowerTable_[index] = value - 'A' + 'a';
        }
        if (value >= 'a' && value <= 'z') {
            toupperTable_[index] = value - 'a' + 'A';
        }
        if (value < 0) {
            continue;
        }

        unsigned short flags = 0;
        flags |= isupper(value) ? 0x0100 : 0;
        flags |= islower(value) ? 0x0200 : 0;
        flags |= isalpha(value) ? 0x0400 : 0;
        flags |= isdigit(value) ? 0x0800 : 0;
        flags |= isxdigit(value) ? 0x1000 : 0;
        flags |= isspace(value) ? 0x2000 : 0;
        flags |= isprint(value) ? 0x4000 : 0;
        flags |= isgraph(value) ? 0x8000 : 0;
        flags |= isblank(value) ? 0x0001 : 0;
        flags |= iscntrl(value) ? 0x0002 : 0;
        flags |= ispunct(value) ? 0x0004 : 0;
        flags |= isalnum(value) ? 0x0008 : 0;
        ctypeTable_[index] = flags;
    }

    sh_libc_stack_end = findStackEnd();

    providers_.byVersion.reserve(sizeof(sh_glibc_symbols) / sizeof(sh_glibc_symbols[0]));
    providers_.byName.reserve(sizeof(sh_glibc_symbols) / sizeof(sh_glibc_symbols[0]));
    for (const auto& symbol : sh_glibc_symbols) {
        // The hand-written versions are x86-64 glibc's. When the platform's
        // generated inventory knows the name but not that exact version, the
        // adapter is registered under the versions the platform's glibc
        // really exports. Names outside the inventory entirely (the GCC_ and
        // CXXABI families of libgcc and libstdc++) keep the hand-written
        // versions, including the architecture-specific frame aliases above.
        auto versions = glibcSymbolVersions(symbol.name);
        auto listed = std::any_of(versions.begin(), versions.end(), [&](const GlibcStub& stub) {
            return stub.version == symbol.version;
        });

        if (versions.empty() || listed) {
            providers_.byVersion.push_back({symbol.name, symbol.version, symbol.address});
        } else {
            for (const auto& stub : versions) {
                providers_.byVersion.push_back({symbol.name, stub.version, symbol.address});
            }
        }
        providers_.byName.push_back({symbol.name, symbol.address});
    }
    // Stable sorts keep the first sh_glibc_symbols entry of a repeated key.
    std::stable_sort(providers_.byVersion.begin(), providers_.byVersion.end(), [](const GlibcProvider& left, const GlibcProvider& right) {
        if (left.name != right.name) {
            return left.name < right.name;
        }
        return left.version < right.version;
    });
    size_t kept = 0;
    for (size_t index = 0; index < providers_.byVersion.size(); ++index) {
        if (kept && providers_.byVersion[kept - 1].name == providers_.byVersion[index].name && providers_.byVersion[kept - 1].version == providers_.byVersion[index].version) {
            continue;
        }
        providers_.byVersion[kept++] = providers_.byVersion[index];
    }
    providers_.byVersion.resize(kept);
    std::stable_sort(providers_.byName.begin(), providers_.byName.end(), [](const GlibcNameProvider& left, const GlibcNameProvider& right) {
        return left.name < right.name;
    });
    kept = 0;
    for (size_t index = 0; index < providers_.byName.size(); ++index) {
        if (kept && providers_.byName[kept - 1].name == providers_.byName[index].name) {
            continue;
        }
        providers_.byName[kept++] = providers_.byName[index];
    }
    providers_.byName.resize(kept);

    static constexpr std::string_view overrideNames[] = {
        "__cxa_atexit",
        "getaddrinfo",
        "fgetgrent",
        "fgetpwent",
        "setbuf",
        "setbuffer",
        "setvbuf",
        "__posix_getopt",
        "getopt",
        "getopt_long",
        "getopt_long_only",
        "__cxa_finalize",
        "__cxa_thread_atexit_impl",
        "_dl_find_object",
        "__duplocale",
        "__freelocale",
        "__iswctype_l",
        "__newlocale",
        "__nl_langinfo_l",
        "__strcoll_l",
        "__strerror_l",
        "__strftime_l",
        "__strtod_l",
        "__strtof_l",
        "__strtold_l",
        "__strxfrm_l",
        "__towctrans_l",
        "__towlower_l",
        "__towupper_l",
        "__uselocale",
        "__wcscoll_l",
        "__wcsftime_l",
        "__wcsxfrm_l",
        "__wctype_l",
        "_Unwind_DeleteException",
        "_Unwind_GetDataRelBase",
        "_Unwind_GetIPInfo",
        "_Unwind_GetLanguageSpecificData",
        "_Unwind_GetRegionStart",
        "_Unwind_GetTextRelBase",
        "_Unwind_RaiseException",
        "_Unwind_Resume",
        "_Unwind_Resume_or_Rethrow",
        "_Unwind_SetGR",
        "_Unwind_SetIP",
        "_Unwind_GetCFA",
        "_Unwind_GetIP",
        "_Unwind_GetGR",
        "_Unwind_ForcedUnwind",
        "_Unwind_Backtrace",
        "_Unwind_FindEnclosingFunction",
        "_Unwind_Find_FDE",
        "__register_frame",
        "__deregister_frame",
        "clearenv",
        "execv",
        "execvp",
        "execvpe",
        "execl",
        "execlp",
        "getenv",
        "secure_getenv",
        "__secure_getenv",
        "popen",
        "putenv",
        "setenv",
        "system",
        "tzset",
        "unsetenv",
        "alphasort64",
        "dl_iterate_phdr",
        "dladdr",
        "dlclose",
        "dlerror",
        "dlinfo",
        "dlmopen",
        "dlopen",
        "dlsym",
        "dlvsym",
        "fstat64",
        "fstatat64",
        "fstatfs64",
        "lstat64",
        "nftw",
        "nftw64",
        "pthread_attr_destroy",
        "pthread_attr_getschedparam",
        "pthread_attr_init",
        "pthread_attr_setschedparam",
        "pthread_attr_setstacksize",
        "pthread_barrier_destroy",
        "pthread_barrier_init",
        "pthread_barrier_wait",
        "pthread_cancel",
        "pthread_cond_broadcast",
        "pthread_cond_destroy",
        "pthread_cond_init",
        "pthread_cond_signal",
        "pthread_cond_timedwait",
        "pthread_cond_wait",
        "pthread_condattr_destroy",
        "pthread_condattr_init",
        "pthread_condattr_setclock",
        "pthread_create",
        "pthread_detach",
        "pthread_getaffinity_np",
        "pthread_getname_np",
        "pthread_getschedparam",
        "pthread_join",
        "pthread_mutex_destroy",
        "pthread_mutex_init",
        "pthread_mutex_lock",
        "pthread_mutex_timedlock",
        "pthread_mutex_trylock",
        "pthread_mutex_unlock",
        "pthread_mutexattr_destroy",
        "pthread_mutexattr_init",
        "pthread_mutexattr_settype",
        "pthread_once",
        "pthread_rwlock_destroy",
        "pthread_rwlock_init",
        "pthread_rwlock_rdlock",
        "pthread_rwlock_unlock",
        "pthread_rwlock_wrlock",
        "pthread_self",
        "pthread_setaffinity_np",
        "pthread_setname_np",
        "pthread_setschedparam",
        "duplocale",
        "freelocale",
        "iswctype_l",
        "newlocale",
        "nl_langinfo_l",
        "strcoll_l",
        "strerror_l",
        "strftime_l",
        "strtod_l",
        "strtof_l",
        "strtold_l",
        "strxfrm_l",
        "towctrans_l",
        "towlower_l",
        "towupper_l",
        "uselocale",
        "wcscoll_l",
        "wcsftime_l",
        "wcsxfrm_l",
        "wctrans_l",
        "wctype_l",
        "readdir64",
        "iconv_open",
        "iconv",
        "iconv_close",
        "regcomp",
        "regerror",
        "regexec",
        "regfree",
        "scandir64",
        "stat64",
        "statfs64",
        "strerror_r",
    };

    overrideNames_.reserve(sizeof(overrideNames) / sizeof(overrideNames[0]));
    for (auto name : overrideNames) {
        overrideNames_.emplace(name);
    }
}

GlibcAdapter& GlibcAdapter::instance() {
    static auto* adapter = new GlibcAdapter();

    return *adapter;
}

const int** GlibcAdapter::ctypeTolower() {
    return &tolowerPointer_;
}

const int** GlibcAdapter::ctypeToupper() {
    return &toupperPointer_;
}

const unsigned short** GlibcAdapter::ctypeFlags() {
    return &ctypePointer_;
}

void* GlibcAdapter::libcSingleThreaded() {
    return &libcSingleThreaded_;
}

bool GlibcAdapter::hasSymbolVersion(std::string_view name, std::string_view version) const {
    return findVersionProvider(providers_, name, version) != nullptr || hasGlibcStub(name, version);
}

void* GlibcAdapter::findOverride(std::string_view name, std::string_view version) const {
    if (!overrideNames_.contains(name)) {
        return nullptr;
    }
    if (!version.empty() && !hasSymbolVersion(name, version)) {
        return nullptr;
    }

    return findNameProvider(providers_, name);
}

void* GlibcAdapter::findFallback(std::string_view name, std::string_view version) const {
    if (name == "errno") {
        // Evaluate on every lookup: caching this address would bind all
        // callers to the thread that first initialized the adapter.
        return version.empty() || version == "GLIBC_PRIVATE" ? &errno : nullptr;
    }
    if (version.empty()) {
        return findNameProvider(providers_, name);
    }
    if (auto* address = findVersionProvider(providers_, name, version)) {
        return address;
    }

    return resolveGlibcStub(name, version);
}

void* GlibcAdapter::resolveSymbol(std::string_view name, std::string_view version, bool weak) {
    // The oldest version any symbol carries on the architecture.
#if defined(__x86_64__)
    constexpr std::string_view baseline = "GLIBC_2.2.5";
#elif defined(__aarch64__)
    constexpr std::string_view baseline = "GLIBC_2.17";
#endif

    if (name == "stderr" && version == baseline) {
        return (void*)(uintptr_t)&stderr;
    }
    // The pre-2.1 stdio ABI: the _IO_2_1_* objects are the FILE structures
    // themselves, and musl lays its FILE out to serve the accessors compilers
    // inline (dev/abi-diff.txt notwithstanding: the read pointers, the
    // always-overflowing write end, and the EOF/ERR bits all line up).
    if (version == baseline) {
        if (name == "_IO_2_1_stdin_") {
            return stdin;
        }
        if (name == "_IO_2_1_stdout_") {
            return stdout;
        }
        if (name == "_IO_2_1_stderr_") {
            return stderr;
        }
    }
    if (name == "__libc_single_threaded" && version == "GLIBC_2.32") {
        return libcSingleThreaded();
    }
    if (name == "_ITM_deregisterTMCloneTable" || name == "_ITM_registerTMCloneTable" || name == "__gmon_start__") {
        return nullptr;
    }
    if (auto* address = findOverride(name, version); address) {
        return address;
    }

    std::string symbolName(name);
    auto* libcHandle = stub_dlopen("c", RTLD_LOCAL);
    auto* hostAddress = libcHandle ? stub_dlsym(libcHandle, symbolName.c_str()) : nullptr;

    if (hostAddress) {
        return hostAddress;
    }
    // The fallback probe is invisible to dlerror(), including the lifetime
    // of the message already returned to the caller.
    ThreadTls::current()->clearDlError();
    if (auto* address = findFallback(name, version); address) {
        return address;
    }
    if (!weak) {
        fprintf(stderr, "glibc bridge: no ABI thunk for %.*s%.*s%.*s\n", static_cast<int>(name.size()), name.data(), version.empty() ? 0 : 1, "@", static_cast<int>(version.size()), version.data());
    }

    return nullptr;
}

void* dyn::glibcDlopenCaller(size_t index) {
    return index < shDlopenCallers.size() ? reinterpret_cast<void*>(shDlopenCallers[index]) : nullptr;
}

void* dyn::glibcDlmopenCaller(size_t index) {
    return index < shDlmopenCallers.size() ? reinterpret_cast<void*>(shDlmopenCallers[index]) : nullptr;
}

void* dyn::resolveGlibcSymbol(std::string_view name, std::string_view version, bool weak) {
    return GlibcAdapter::instance().resolveSymbol(name, version, weak);
}

void* dyn::resolveGlibcOverride(std::string_view name, std::string_view version) {
    return GlibcAdapter::instance().findOverride(name, version);
}
