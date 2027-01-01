//! A safe wrapper over Ghidra's decompiler, embedded through a C ABI shim (see `src/shim.cc`). A `Decompiler`
//! holds one Ghidra architecture over the program's executable segments and decompiles functions on demand.
//!
//! Ghidra's processor specifications (the compiled `.sla` files) are found at a "sleigh home": a directory that
//! contains a `Ghidra/Processors` tree. `sleigh_home` prefers the bundled specifications; set
//! `GHIDRA_INSTALL_DIR` to override that tree.

mod abi;
mod context;
pub mod layout;
mod layout_wire;
#[cfg(test)]
#[path = "pilot_native_abi_measurements.rs"]
mod pilot_native_abi_measurements;
mod raw_bounds;
pub use raw_bounds::has_reviewed_raw_c_model;
pub mod results;
pub mod sleigh_decode;
mod specs;
pub mod type_library;
pub use type_library::{
    NamedEnumValue, NamedFunctionType, NamedType, NamedTypeField, NamedTypeKind, NamedTypeParameter,
};
mod type_hints;
mod variables;
pub use type_hints::TypeHint;
pub use variables::{LocalOverride, VariableStorage, validate_local_name};
pub mod worker;
pub use results::{StructuredResult, parse_results};

pub use abi::{
    DataOrganization, DecompilerOptions, Platform, c_data_organization, language_id, language_id_with_options,
};
mod named_assertions;
pub use context::{VerifiedBundledContext, require_verified_bundled_native_context, verify_bundled_specifications};
pub use specs::sleigh_home;

use std::ffi::{CStr, CString, c_char};
use std::sync::Mutex;

thread_local! {
    static TIME_LIMIT: std::cell::Cell<Option<std::time::Duration>> = const { std::cell::Cell::new(None) };
}

/// Runs `work` with each [`Decompiler::decompile`] on this thread limited to `limit`: one that runs longer fails
/// with "Decompilation time limit passed" once the decompiler's current analysis step finishes.
pub fn with_time_limit<R>(limit: std::time::Duration, work: impl FnOnce() -> R) -> R {
    struct Restore(Option<std::time::Duration>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TIME_LIMIT.set(self.0);
        }
    }
    let _restore = Restore(TIME_LIMIT.replace(Some(limit)));
    work()
}

/// How arguments that calls leave out are looked for. Whatever ends the search, the decompilation there was before it
/// is the result, with a warning that says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgumentSearch {
    /// Not at all, and the result says so.
    Skipped,
    /// Within `limit` from now.
    On { limit: Option<std::time::Duration> },
    /// Fails after its work is done, for tests.
    Failing,
    /// Fails so that the engine cannot be used after ([`Decompiler::usable`]), for tests.
    Breaking,
}

/// The first line of a decompilation whose search for arguments calls leave out ended before it was done, for lack of
/// time or by a failure: the same function may decompile better another time, so it is no result to keep.
pub const ARGUMENT_SEARCH_UNFINISHED: &str = "/* WARNING: Looking for arguments calls leave out did not finish */";

use rampage_arch::Arch;

/// Ghidra's decompiler library keeps process-global state and is not built for concurrent use, so every call
/// into it is serialized.
static FFI_LOCK: Mutex<()> = Mutex::new(());

/// Prototypes for common C library functions, so their calls show typed arguments (a `char *` argument renders
/// the string it points at). Ghidra's C parser only accepts its sized core types (`int4`, `uint8`, `char`, ...),
/// and a prototype binds only to a function symbol that already exists, so these are applied by name after the
/// known symbols are registered. Placeholders are resolved using the selected compiler's data organization.
const C_PROTOTYPES: &[(&str, &str)] = &[
    // stdio
    ("puts", "int4 puts(char *s)"),
    ("fputs", "int4 fputs(char *s, void *stream)"),
    ("printf", "int4 printf(char *fmt, ...)"),
    ("fprintf", "int4 fprintf(void *stream, char *fmt, ...)"),
    ("dprintf", "int4 dprintf(int4 fd, char *fmt, ...)"),
    ("sprintf", "int4 sprintf(char *str, char *fmt, ...)"),
    ("snprintf", "int4 snprintf(char *str, {size_t} n, char *fmt, ...)"),
    ("vprintf", "int4 vprintf(char *fmt, void *ap)"),
    ("vfprintf", "int4 vfprintf(void *stream, char *fmt, void *ap)"),
    ("vsnprintf", "int4 vsnprintf(char *str, {size_t} n, char *fmt, void *ap)"),
    ("scanf", "int4 scanf(char *fmt, ...)"),
    ("fscanf", "int4 fscanf(void *stream, char *fmt, ...)"),
    ("sscanf", "int4 sscanf(char *str, char *fmt, ...)"),
    ("asprintf", "int4 asprintf(char **str, char *fmt, ...)"),
    ("syslog", "void syslog(int4 priority, char *fmt, ...)"),
    // What glibc's headers call in their place: `__isoc99_sscanf`, and with `_FORTIFY_SOURCE` `__printf_chk`.
    ("isoc99_scanf", "int4 isoc99_scanf(char *fmt, ...)"),
    ("isoc99_fscanf", "int4 isoc99_fscanf(void *stream, char *fmt, ...)"),
    ("isoc99_sscanf", "int4 isoc99_sscanf(char *str, char *fmt, ...)"),
    ("isoc23_scanf", "int4 isoc23_scanf(char *fmt, ...)"),
    ("isoc23_fscanf", "int4 isoc23_fscanf(void *stream, char *fmt, ...)"),
    ("isoc23_sscanf", "int4 isoc23_sscanf(char *str, char *fmt, ...)"),
    ("printf_chk", "int4 printf_chk(int4 flag, char *fmt, ...)"),
    ("fprintf_chk", "int4 fprintf_chk(void *stream, int4 flag, char *fmt, ...)"),
    ("dprintf_chk", "int4 dprintf_chk(int4 fd, int4 flag, char *fmt, ...)"),
    ("sprintf_chk", "int4 sprintf_chk(char *str, int4 flag, {size_t} size, char *fmt, ...)"),
    ("snprintf_chk", "int4 snprintf_chk(char *str, {size_t} n, int4 flag, {size_t} size, char *fmt, ...)"),
    ("asprintf_chk", "int4 asprintf_chk(char **str, int4 flag, char *fmt, ...)"),
    ("syslog_chk", "void syslog_chk(int4 priority, int4 flag, char *fmt, ...)"),
    ("vprintf_chk", "int4 vprintf_chk(int4 flag, char *fmt, void *ap)"),
    ("vfprintf_chk", "int4 vfprintf_chk(void *stream, int4 flag, char *fmt, void *ap)"),
    ("vsprintf_chk", "int4 vsprintf_chk(char *str, int4 flag, {size_t} size, char *fmt, void *ap)"),
    ("vsnprintf_chk", "int4 vsnprintf_chk(char *str, {size_t} n, int4 flag, {size_t} size, char *fmt, void *ap)"),
    ("putchar", "int4 putchar(int4 c)"),
    ("getchar", "int4 getchar(void)"),
    ("fputc", "int4 fputc(int4 c, void *stream)"),
    ("fgetc", "int4 fgetc(void *stream)"),
    ("putc", "int4 putc(int4 c, void *stream)"),
    ("getc", "int4 getc(void *stream)"),
    ("fgets", "char * fgets(char *s, int4 n, void *stream)"),
    ("perror", "void perror(char *s)"),
    ("fopen", "void * fopen(char *path, char *mode)"),
    ("fdopen", "void * fdopen(int4 fd, char *mode)"),
    ("freopen", "void * freopen(char *path, char *mode, void *stream)"),
    ("fclose", "int4 fclose(void *stream)"),
    ("fflush", "int4 fflush(void *stream)"),
    ("fseek", "int4 fseek(void *stream, {long} off, int4 whence)"),
    ("ftell", "{long} ftell(void *stream)"),
    ("rewind", "void rewind(void *stream)"),
    ("fread", "{size_t} fread(void *ptr, {size_t} size, {size_t} n, void *stream)"),
    ("fwrite", "{size_t} fwrite(void *ptr, {size_t} size, {size_t} n, void *stream)"),
    ("setvbuf", "int4 setvbuf(void *stream, char *buf, int4 mode, {size_t} size)"),
    ("remove", "int4 remove(char *path)"),
    ("rename", "int4 rename(char *from, char *to)"),
    ("tmpfile", "void * tmpfile(void)"),
    // string
    ("strlen", "{size_t} strlen(char *s)"),
    ("strnlen", "{size_t} strnlen(char *s, {size_t} n)"),
    ("strcpy", "char * strcpy(char *dst, char *src)"),
    ("strncpy", "char * strncpy(char *dst, char *src, {size_t} n)"),
    ("strcat", "char * strcat(char *dst, char *src)"),
    ("strncat", "char * strncat(char *dst, char *src, {size_t} n)"),
    ("strcmp", "int4 strcmp(char *a, char *b)"),
    ("strncmp", "int4 strncmp(char *a, char *b, {size_t} n)"),
    ("strcasecmp", "int4 strcasecmp(char *a, char *b)"),
    ("strncasecmp", "int4 strncasecmp(char *a, char *b, {size_t} n)"),
    ("strchr", "char * strchr(char *s, int4 c)"),
    ("strrchr", "char * strrchr(char *s, int4 c)"),
    ("strstr", "char * strstr(char *haystack, char *needle)"),
    ("strtok", "char * strtok(char *str, char *delim)"),
    ("strspn", "{size_t} strspn(char *s, char *accept)"),
    ("strcspn", "{size_t} strcspn(char *s, char *reject)"),
    ("strpbrk", "char * strpbrk(char *s, char *accept)"),
    ("strdup", "char * strdup(char *s)"),
    ("strndup", "char * strndup(char *s, {size_t} n)"),
    ("strerror", "char * strerror(int4 errnum)"),
    ("strtol", "{long} strtol(char *s, char **end, int4 base)"),
    ("strtoul", "{ulong} strtoul(char *s, char **end, int4 base)"),
    ("strtod", "float8 strtod(char *s, char **end)"),
    // memory
    ("memcpy", "void * memcpy(void *dst, void *src, {size_t} n)"),
    ("memmove", "void * memmove(void *dst, void *src, {size_t} n)"),
    ("memset", "void * memset(void *s, int4 c, {size_t} n)"),
    ("memcmp", "int4 memcmp(void *a, void *b, {size_t} n)"),
    ("memchr", "void * memchr(void *s, int4 c, {size_t} n)"),
    ("bzero", "void bzero(void *s, {size_t} n)"),
    ("bcopy", "void bcopy(void *src, void *dst, {size_t} n)"),
    // stdlib
    ("malloc", "void * malloc({size_t} n)"),
    ("calloc", "void * calloc({size_t} count, {size_t} size)"),
    ("realloc", "void * realloc(void *p, {size_t} n)"),
    ("reallocarray", "void * reallocarray(void *p, {size_t} count, {size_t} size)"),
    ("free", "void free(void *p)"),
    ("aligned_alloc", "void * aligned_alloc({size_t} align, {size_t} n)"),
    ("posix_memalign", "int4 posix_memalign(void **p, {size_t} align, {size_t} n)"),
    ("exit", "void exit(int4 status)"),
    ("_exit", "void _exit(int4 status)"),
    ("abort", "void abort(void)"),
    ("atexit", "int4 atexit(void *fn)"),
    ("getenv", "char * getenv(char *name)"),
    ("setenv", "int4 setenv(char *name, char *value, int4 overwrite)"),
    ("system", "int4 system(char *command)"),
    ("atoi", "int4 atoi(char *s)"),
    ("atol", "{long} atol(char *s)"),
    ("atof", "float8 atof(char *s)"),
    ("abs", "int4 abs(int4 x)"),
    ("labs", "{long} labs({long} x)"),
    ("qsort", "void qsort(void *base, {size_t} n, {size_t} size, void *cmp)"),
    ("bsearch", "void * bsearch(void *key, void *base, {size_t} n, {size_t} size, void *cmp)"),
    ("rand", "int4 rand(void)"),
    ("srand", "void srand(uint4 seed)"),
    // ctype
    ("isalpha", "int4 isalpha(int4 c)"),
    ("isdigit", "int4 isdigit(int4 c)"),
    ("isalnum", "int4 isalnum(int4 c)"),
    ("isspace", "int4 isspace(int4 c)"),
    ("isupper", "int4 isupper(int4 c)"),
    ("islower", "int4 islower(int4 c)"),
    ("toupper", "int4 toupper(int4 c)"),
    ("tolower", "int4 tolower(int4 c)"),
    // unistd / POSIX I/O
    ("read", "{ssize_t} read(int4 fd, void *buf, {size_t} n)"),
    ("write", "{ssize_t} write(int4 fd, void *buf, {size_t} n)"),
    ("close", "int4 close(int4 fd)"),
    ("open", "int4 open(char *path, int4 flags, ...)"),
    ("open64", "int4 open64(char *path, int4 flags, ...)"),
    ("unlink", "int4 unlink(char *path)"),
    ("access", "int4 access(char *path, int4 mode)"),
    ("dup", "int4 dup(int4 fd)"),
    ("dup2", "int4 dup2(int4 old, int4 new)"),
    ("pipe", "int4 pipe(void *fds)"),
    ("fork", "int4 fork(void)"),
    ("execv", "int4 execv(char *path, char **argv)"),
    ("execve", "int4 execve(char *path, char **argv, char **envp)"),
    ("execvp", "int4 execvp(char *file, char **argv)"),
    ("getpid", "int4 getpid(void)"),
    ("sleep", "uint4 sleep(uint4 seconds)"),
    ("usleep", "int4 usleep(uint4 usec)"),
    ("getcwd", "char * getcwd(char *buf, {size_t} size)"),
    ("chdir", "int4 chdir(char *path)"),
    // math
    ("pow", "float8 pow(float8 x, float8 y)"),
    ("sqrt", "float8 sqrt(float8 x)"),
    ("fabs", "float8 fabs(float8 x)"),
    ("floor", "float8 floor(float8 x)"),
    ("ceil", "float8 ceil(float8 x)"),
    ("sin", "float8 sin(float8 x)"),
    ("cos", "float8 cos(float8 x)"),
    ("powf", "float4 powf(float4 x, float4 y)"),
    ("sqrtf", "float4 sqrtf(float4 x)"),
    ("fabsf", "float4 fabsf(float4 x)"),
    ("floorf", "float4 floorf(float4 x)"),
    ("ceilf", "float4 ceilf(float4 x)"),
    ("sinf", "float4 sinf(float4 x)"),
    ("cosf", "float4 cosf(float4 x)"),
    ("tan", "float8 tan(float8 x)"),
    ("tanf", "float4 tanf(float4 x)"),
    ("asin", "float8 asin(float8 x)"),
    ("asinf", "float4 asinf(float4 x)"),
    ("acos", "float8 acos(float8 x)"),
    ("acosf", "float4 acosf(float4 x)"),
    ("atan", "float8 atan(float8 x)"),
    ("atanf", "float4 atanf(float4 x)"),
    ("sinh", "float8 sinh(float8 x)"),
    ("sinhf", "float4 sinhf(float4 x)"),
    ("cosh", "float8 cosh(float8 x)"),
    ("coshf", "float4 coshf(float4 x)"),
    ("tanh", "float8 tanh(float8 x)"),
    ("tanhf", "float4 tanhf(float4 x)"),
    ("asinh", "float8 asinh(float8 x)"),
    ("asinhf", "float4 asinhf(float4 x)"),
    ("acosh", "float8 acosh(float8 x)"),
    ("acoshf", "float4 acoshf(float4 x)"),
    ("atanh", "float8 atanh(float8 x)"),
    ("atanhf", "float4 atanhf(float4 x)"),
    ("exp", "float8 exp(float8 x)"),
    ("expf", "float4 expf(float4 x)"),
    ("exp2", "float8 exp2(float8 x)"),
    ("exp2f", "float4 exp2f(float4 x)"),
    ("expm1", "float8 expm1(float8 x)"),
    ("expm1f", "float4 expm1f(float4 x)"),
    ("log", "float8 log(float8 x)"),
    ("logf", "float4 logf(float4 x)"),
    ("log2", "float8 log2(float8 x)"),
    ("log2f", "float4 log2f(float4 x)"),
    ("log10", "float8 log10(float8 x)"),
    ("log10f", "float4 log10f(float4 x)"),
    ("log1p", "float8 log1p(float8 x)"),
    ("log1pf", "float4 log1pf(float4 x)"),
    ("logb", "float8 logb(float8 x)"),
    ("logbf", "float4 logbf(float4 x)"),
    ("cbrt", "float8 cbrt(float8 x)"),
    ("cbrtf", "float4 cbrtf(float4 x)"),
    ("round", "float8 round(float8 x)"),
    ("roundf", "float4 roundf(float4 x)"),
    ("trunc", "float8 trunc(float8 x)"),
    ("truncf", "float4 truncf(float4 x)"),
    ("rint", "float8 rint(float8 x)"),
    ("rintf", "float4 rintf(float4 x)"),
    ("nearbyint", "float8 nearbyint(float8 x)"),
    ("nearbyintf", "float4 nearbyintf(float4 x)"),
    ("erf", "float8 erf(float8 x)"),
    ("erff", "float4 erff(float4 x)"),
    ("erfc", "float8 erfc(float8 x)"),
    ("erfcf", "float4 erfcf(float4 x)"),
    ("tgamma", "float8 tgamma(float8 x)"),
    ("tgammaf", "float4 tgammaf(float4 x)"),
    ("lgamma", "float8 lgamma(float8 x)"),
    ("lgammaf", "float4 lgammaf(float4 x)"),
    ("atan2", "float8 atan2(float8 x, float8 y)"),
    ("atan2f", "float4 atan2f(float4 x, float4 y)"),
    ("fmod", "float8 fmod(float8 x, float8 y)"),
    ("fmodf", "float4 fmodf(float4 x, float4 y)"),
    ("remainder", "float8 remainder(float8 x, float8 y)"),
    ("remainderf", "float4 remainderf(float4 x, float4 y)"),
    ("hypot", "float8 hypot(float8 x, float8 y)"),
    ("hypotf", "float4 hypotf(float4 x, float4 y)"),
    ("copysign", "float8 copysign(float8 x, float8 y)"),
    ("copysignf", "float4 copysignf(float4 x, float4 y)"),
    ("fdim", "float8 fdim(float8 x, float8 y)"),
    ("fdimf", "float4 fdimf(float4 x, float4 y)"),
    ("fmax", "float8 fmax(float8 x, float8 y)"),
    ("fmaxf", "float4 fmaxf(float4 x, float4 y)"),
    ("fmin", "float8 fmin(float8 x, float8 y)"),
    ("fminf", "float4 fminf(float4 x, float4 y)"),
    ("nextafter", "float8 nextafter(float8 x, float8 y)"),
    ("nextafterf", "float4 nextafterf(float4 x, float4 y)"),
    ("fma", "float8 fma(float8 x, float8 y, float8 z)"),
    ("ldexp", "float8 ldexp(float8 x, int4 exponent)"),
    ("scalbn", "float8 scalbn(float8 x, int4 exponent)"),
    ("frexp", "float8 frexp(float8 x, int4 *exponent)"),
    ("modf", "float8 modf(float8 x, float8 *whole)"),
    ("sincos", "void sincos(float8 x, float8 *sine, float8 *cosine)"),
    ("lround", "{long} lround(float8 x)"),
    ("lrint", "{long} lrint(float8 x)"),
    ("llround", "int8 llround(float8 x)"),
    ("llrint", "int8 llrint(float8 x)"),
    ("fmaf", "float4 fmaf(float4 x, float4 y, float4 z)"),
    ("ldexpf", "float4 ldexpf(float4 x, int4 exponent)"),
    ("scalbnf", "float4 scalbnf(float4 x, int4 exponent)"),
    ("frexpf", "float4 frexpf(float4 x, int4 *exponent)"),
    ("modff", "float4 modff(float4 x, float4 *whole)"),
    ("sincosf", "void sincosf(float4 x, float4 *sine, float4 *cosine)"),
    ("lroundf", "{long} lroundf(float4 x)"),
    ("lrintf", "{long} lrintf(float4 x)"),
    ("llroundf", "int8 llroundf(float4 x)"),
    ("llrintf", "int8 llrintf(float4 x)"),
    ("strtof", "float4 strtof(char *s, char **end)"),
    // pthread (basics)
    ("pthread_create", "int4 pthread_create(void *thread, void *attr, void *start, void *arg)"),
    ("pthread_mutex_lock", "int4 pthread_mutex_lock(void *mutex)"),
    ("pthread_mutex_unlock", "int4 pthread_mutex_unlock(void *mutex)"),
    // assert / error helpers
    ("__assert_fail", "void __assert_fail(char *assertion, char *file, uint4 line, char *fn)"),
    // stdio (more)
    ("vsprintf", "int4 vsprintf(char *str, char *fmt, void *ap)"),
    ("fileno", "int4 fileno(void *stream)"),
    ("ungetc", "int4 ungetc(int4 c, void *stream)"),
    ("fseeko", "int4 fseeko(void *stream, {off_t} off, int4 whence)"),
    ("ftello", "{off_t} ftello(void *stream)"),
    ("getline", "{ssize_t} getline(char **line, {size_t} *n, void *stream)"),
    ("getdelim", "{ssize_t} getdelim(char **line, {size_t} *n, int4 delim, void *stream)"),
    // string / memory (more)
    ("strsep", "char * strsep(char **stringp, char *delim)"),
    ("strtok_r", "char * strtok_r(char *str, char *delim, char **saveptr)"),
    ("strlcpy", "{size_t} strlcpy(char *dst, char *src, {size_t} size)"),
    ("strlcat", "{size_t} strlcat(char *dst, char *src, {size_t} size)"),
    ("memccpy", "void * memccpy(void *dst, void *src, int4 c, {size_t} n)"),
    ("strcasestr", "char * strcasestr(char *haystack, char *needle)"),
    ("memrchr", "void * memrchr(void *s, int4 c, {size_t} n)"),
    // stdlib (more)
    ("strtoll", "{long} strtoll(char *s, char **end, int4 base)"),
    ("strtoull", "{ulong} strtoull(char *s, char **end, int4 base)"),
    ("mkstemp", "int4 mkstemp(char *template)"),
    ("getopt", "int4 getopt(int4 argc, char **argv, char *optstring)"),
    ("setlocale", "char * setlocale(int4 category, char *locale)"),
    ("putenv", "int4 putenv(char *entry)"),
    ("unsetenv", "int4 unsetenv(char *name)"),
    // unistd / files (more)
    ("fcntl", "int4 fcntl(int4 fd, int4 cmd, ...)"),
    ("fcntl64", "int4 fcntl64(int4 fd, int4 cmd, ...)"),
    ("ioctl", "int4 ioctl(int4 fd, {ulong} request, ...)"),
    ("stat", "int4 stat(char *path, void *buf)"),
    ("fstat", "int4 fstat(int4 fd, void *buf)"),
    ("lstat", "int4 lstat(char *path, void *buf)"),
    ("mmap", "void * mmap(void *addr, {size_t} length, int4 prot, int4 flags, int4 fd, {long} offset)"),
    ("munmap", "int4 munmap(void *addr, {size_t} length)"),
    ("mprotect", "int4 mprotect(void *addr, {size_t} length, int4 prot)"),
    ("readlink", "{ssize_t} readlink(char *path, char *buf, {size_t} size)"),
    ("symlink", "int4 symlink(char *target, char *linkpath)"),
    ("kill", "int4 kill(int4 pid, int4 sig)"),
    ("waitpid", "int4 waitpid(int4 pid, void *status, int4 options)"),
    ("signal", "void * signal(int4 signum, void *handler)"),
    ("getuid", "uint4 getuid(void)"),
    ("geteuid", "uint4 geteuid(void)"),
    ("socket", "int4 socket(int4 domain, int4 type, int4 protocol)"),
    ("connect", "int4 connect(int4 fd, void *addr, uint4 addrlen)"),
    ("send", "{ssize_t} send(int4 fd, void *buf, {size_t} n, int4 flags)"),
    ("recv", "{ssize_t} recv(int4 fd, void *buf, {size_t} n, int4 flags)"),
    // sockets (more): a callee without a prototype takes whatever its argument registers held, so `listen(fd, 64)`
    // read `listen(fd, 0x40, 0x281b0)` from a leftover third register
    ("bind", "int4 bind(int4 fd, void *addr, uint4 addrlen)"),
    ("listen", "int4 listen(int4 fd, int4 backlog)"),
    ("accept", "int4 accept(int4 fd, void *addr, uint4 *addrlen)"),
    ("accept4", "int4 accept4(int4 fd, void *addr, uint4 *addrlen, int4 flags)"),
    ("shutdown", "int4 shutdown(int4 fd, int4 how)"),
    ("setsockopt", "int4 setsockopt(int4 fd, int4 level, int4 name, void *value, uint4 length)"),
    ("getsockopt", "int4 getsockopt(int4 fd, int4 level, int4 name, void *value, uint4 *length)"),
    ("getsockname", "int4 getsockname(int4 fd, void *addr, uint4 *addrlen)"),
    ("getpeername", "int4 getpeername(int4 fd, void *addr, uint4 *addrlen)"),
    ("socketpair", "int4 socketpair(int4 domain, int4 type, int4 protocol, int4 *fds)"),
    ("sendto", "{ssize_t} sendto(int4 fd, void *buf, {size_t} n, int4 flags, void *addr, uint4 addrlen)"),
    ("recvfrom", "{ssize_t} recvfrom(int4 fd, void *buf, {size_t} n, int4 flags, void *addr, uint4 *addrlen)"),
    ("sendmsg", "{ssize_t} sendmsg(int4 fd, void *msg, int4 flags)"),
    ("recvmsg", "{ssize_t} recvmsg(int4 fd, void *msg, int4 flags)"),
    // Not getaddrinfo/freeaddrinfo: an untyped `void *` list reads as casts on every field access, and their
    // argument counts come out right without one.
    ("gai_strerror", "char * gai_strerror(int4 code)"),
    ("inet_ntop", "char * inet_ntop(int4 af, void *src, char *dst, uint4 size)"),
    ("inet_pton", "int4 inet_pton(int4 af, char *src, void *dst)"),
    ("inet_addr", "uint4 inet_addr(char *cp)"),
    ("poll", "int4 poll(void *fds, {ulong} nfds, int4 timeout)"),
    ("select", "int4 select(int4 nfds, void *readfds, void *writefds, void *exceptfds, void *timeout)"),
    // POSIX typedef-sized I/O and time (off_t/time_t/mode_t/pid_t widths via placeholders)
    ("lseek", "{off_t} lseek(int4 fd, {off_t} offset, int4 whence)"),
    ("pread", "{ssize_t} pread(int4 fd, void *buf, {size_t} n, {off_t} offset)"),
    ("pwrite", "{ssize_t} pwrite(int4 fd, void *buf, {size_t} n, {off_t} offset)"),
    ("time", "{time_t} time({time_t} *tloc)"),
    ("mktime", "{time_t} mktime(void *tm)"),
    ("difftime", "float8 difftime({time_t} end, {time_t} start)"),
    ("getppid", "{pid_t} getppid(void)"),
    ("openat", "int4 openat(int4 dirfd, char *path, int4 flags, ...)"),
    ("openat64", "int4 openat64(int4 dirfd, char *path, int4 flags, ...)"),
    ("creat", "int4 creat(char *path, {mode_t} mode)"),
    ("umask", "{mode_t} umask({mode_t} mask)"),
    ("chmod", "int4 chmod(char *path, {mode_t} mode)"),
    ("fchmod", "int4 fchmod(int4 fd, {mode_t} mode)"),
    // C++ runtime (Itanium ABI)
    ("_Znwm", "void * _Znwm({size_t} size)"),
    ("_Znam", "void * _Znam({size_t} size)"),
    ("_ZdlPv", "void _ZdlPv(void *p)"),
    ("_ZdaPv", "void _ZdaPv(void *p)"),
    ("__cxa_throw", "void __cxa_throw(void *thrown, void *type, void *destructor)"),
    ("__cxa_begin_catch", "void * __cxa_begin_catch(void *exception)"),
    ("__cxa_end_catch", "void __cxa_end_catch(void)"),
    ("__cxa_atexit", "int4 __cxa_atexit(void *fn, void *arg, void *dso)"),
    ("__cxa_guard_acquire", "int4 __cxa_guard_acquire(void *guard)"),
    ("__cxa_guard_release", "void __cxa_guard_release(void *guard)"),
    ("__stack_chk_fail", "void __stack_chk_fail(void)"),
    ("__errno_location", "int4 * __errno_location(void)"),
    // Win32 (common)
    ("GetProcAddress", "void * GetProcAddress(void *module, char *name)"),
    ("LoadLibraryA", "void * LoadLibraryA(char *name)"),
    ("GetModuleHandleA", "void * GetModuleHandleA(char *name)"),
    ("VirtualAlloc", "void * VirtualAlloc(void *addr, {size_t} size, uint4 type, uint4 protect)"),
    ("VirtualProtect", "int4 VirtualProtect(void *addr, {size_t} size, uint4 protect, uint4 *old)"),
    ("WriteFile", "int4 WriteFile(void *file, void *buf, uint4 n, uint4 *written, void *overlapped)"),
    ("ReadFile", "int4 ReadFile(void *file, void *buf, uint4 n, uint4 *read, void *overlapped)"),
    ("CloseHandle", "int4 CloseHandle(void *handle)"),
    ("GetLastError", "uint4 GetLastError(void)"),
    ("ExitProcess", "void ExitProcess(uint4 exit_code)"),
    ("MessageBoxA", "int4 MessageBoxA(void *wnd, char *text, char *caption, uint4 type)"),
];

/// Library functions whose names are ordinary words that programs give functions of their own (`logf("level %d", n)`):
/// their prototypes are for functions known to be the library's only.
const COMMON_NAMES: &[&str] = &["exp", "log", "logb", "logf", "remainder", "round", "trunc"];

/// How the image's code passes floating-point values to functions, which its architecture alone does not say.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FloatAbi {
    /// As the selected compiler specification has it: in float registers where there are any for it.
    #[default]
    Specification,
    /// In core registers (soft-float 32-bit ARM, and `softfp`).
    CoreRegisters,
    /// Not known, or in a way the specification has no model for: a prototype with a float would name the wrong
    /// registers, so none is given and the call site decides.
    Unknown,
}

/// The C prototype for a well-known library function, spelled with `name` as the function's name so it binds to
/// a symbol registered under that exact name. `None` when the name is not one rampage carries a prototype for, or
/// is not a plain C identifier (so it cannot be parsed). The library function is matched after stripping a leading
/// underscore. Non-identifier stub spellings require address-based binding rather than this helper.
/// This legacy helper assumes LP64. Use `Decompiler::c_prototype` for the selected target's widths.
pub fn c_prototype(name: &str) -> Option<String> {
    render_prototype(name, DataOrganization { pointer: 8, int: 4, long: 8 }, false, false)
}

/// The BSD socket calls in `C_PROTOTYPES`. Winsock exports the same names as `WSAAPI` (`__stdcall`) with a
/// pointer-sized `SOCKET` and `int` lengths, so the POSIX spellings would mistype them on Windows.
fn is_socket_call(name: &str) -> bool {
    matches!(
        name.trim_start_matches('_'),
        "socket"
            | "connect"
            | "send"
            | "recv"
            | "bind"
            | "listen"
            | "accept"
            | "accept4"
            | "shutdown"
            | "setsockopt"
            | "getsockopt"
            | "getsockname"
            | "getpeername"
            | "socketpair"
            | "sendto"
            | "recvfrom"
            | "sendmsg"
            | "recvmsg"
            | "gai_strerror"
            | "inet_ntop"
            | "inet_pton"
            | "inet_addr"
            | "poll"
            | "select"
    )
}

fn render_prototype(name: &str, sizes: DataOrganization, cdecl: bool, darwin: bool) -> Option<String> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    let find = |key: &str| C_PROTOTYPES.iter().find(|(known, _)| *known == key);
    // Prefer an exact match (so names that really start with an underscore, like `_exit`, resolve), then fall
    // back to the stripped spelling (so a Mach-O `_puts` stub matches `puts`).
    let bare = name.trim_start_matches('_');
    let (known, decl) = find(name).or_else(|| find(bare))?;
    // Darwin's off_t is always 64-bit. Elsewhere the exported `lseek`/`pread`/`fseeko` take a `long`:
    // 32-bit glibc and bionic name their 64-bit variants `*64`, and the MSVC CRT's `_lseek` takes `long`.
    let off_t = if darwin { 8 } else { sizes.long };
    // The stored declaration spells the canonical name; substitute the actual symbol name so it binds to it.
    // With its parenthesis: `{time_t} time(` has the name in the type as well.
    let decl = decl
        .replacen(&format!("{known}("), &format!("{name}("), 1)
        .replace("{size_t}", &format!("uint{}", sizes.pointer))
        .replace("{ssize_t}", &format!("int{}", sizes.pointer))
        .replace("{long}", &format!("int{}", sizes.long))
        .replace("{ulong}", &format!("uint{}", sizes.long))
        .replace("{off_t}", &format!("int{off_t}"))
        // time_t is `long` on Linux and Darwin alike, so 32-bit on i386 and armv7 Darwin too.
        .replace("{time_t}", &format!("int{}", sizes.long))
        // Darwin's mode_t is `__uint16_t`; everywhere else it is a 32-bit unsigned.
        .replace("{mode_t}", if darwin { "uint2" } else { "uint4" })
        .replace("{pid_t}", "int4");
    let convention = if cdecl { "__cdecl " } else { "" };
    Some(format!("extern {convention}{decl};"))
}

#[repr(C)]
struct Opaque {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn rampage_decomp_open(
        sleighhome: *const c_char,
        langid: *const c_char,
        nseg: usize,
        bases: *const u64,
        ptrs: *const *const u8,
        lens: *const usize,
        sizes: *const u64,
        readable: *const u8,
        executable: *const u8,
        writable: *const u8,
    ) -> *mut Opaque;
    fn rampage_decomp_add_symbol(handle: *mut Opaque, addr: u64, name: *const c_char);
    fn rampage_decomp_symbol(handle: *mut Opaque, addr: u64, name: *const c_char) -> *const c_char;
    fn rampage_decomp_import(
        handle: *mut Opaque,
        slot: u64,
        target: u64,
        has_target: u8,
        name: *const c_char,
    ) -> *const c_char;
    fn rampage_decomp_prototype(
        handle: *mut Opaque,
        addr: u64,
        indirect: u8,
        runtime: u8,
        text: *const c_char,
    ) -> *const c_char;
    fn rampage_decomp_noreturn(handle: *mut Opaque, addr: u64, indirect: u8) -> *const c_char;
    fn rampage_decomp_tail_call(handle: *mut Opaque, site: u64) -> *const c_char;
    fn rampage_decomp_called_functions(handle: *mut Opaque, entries: *const u64, count: usize) -> *const c_char;
    fn rampage_decomp_separate_functions(handle: *mut Opaque, entries: *const u64, count: usize) -> *const c_char;
    fn rampage_decomp_switch_helper(handle: *mut Opaque, addr: u64, kind: u32) -> *const c_char;
    fn rampage_decomp_final_calls(handle: *mut Opaque, sites: *const u64, count: usize) -> *const c_char;
    fn rampage_decomp_slot_jumps(handle: *mut Opaque, sites: *const u64, count: usize) -> *const c_char;
    fn rampage_decomp_call_targets(
        handle: *mut Opaque,
        stubs: *const u64,
        stub_count: usize,
        sites: *const u64,
        site_count: usize,
    ) -> *const c_char;
    fn rampage_decomp_resumes(handle: *mut Opaque, sites: *const u64, count: usize) -> *const c_char;
    fn rampage_decomp_switch_cases(handle: *mut Opaque, words: *const u64, count: usize) -> *const c_char;
    fn rampage_decomp_system_call_registers(
        handle: *mut Opaque,
        number: *const c_char,
        arguments: *const c_char,
        result: *const c_char,
        error: *const c_char,
        clobbered: *const c_char,
        stack: u32,
    ) -> *const c_char;
    fn rampage_decomp_system_call(
        handle: *mut Opaque,
        text: *const c_char,
        most: u32,
        numbered: u8,
        no_return: u8,
        sites: *const u64,
        count: usize,
    ) -> *const c_char;
    fn rampage_decomp_far_jumps(handle: *mut Opaque, sites: *const u64, count: usize) -> *const c_char;
    fn rampage_decomp_data_name(handle: *mut Opaque, addr: u64, name: *const c_char, addressed: u8) -> *const c_char;
    fn rampage_decomp_strings(
        handle: *mut Opaque,
        pairs: *const u64,
        count: usize,
        integers: u8,
        integer_floor: u64,
    ) -> *const c_char;
    fn rampage_decomp_pointer_table(
        handle: *mut Opaque,
        addr: u64,
        slots: u32,
        code: u8,
        name: *const c_char,
    ) -> *const c_char;
    fn rampage_decomp_data_region(handle: *mut Opaque, first: u64, last: u64, prefix: *const c_char) -> *const c_char;
    fn rampage_decomp_volatile_range(handle: *mut Opaque, first: u64, last: u64) -> *const c_char;
    fn rampage_decomp_read_only_range(handle: *mut Opaque, first: u64, last: u64, read_only: u8) -> *const c_char;
    fn rampage_decomp_callee_inference(handle: *mut Opaque, effects: u8, prototypes: u8) -> *const c_char;
    fn rampage_decomp_fold_read_only(handle: *mut Opaque, enabled: u8) -> *const c_char;
    fn rampage_decomp_parameter_evidence(handle: *mut Opaque, enabled: u8) -> *const c_char;
    fn rampage_decomp_float_registers(handle: *mut Opaque, enabled: u8) -> *const c_char;
    fn rampage_decomp_core_register_floats(handle: *mut Opaque) -> *const c_char;
    fn rampage_decomp_mode_flags(handle: *mut Opaque, flags: u32);
    fn rampage_decomp_result_register(handle: *mut Opaque, entry: u64, name: *const c_char) -> *const c_char;
    fn rampage_decomp_ignored_result(handle: *mut Opaque, entry: u64, name: *const c_char) -> *const c_char;
    fn rampage_decomp_class_parameter(
        handle: *mut Opaque,
        entry: u64,
        space: *const c_char,
        offset: u64,
        size: u32,
        name: *const c_char,
        class_size: u32,
        offsets: *const u32,
        sizes: *const u32,
        kinds: *const u32,
        targets: *const *const c_char,
        count: usize,
    ) -> *const c_char;
    fn rampage_decomp_default_prototype(handle: *mut Opaque, model: *const c_char) -> *const c_char;
    fn rampage_decomp_entry_registers(
        handle: *mut Opaque,
        address: *const c_char,
        constant: *const c_char,
        value: u64,
    ) -> *const c_char;
    fn rampage_decomp_stub_register(
        handle: *mut Opaque,
        name: *const c_char,
        value: u64,
        entries: *const u64,
        count: usize,
    ) -> *const c_char;
    fn rampage_decomp_virtual_table(
        handle: *mut Opaque,
        address: u64,
        complete: u64,
        offset: i64,
        slots: *const u64,
        count: usize,
        truncated: u8,
        types: *const c_char,
        types_length: usize,
    ) -> *const c_char;
    fn rampage_decomp_virtual_name(handle: *mut Opaque, address: u64, name: *const c_char) -> *const c_char;
    fn rampage_decomp_global(handle: *mut Opaque, addr: u64, text: *const c_char) -> *const c_char;
    fn rampage_decomp_parse_c(handle: *mut Opaque, text: *const c_char) -> *const c_char;
    fn rampage_decomp_error(handle: *mut Opaque) -> *const c_char;
    fn rampage_decomp_import_target(handle: *mut Opaque, slot: u64) -> u64;
    fn rampage_decomp_data_organization(handle: *mut Opaque, pointer: *mut i32, int: *mut i32, long: *mut i32);
    fn rampage_decomp_set_modes(
        handle: *mut Opaque,
        count: usize,
        addresses: *const u64,
        thumb: *const u8,
    ) -> *const c_char;
    fn rampage_decomp_function(handle: *mut Opaque, addr: u64, name: *const c_char, thumb: u8) -> *mut c_char;
    fn rampage_decomp_set_time_limit(handle: *mut Opaque, milliseconds: u64);
    fn rampage_decomp_argument_search(handle: *mut Opaque, mode: u8, milliseconds: u64);
    fn rampage_decomp_usable(handle: *mut Opaque) -> u8;
    fn rampage_decomp_free_string(text: *mut c_char);
    fn rampage_decomp_token_count(handle: *mut Opaque) -> usize;
    fn rampage_decomp_token_span(handle: *mut Opaque, index: usize, start: *mut usize, end: *mut usize) -> u8;
    fn rampage_decomp_results(handle: *mut Opaque) -> *const c_char;
    fn rampage_decomp_token(
        handle: *mut Opaque,
        index: usize,
        kind: *mut *const c_char,
        address: *mut u64,
        has_address: *mut u8,
    ) -> *const c_char;
    fn rampage_decomp_close(handle: *mut Opaque);
}

/// A segment of program bytes placed at a virtual address. Non-writable segments are treated as read-only, so
/// the decompiler can fold their contents (strings, constant pointers) into its output.
pub struct Segment<'a> {
    pub base: u64,
    pub bytes: &'a [u8],
    pub writable: bool,
}

/// An explicit mapping. Bytes beyond `bytes` up to `size` are declared zero-fill, not missing file data.
pub struct MemoryRegion<'a> {
    pub base: u64,
    pub bytes: &'a [u8],
    pub size: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

fn native_address_highest(width: Option<rampage_arch::TargetWidth>) -> Result<u64, Error> {
    width
        .map(rampage_arch::TargetWidth::highest_address)
        .ok_or_else(|| Error::Ghidra("native machine address bounds are unavailable".to_owned()))
}

fn validate_regions(highest: u64, regions: &[MemoryRegion]) -> Result<(), Error> {
    if regions.len() > 4096 {
        return Err(Error::Ghidra("memory region limit exceeded (4096)".to_owned()));
    }
    let mut ranges = Vec::with_capacity(regions.len());
    for region in regions {
        if region.size == 0 || region.bytes.len() as u64 > region.size {
            return Err(Error::Ghidra("invalid memory region size".to_owned()));
        }
        let last = region
            .base
            .checked_add(region.size - 1)
            .ok_or_else(|| Error::Ghidra("memory region overflows address space".to_owned()))?;
        if last > highest {
            return Err(Error::Ghidra("memory region exceeds the target address space".to_owned()));
        }
        ranges.push((region.base, last));
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|pair| pair[0].1 >= pair[1].0) {
        return Err(Error::Ghidra("overlapping decompiler memory regions".to_owned()));
    }
    Ok(())
}

#[derive(Debug)]
pub enum Error {
    /// No Ghidra specification maps to this architecture.
    UnsupportedArch(Arch),
    /// A Ghidra install was not found; set `GHIDRA_INSTALL_DIR`.
    NoSleighHome,
    /// Ghidra reported a problem while setting up or decompiling.
    Ghidra(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Error::UnsupportedArch(arch) => write!(f, "no decompiler specification for {arch:?}"),
            Error::NoSleighHome => {
                write!(f, "no Ghidra install found; set GHIDRA_INSTALL_DIR to one containing Ghidra/Processors")
            }
            Error::Ghidra(message) => write!(f, "decompiler: {message}"),
        }
    }
}

impl std::error::Error for Error {}

/// A decompiler over one program's executable segments.
pub struct Decompiler {
    handle: *mut Opaque,
    arch: Arch,
    data_organization: DataOrganization,
    language_id: String,
    address_highest: u64,
    float_abi: FloatAbi,
}

/// An MSVC vftable, for naming and typing virtual calls (see [`Decompiler::add_virtual_table`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtualTable {
    /// Address of slot 0.
    pub address: u64,
    /// Identifies the complete class the table belongs to (its RTTI type descriptor address).
    pub complete: u64,
    /// Offset of the vfptr pointing here in the complete object.
    pub offset: i64,
    pub slots: Vec<u64>,
    /// Later slots exist that `slots` leaves out.
    pub truncated: bool,
    /// Type names whose pointers point at an object whose vfptr at offset 0 is this table.
    pub types: Vec<String>,
}

/// Register values known at every function's entry (see [`Decompiler::set_entry_registers`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryRegisters {
    /// The register that holds the function's own address on entry (MIPS `t9`).
    pub address: Option<String>,
    /// A register and the constant it holds on entry (MIPS `gp` and the image's `_gp`).
    pub constant: Option<(String, u64)>,
}

/// A class `recover_classes` grouped parameters into: its shared structure.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct ClassLayout {
    pub name: String,
    pub size: u32,
    pub fields: Vec<results::PointeeField>,
}

/// One parameter grouped into a class: its function's entry and its storage (address space name, offset, size).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Deserialize, serde::Serialize)]
pub struct ClassMember {
    pub entry: u64,
    pub space: String,
    pub offset: u64,
    pub size: u32,
}

/// A class `recover_classes` found, once, with every parameter typed with it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct ClassRecord {
    pub class: ClassLayout,
    pub members: Vec<ClassMember>,
}

/// The cases of one switch, for [`Decompiler::set_switch_cases`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SwitchCases {
    /// The entry of the function it is in.
    pub function: u64,
    /// The indirect jump.
    pub jump: u64,
    /// Something bounds the index, so that these are all entries of the table. The C warns of the others.
    pub bounded: bool,
    /// The target of each table entry in table order, or the jump's own address for an entry that is no case.
    pub targets: Vec<u64>,
}

/// Where an operating system's calls take and return values, by the names the processor's specification gives the
/// registers; lists are separated by spaces.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemCallRegisters {
    pub number: String,
    pub arguments: String,
    pub result: String,
    /// The register that is set if the call failed; empty where the result says so.
    pub error: String,
    /// What the kernel destroys besides `result` and `error`. It keeps all others.
    pub clobbered: String,
    /// Where further arguments lie, from the stack pointer; 0 if none do.
    pub stack: u32,
}

/// One of the operating system's calls and the instructions that make it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemCall {
    /// A C declaration.
    pub declaration: String,
    /// The arguments it has at most, if the declaration ends with `...`; 0 for as many as there may be.
    pub most: u32,
    /// The first parameter is the call's number.
    pub numbered: bool,
    pub no_return: bool,
    pub sites: Vec<u64>,
}

/// What the decompiler infers about a function's direct callees before decompiling it. Off by default: Ghidra then
/// takes each callee's effects from the calling convention and its parameters from each call site alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalleeInference {
    /// Marks the call-clobbered registers that a callee (with everything it calls) provably never writes as
    /// preserved across calls to it, so a caller keeping a value there across the call (interprocedural register
    /// allocation: GCC `-fipa-ra`, LLVM IPRA) keeps its argument. A callee with an indirect call or jump, a
    /// supervisor call, recursion or undecodable code keeps the convention's effects.
    pub register_effects: bool,
    /// Locks each callee's parameters, as its own decompilation recovers them, leaves first (Ghidra's Decompiler
    /// Parameter ID), so `f(g(x))` and arguments passed through untouched are not lost at call sites. The return
    /// stays unlocked: a locked callee return can cost a caller its own recovered return. A callee is locked
    /// when what it reaches is at most 64 functions, none with an indirect call or jump, a supervisor call (`svc`),
    /// a branch into another function or a recursive cycle, and a decompilation sees its direct callees locked
    /// while what they reach together stays within 64. Every verdict depends only on the callee, so the engine
    /// keeps them, and the output never depends on what was decompiled before.
    pub prototypes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub text: String,
    pub kind: String,
    pub address: Option<u64>,
    pub span: Option<(usize, usize)>,
}

// SAFETY: the handle is only ever used while holding FFI_LOCK, so it is touched by one thread at a time.
unsafe impl Send for Decompiler {}

impl Decompiler {
    pub fn structured_result(&self) -> Result<StructuredResult, Error> {
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid handle under FFI_LOCK; JSON is owned by the handle until its next decompilation.
        let text = unsafe { rampage_decomp_results(self.handle) };
        if text.is_null() {
            return Err(Error::Ghidra("no successful structured decompilation result".to_owned()));
        }
        parse_results(&unsafe { CStr::from_ptr(text) }.to_string_lossy())
    }
    /// Registers a typed global; overlaps are rejected rather than replacing another symbol.
    pub fn add_global(&mut self, address: u64, declaration: &str) -> Result<(), Error> {
        self.valid_address(address)?;
        let declaration = CString::new(declaration).map_err(|_| Error::Ghidra("global contains NUL".to_owned()))?;
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: checked address, valid handle and C declaration throughout the serialized call.
        ffi_result(unsafe { rampage_decomp_global(self.handle, address, declaration.as_ptr()) })
    }
    /// Copies address-linked semantic tokens from the most recent successful decompilation.
    pub fn tokens(&self) -> Vec<Token> {
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid handle under FFI_LOCK; indices remain valid while the lock is held.
        let count = unsafe { rampage_decomp_token_count(self.handle) };
        (0..count)
            .filter_map(|index| {
                let (mut kind, mut address, mut present) = (std::ptr::null(), 0, 0);
                let text = unsafe { rampage_decomp_token(self.handle, index, &mut kind, &mut address, &mut present) };
                if text.is_null() || kind.is_null() {
                    return None;
                }
                let (mut start, mut end) = (0, 0);
                let span = unsafe { rampage_decomp_token_span(self.handle, index, &mut start, &mut end) };
                Some(Token {
                    text: unsafe { CStr::from_ptr(text) }.to_string_lossy().into_owned(),
                    kind: unsafe { CStr::from_ptr(kind) }.to_string_lossy().into_owned(),
                    address: (present != 0).then_some(address),
                    span: (span != 0).then_some((start, end)),
                })
            })
            .collect()
    }
    /// Returns the registered import target, including an external-only address reserved outside the image.
    pub fn import_target(&self, slot: u64) -> Option<u64> {
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: read-only query over a valid handle under the global FFI lock.
        let target = unsafe { rampage_decomp_import_target(self.handle, slot) };
        (target != 0).then_some(target)
    }
    /// Highest admitted code-space byte: the machine width, or a pilot's verified translator code space.
    pub fn address_highest(&self) -> u64 {
        self.address_highest
    }

    fn valid_address(&self, address: u64) -> Result<(), Error> {
        if address > self.address_highest {
            return Err(Error::Ghidra("address exceeds target width".to_owned()));
        }
        Ok(())
    }

    /// Registers or updates a function's display name, independent of its signature identity.
    pub fn set_symbol(&mut self, address: u64, name: &str) -> Result<(), Error> {
        self.valid_address(address)?;
        let name = CString::new(name).map_err(|_| Error::Ghidra("symbol contains NUL".to_owned()))?;
        if name.as_bytes().is_empty() {
            return Err(Error::Ghidra("empty symbol".to_owned()));
        }
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: handle, name and address are valid throughout this serialized call.
        ffi_result(unsafe { rampage_decomp_symbol(self.handle, address, name.as_ptr()) })
    }

    /// Binds an import slot to a known stub or an external-only function. Slot bytes are not interpreted as code.
    pub fn add_import(&mut self, slot: u64, target: Option<u64>, name: &str) -> Result<(), Error> {
        self.valid_address(slot)?;
        if let Some(target) = target {
            self.valid_address(target)?;
        }
        let name = CString::new(name).map_err(|_| Error::Ghidra("symbol contains NUL".to_owned()))?;
        if name.as_bytes().is_empty() {
            return Err(Error::Ghidra("empty import name".to_owned()));
        }
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle, checked addresses and a live C string.
        ffi_result(unsafe {
            rampage_decomp_import(self.handle, slot, target.unwrap_or(0), u8::from(target.is_some()), name.as_ptr())
        })
    }

    /// Applies one C signature by address, not by its declaration's name. `indirect` addresses an import slot.
    pub fn apply_prototype(&mut self, address: u64, indirect: bool, declaration: &str) -> Result<(), Error> {
        self.give_prototype(address, indirect, false, declaration)
    }

    /// [`Self::apply_prototype`] for a function known to be the C library's ([`Self::c_prototype`]): calls to `open`,
    /// `openat`, `fcntl` and `ioctl` then take one argument after the fixed ones at most, which a prototype somebody
    /// gave a function of that name does not say.
    pub fn apply_runtime_prototype(&mut self, address: u64, indirect: bool, declaration: &str) -> Result<(), Error> {
        self.give_prototype(address, indirect, true, declaration)
    }

    fn give_prototype(&mut self, address: u64, indirect: bool, runtime: bool, declaration: &str) -> Result<(), Error> {
        self.valid_address(address)?;
        let declaration = CString::new(declaration).map_err(|_| Error::Ghidra("prototype contains NUL".to_owned()))?;
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle and a live C declaration; the returned error belongs to the handle.
        ffi_result(unsafe {
            rampage_decomp_prototype(self.handle, address, u8::from(indirect), u8::from(runtime), declaration.as_ptr())
        })
    }
    /// Marks the registered function at `address` (or, when `indirect`, the import slot's function) as never
    /// returning, so decompiled callers end their control flow at calls to it.
    pub fn set_noreturn(&mut self, address: u64, indirect: bool) -> Result<(), Error> {
        self.valid_address(address)?;
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle and a checked address; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_noreturn(self.handle, address, u8::from(indirect)) })
    }

    /// Treats the direct jump at `site` as a tail call (a call to its target, then a return) instead of flow into
    /// the target, for a target with no code in the image, such as a relocatable object's extern.
    pub fn add_tail_call(&mut self, site: u64) -> Result<(), Error> {
        self.valid_address(site)?;
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle and a checked address; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_tail_call(self.handle, site) })
    }

    /// Says which functions a direct jump from another function calls, by entry in ascending order: a jump to one,
    /// conditional or not, reads as a call and a return (`log("idle"); return;`) rather than as flow into its code.
    /// A jump to any other address, and one to the function's own entry, is followed. Replaces the entries given before.
    pub fn set_called_functions(&mut self, entries: &[u64]) -> Result<(), Error> {
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle; `entries` holds `entries.len()` live addresses for the call; the native side
        // checks them; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_called_functions(self.handle, entries.as_ptr(), entries.len()) })
    }

    /// Says which entries are certain to start a function of their own, in ascending order: a call right before one, made
    /// while the caller's frame is still there, does not return, so the caller's code ends at it. Takes effect with
    /// [`Self::set_called_functions`]. Replaces the entries given before.
    pub fn set_separate_functions(&mut self, entries: &[u64]) -> Result<(), Error> {
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: as in `set_called_functions`.
        ffi_result(unsafe { rampage_decomp_separate_functions(self.handle, entries.as_ptr(), entries.len()) })
    }

    /// Says which call instructions only jump, by address in ascending order (see
    /// [`rampage_arch::Target::far_jumps`]): each is followed as a jump, and nothing after it is taken to return.
    /// Replaces the addresses given before.
    pub fn set_far_jumps(&mut self, sites: &[u64]) -> Result<(), Error> {
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: as in `set_called_functions`.
        ffi_result(unsafe { rampage_decomp_far_jumps(self.handle, sites.as_ptr(), sites.len()) })
    }

    /// Says which calls through a register never return, by address in ascending order: nothing after them is followed.
    /// Which function each calls is left to the analysis to find, which it may only do once it has followed the code
    /// behind the call. Replaces the addresses given before.
    pub fn set_final_calls(&mut self, sites: &[u64]) -> Result<(), Error> {
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: as in `set_called_functions`.
        ffi_result(unsafe { rampage_decomp_final_calls(self.handle, sites.as_ptr(), sites.len()) })
    }

    /// Says which calls through a register only jump to what a slot holds, as pairs of the call and the slot in
    /// ascending order of the first: a MIPS lazy-binding stub calls the dynamic linker, which enters the import and
    /// never comes back to the stub. Replaces the pairs given before.
    pub fn set_slot_jumps(&mut self, sites: &[(u64, u64)]) -> Result<(), Error> {
        let pairs: Vec<u64> = sites.iter().flat_map(|&(site, slot)| [site, slot]).collect();
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: the handle is live, and `pairs` holds two addresses for each of `sites`; the shim copies them.
        ffi_result(unsafe { rampage_decomp_slot_jumps(self.handle, pairs.as_ptr(), sites.len()) })
    }

    /// Says where calls and jumps go, as pairs of addresses in ascending order of the first: `stubs` with the function
    /// each leads to (a PLT entry of a function the image itself defines), and `sites` of calls and jumps through a
    /// register with the function each goes to. They then read as direct ones to that function. Replaces the pairs
    /// given before.
    pub fn set_call_targets(&mut self, stubs: &[(u64, u64)], sites: &[(u64, u64)]) -> Result<(), Error> {
        let flat = |pairs: &[(u64, u64)]| pairs.iter().flat_map(|&(from, to)| [from, to]).collect::<Vec<u64>>();
        let (stub_words, site_words) = (flat(stubs), flat(sites));
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle, and each array holds twice as many words as pairs; the returned error
        // belongs to the handle.
        ffi_result(unsafe {
            rampage_decomp_call_targets(self.handle, stub_words.as_ptr(), stubs.len(), site_words.as_ptr(), sites.len())
        })
    }

    /// Says where each `__builtin_setjmp` resumes: the instruction that puts the stack pointer aside, the call or
    /// branch behind it, to which no path leads but by the first, and the code a `__builtin_longjmp` enters. Behind the
    /// last store between the first two, a branch there if `__builtin_setjmp()` is not 0 is added. Replaces those given
    /// before.
    pub fn set_resumes(&mut self, sites: &[(u64, u64, u64)]) -> Result<(), Error> {
        let words: Vec<u64> = sites.iter().flat_map(|&(save, site, to)| [save, site, to]).collect();
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: as in `set_call_targets`, with three words for each.
        ffi_result(unsafe { rampage_decomp_resumes(self.handle, words.as_ptr(), sites.len()) })
    }

    /// Gives the cases of switches whose table Ghidra may not find or see the end of. They hold where Ghidra finds no table for the jump, or one with other targets. Replaces those given
    /// before, but not in functions decompiled with them.
    pub fn set_switch_cases(&mut self, switches: &[SwitchCases]) -> Result<(), Error> {
        let mut words = Vec::new();
        for SwitchCases { function, jump, bounded, targets } in switches {
            words.extend([*function, *jump, u64::from(*bounded), targets.len() as u64]);
            words.extend(targets);
        }
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: the handle is live and `words` outlives the call, which copies it.
        ffi_result(unsafe { rampage_decomp_switch_cases(self.handle, words.as_ptr(), words.len()) })
    }

    /// Makes instructions that call the operating system read as calls of functions: `sys_write(1,"ready",5)`. Once for
    /// a decompiler, before it decompiles a function that has one.
    pub fn set_system_calls(&mut self, registers: &SystemCallRegisters, calls: &[SystemCall]) -> Result<(), Error> {
        let text = |text: &str| {
            CString::new(text).map_err(|_| Error::Ghidra("a system call's description contains NUL".to_owned()))
        };
        let (number, arguments) = (text(&registers.number)?, text(&registers.arguments)?);
        let (result, error) = (text(&registers.result)?, text(&registers.error)?);
        let clobbered = text(&registers.clobbered)?;
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: the handle is live and locked, and the strings outlive the call, which copies them; the returned
        // error belongs to the handle.
        ffi_result(unsafe {
            rampage_decomp_system_call_registers(
                self.handle,
                number.as_ptr(),
                arguments.as_ptr(),
                result.as_ptr(),
                error.as_ptr(),
                clobbered.as_ptr(),
                registers.stack,
            )
        })?;
        for call in calls {
            let declaration = text(&call.declaration)?;
            // SAFETY: as above, for the text and the call's `sites.len()` addresses.
            ffi_result(unsafe {
                rampage_decomp_system_call(
                    self.handle,
                    declaration.as_ptr(),
                    call.most,
                    u8::from(call.numbered),
                    u8::from(call.no_return),
                    call.sites.as_ptr(),
                    call.sites.len(),
                )
            })?;
        }
        Ok(())
    }

    /// Says that the function at `address` is such a [`rampage_arch::SwitchHelper`]: a call to it reads as
    /// the switch it dispatches.
    pub fn set_switch_helper(&mut self, address: u64, helper: rampage_arch::SwitchHelper) -> Result<(), Error> {
        use rampage_arch::SwitchHelper;
        let kind = match helper {
            SwitchHelper::SignedBytes => 0,
            SwitchHelper::Bytes => 1,
            SwitchHelper::SignedHalves => 2,
            SwitchHelper::Halves => 3,
            SwitchHelper::Words => 4,
        };
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: the handle is live and locked; the shim checks the arguments and the returned error belongs to it.
        ffi_result(unsafe { rampage_decomp_switch_helper(self.handle, address, kind) })
    }

    /// Names the global at a data address that has no typed symbol, so its uses print `name` rather than Ghidra's
    /// default (`iRam20000004`). Only the name: the data type and size stay inferred. With `addressed`, the program's
    /// code makes the address, and a constant equal to it prints as `&name` where it is passed, stored, returned or
    /// compared.
    pub fn set_data_name(&mut self, address: u64, name: &str, addressed: bool) -> Result<(), Error> {
        let name = CString::new(name).map_err(|_| Error::Ghidra("data name contains NUL".to_owned()))?;
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle and a live C string; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_data_name(self.handle, address, name.as_ptr(), u8::from(addressed)) })
    }

    /// Registers known strings, `(address, length)` with the terminator counted and at most 4096 bytes, in one
    /// change: a constant pointing into one prints as the string literal (`f("ready")`) rather than as an integer,
    /// as an argument to a callee without a prototype, a variadic argument or a stored value, while the string's
    /// bytes are read-only; in writable memory it prints as the string's name (`s_ready_20000100`). With
    /// `integer_floor`, a constant from that value up passed where a derived prototype (callee inference) says
    /// pointer-sized integer reads so too, at a string's exact start (`f((uint4)"ready")`); `None` for an image whose
    /// constants are no addresses (one based at zero, where `usleep(5000)` could equal a string's address).
    pub fn add_strings(&mut self, strings: &[(u64, u64)], integer_floor: Option<u64>) -> Result<(), Error> {
        let pairs: Vec<u64> = strings.iter().flat_map(|&(address, length)| [address, length]).collect();
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle; `pairs` holds `strings.len()` live pairs for the call; the native side
        // checks each range; the returned error belongs to the handle.
        ffi_result(unsafe {
            rampage_decomp_strings(
                self.handle,
                pairs.as_ptr(),
                strings.len(),
                u8::from(integer_floor.is_some()),
                integer_floor.unwrap_or(0),
            )
        })
    }

    /// Names the table of `slots` pointers at `address`, to code (a vtable's slot 0) or to text: a constant that is its
    /// address prints as the name.
    pub fn add_pointer_table(&mut self, address: u64, slots: u32, code: bool, name: &str) -> Result<(), Error> {
        let name = CString::new(name).map_err(|_| Error::Ghidra("pointer table name contains NUL".to_owned()))?;
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle and a live C string; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_pointer_table(self.handle, address, slots, u8::from(code), name.as_ptr()) })
    }

    /// Names unnamed globals in `first..=last` as `<prefix>_<hex address>` (`ram_20000004`). Regions must not overlap.
    pub fn add_data_region(&mut self, first: u64, last: u64, prefix: &str) -> Result<(), Error> {
        let prefix = CString::new(prefix).map_err(|_| Error::Ghidra("region prefix contains NUL".to_owned()))?;
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle and a live C string; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_data_region(self.handle, first, last, prefix.as_ptr()) })
    }

    /// Marks `first..=last` volatile, as memory-mapped registers are: their loads and stores are never merged,
    /// forwarded or removed. Globals declared in the range afterwards take the property.
    pub fn add_volatile_range(&mut self, first: u64, last: u64) -> Result<(), Error> {
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_volatile_range(self.handle, first, last) })
    }

    /// Sets (`read_only`) or clears the read-only property of `first..=last`: with read-only folding, loads from a
    /// read-only address fold into the bytes they read, and loads from any other address stay reads. Globals
    /// declared in the range afterwards take the property.
    pub fn set_read_only_range(&mut self, first: u64, last: u64, read_only: bool) -> Result<(), Error> {
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_read_only_range(self.handle, first, last, u8::from(read_only)) })
    }

    /// Folds loads from read-only mappings into the values they read, as Ghidra's "respect read-only flags"
    /// does: an ARM literal-pool word then reads as the address or constant it holds. Off by default, because a
    /// headered image's read-only sections can be written at run time (a PE pseudo-relocator unprotects `.rdata`).
    /// Typed globals (`add_global`) never fold.
    pub fn set_read_only_folding(&mut self, enabled: bool) -> Result<(), Error> {
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_fold_read_only(self.handle, u8::from(enabled)) })
    }

    /// Types a recovered parameter without a prototype, analyst type or hint of its own from the function's own use
    /// of it: read or written through it is a pointer (to an `xunknownN` of the access width); read or written at a
    /// constant offset beyond its first byte, never indexed by a variable and not only bytewise, it points to a
    /// structure the engine synthesizes from those accesses (`astruct_<entry>_<register>`, fields
    /// `field_0x<offset>`); only called, it is a code pointer. Callees analysed as another function's context
    /// derive nothing, so a structure's name never depends on what was decompiled before. The type is native inference evidence, never a lock. Off by default.
    pub fn set_parameter_evidence(&mut self, enabled: bool) -> Result<(), Error> {
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_parameter_evidence(self.handle, u8::from(enabled)) })
    }

    /// Types a parameter or call argument in a float-class argument register (32-bit ARM `s0`-`s15`, `d0`-`d7`)
    /// that nothing else types as a float of its size, and a constant argument there prints as a float. Only for
    /// code built for the hard-float ABI (an ARM ELF's header says so): soft-float code uses those registers as
    /// scratch only. Off by default.
    pub fn set_float_register_typing(&mut self, enabled: bool) -> Result<(), Error> {
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_float_registers(self.handle, u8::from(enabled)) })
    }

    /// Records that callers of the function at `entry` read `register` (`s0`, `d0`) after the call before writing it,
    /// so it holds the function's result: Ghidra alone takes a value the function also stores as stored only, and
    /// the function as `void`. Seen by the function's own decompilation only. A register its code leaves as it was,
    /// or that a call it makes last clobbered, is still no result.
    pub fn set_result_register(&mut self, entry: u64, register: &str) -> Result<(), Error> {
        let register = CString::new(register).map_err(|_| Error::Ghidra("register name contains NUL".to_owned()))?;
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle and NUL-terminated name; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_result_register(self.handle, entry, register.as_ptr()) })
    }

    /// Records that every caller of the function at `entry` is known and none reads what it leaves in `register`
    /// (`s0`, `d0`). Where a call's result is still there at the end, the function then does not return it. Seen by the
    /// function's own decompilation only.
    pub fn set_ignored_result(&mut self, entry: u64, register: &str) -> Result<(), Error> {
        let register = CString::new(register).map_err(|_| Error::Ghidra("register name contains NUL".to_owned()))?;
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle and NUL-terminated name; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_ignored_result(self.handle, entry, register.as_ptr()) })
    }

    /// The flags with which `open` and `openat` take a mode on the image's system: `O_CREAT`, and `O_TMPFILE` where there
    /// is one. A call whose flags are a constant without any then shows no mode. Without this (or with 0) every call may
    /// show one. Neither these two nor `fcntl` and `ioctl` ever show more than one argument after the fixed ones.
    pub fn set_mode_flags(&mut self, flags: u32) {
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle.
        unsafe { rampage_decomp_mode_flags(self.handle, flags) }
    }

    /// Whether [`Self::decompile`] decompiles a function again to add arguments its calls leave out (on by default).
    pub fn set_argument_search(&mut self, search: ArgumentSearch) {
        let (mode, milliseconds) = match search {
            ArgumentSearch::Skipped => (0, 0),
            ArgumentSearch::On { limit: None } => (1, 0),
            ArgumentSearch::On { limit: Some(limit) } => match u64::try_from(limit.as_millis()) {
                Ok(0) => (0, 0),
                milliseconds => (1, milliseconds.unwrap_or(u64::MAX).min(u64::MAX >> 24)),
            },
            ArgumentSearch::Failing => (2, 0),
            ArgumentSearch::Breaking => (3, 0),
        };
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle.
        unsafe { rampage_decomp_argument_search(self.handle, mode, milliseconds) }
    }

    /// Whether this engine can still decompile: a failure that left the native state unsafe (a decoder error,
    /// a failed cleanup) makes every later call fail, and the engine must be rebuilt.
    pub fn usable(&self) -> bool {
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: handle is valid.
        unsafe { rampage_decomp_usable(self.handle) != 0 }
    }

    /// Types each of `record`'s member parameters with the class's shared structure (as `recover_classes` grouped
    /// them), as evidence rather than a lock: every function the class is passed through then agrees on one type,
    /// whichever is decompiled first.
    pub fn add_class(&mut self, record: &ClassRecord) -> Result<(), Error> {
        let text = |value: &str| CString::new(value).map_err(|_| Error::Ghidra("class name contains NUL".to_owned()));
        let name = text(&record.class.name)?;
        let offsets: Vec<u32> = record.class.fields.iter().map(|field| field.offset).collect();
        let sizes: Vec<u32> = record.class.fields.iter().map(|field| field.size).collect();
        // rampage::ClassField::Kind: plain 0, pointer 1, vtable 2, floating 3.
        let kinds: Vec<u32> = record
            .class
            .fields
            .iter()
            .map(|field| match (field.vtable, field.pointer, field.floating) {
                (true, ..) => 2,
                (false, true, _) => 1,
                (false, false, true) => 3,
                (false, false, false) => 0,
            })
            .collect();
        let target_names: Vec<Option<CString>> = record
            .class
            .fields
            .iter()
            .map(|field| field.points_to.as_deref().map(text).transpose())
            .collect::<Result<_, _>>()?;
        let targets: Vec<*const c_char> =
            target_names.iter().map(|name| name.as_ref().map_or(std::ptr::null(), |name| name.as_ptr())).collect();
        for member in &record.members {
            let space = text(&member.space)?;
            let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
            // SAFETY: valid serialized handle, NUL-terminated strings, and four arrays of `offsets.len()` elements (targets
            // null or NUL-terminated, alive until the call returns);
            // the returned error belongs to the handle.
            ffi_result(unsafe {
                rampage_decomp_class_parameter(
                    self.handle,
                    member.entry,
                    space.as_ptr(),
                    member.offset,
                    member.size,
                    name.as_ptr(),
                    record.class.size,
                    offsets.as_ptr(),
                    sizes.as_ptr(),
                    kinds.as_ptr(),
                    targets.as_ptr(),
                    offsets.len(),
                )
            })?;
        }
        Ok(())
    }

    /// Makes the compiler specification's prototype model `model` the default for functions without a prototype of
    /// their own, as for Xtensa call0 code (`__call0`), whose cspec's default is the windowed ABI.
    pub fn set_default_prototype(&mut self, model: &str) -> Result<(), Error> {
        let model = CString::new(model).map_err(|_| Error::Ghidra("model name contains NUL".to_owned()))?;
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle and NUL-terminated name; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_default_prototype(self.handle, model.as_ptr()) })
    }

    /// Gives every function's entry known register values: `registers.address` holds the entry's own address and
    /// `registers.constant` its value. MIPS position-independent code computes `$gp` from `$t9`, the function's
    /// address under the PIC calling convention, and reaches its GOT through it; with both known, GOT loads fold to
    /// the entries' addresses and names.
    pub fn set_entry_registers(&mut self, registers: &EntryRegisters) -> Result<(), Error> {
        let name = |text: Option<&str>| {
            CString::new(text.unwrap_or_default()).map_err(|_| Error::Ghidra("register name contains NUL".to_owned()))
        };
        let address = name(registers.address.as_deref())?;
        let constant = name(registers.constant.as_ref().map(|(register, _)| register.as_str()))?;
        let value = registers.constant.as_ref().map_or(0, |&(_, value)| value);
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle and NUL-terminated names; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_entry_registers(self.handle, address.as_ptr(), constant.as_ptr(), value) })
    }

    /// Says that `register` holds `value` in the functions at `entries`, in ascending order: `ebx`, which the callers
    /// of a position-independent PLT stub of 32-bit x86 set to the offset table's address. Replaces those given
    /// before.
    pub fn set_stub_register(&mut self, register: &str, value: u64, entries: &[u64]) -> Result<(), Error> {
        let register = CString::new(register).map_err(|_| Error::Ghidra("register name contains NUL".to_owned()))?;
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: as in `set_called_functions`, with a NUL-terminated name.
        ffi_result(unsafe {
            rampage_decomp_stub_register(self.handle, register.as_ptr(), value, entries.as_ptr(), entries.len())
        })
    }

    /// Registers a vftable. Once any is registered, each decompilation finds the calls through a vfptr whose object
    /// is known to point at one of these tables (it is the `this` of a function in a table's slots, or a pointer to
    /// one of `types`), comments each with the slot's possible targets, and gives the call their prototype when
    /// they all derive the same one. On 32-bit x86 such a call otherwise gets `__thiscall` when ECX holds its object.
    pub fn add_virtual_table(&mut self, table: &VirtualTable) -> Result<(), Error> {
        let mut types = Vec::new();
        for name in &table.types {
            if name.is_empty() || name.contains('\0') {
                return Err(Error::Ghidra("invalid vftable type name".to_owned()));
            }
            types.extend_from_slice(name.as_bytes());
            types.push(0);
        }
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle; the slot and type buffers outlive the call, which copies them.
        ffi_result(unsafe {
            rampage_decomp_virtual_table(
                self.handle,
                table.address,
                table.complete,
                table.offset,
                table.slots.as_ptr(),
                table.slots.len(),
                u8::from(table.truncated),
                types.as_ptr().cast(),
                types.len(),
            )
        })
    }

    /// Names a virtual call target in the comments [`Decompiler::add_virtual_table`] adds.
    pub fn set_virtual_name(&mut self, address: u64, name: &str) -> Result<(), Error> {
        let name = CString::new(name).map_err(|_| Error::Ghidra("virtual target name contains NUL".to_owned()))?;
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle and a live C string; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_virtual_name(self.handle, address, name.as_ptr()) })
    }

    /// Opts in to inference about direct callees, made before each decompilation; see [`CalleeInference`].
    pub fn set_callee_inference(&mut self, inference: CalleeInference) -> Result<(), Error> {
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle; the returned error belongs to the handle.
        ffi_result(unsafe {
            rampage_decomp_callee_inference(
                self.handle,
                u8::from(inference.register_effects),
                u8::from(inference.prototypes),
            )
        })
    }

    /// Opens a decompiler for `arch` over `segments`. Each segment's bytes stay mapped at its base for the life
    /// of the decompiler, so functions anywhere in the loaded code can be decompiled.
    pub fn open(arch: Arch, big_endian: bool, segments: &[Segment]) -> Result<Decompiler, Error> {
        let regions: Vec<_> = segments
            .iter()
            .map(|segment| MemoryRegion {
                base: segment.base,
                bytes: segment.bytes,
                size: segment.bytes.len() as u64,
                readable: true,
                writable: segment.writable,
                executable: true,
            })
            .collect();
        Self::open_regions(arch, big_endian, &regions)
    }

    /// Opens explicitly permissioned mappings, retaining zero-fill without allocating its entire virtual size.
    pub fn open_regions(arch: Arch, big_endian: bool, regions: &[MemoryRegion]) -> Result<Decompiler, Error> {
        Self::open_with_options(arch, big_endian, regions, &DecompilerOptions::default())
    }

    /// Opens mappings with an explicit platform/compiler specification. Unknown IDs and inconsistent C data
    /// models are rejected instead of silently selecting another compiler or applying incorrect prototypes.
    pub fn open_with_options(
        arch: Arch,
        big_endian: bool,
        regions: &[MemoryRegion],
        options: &DecompilerOptions,
    ) -> Result<Decompiler, Error> {
        let (language_id, address_highest) = match arch.native_address_width() {
            Some(width) => {
                let highest = native_address_highest(Some(width))?;
                validate_regions(highest, regions)?;
                let language_id = language_id_with_options(arch, big_endian, options)?;
                abi::validate_c_admission(arch.default_pointer_size(), &language_id)?;
                (language_id, highest)
            }
            None => {
                // No machine width: only an exact reviewed C model over one verified code-space mapping.
                let language_id = language_id_with_options(arch, big_endian, options)?;
                abi::validate_c_admission(arch.default_pointer_size(), &language_id)?;
                let highest = raw_bounds::verified_code_highest(&language_id)?;
                raw_bounds::validate_code_region(regions, highest)?;
                validate_regions(highest, regions)?;
                (language_id, highest)
            }
        };
        let home_path = sleigh_home().ok_or(Error::NoSleighHome)?;
        let home_path = home_path.canonicalize().unwrap_or(home_path);
        let home = CString::new(home_path.as_os_str().to_string_lossy().as_bytes()).map_err(|_| Error::NoSleighHome)?;
        let langid = CString::new(language_id.as_str()).map_err(|_| Error::UnsupportedArch(arch))?;

        let bases: Vec<u64> = regions.iter().map(|region| region.base).collect();
        let ptrs: Vec<*const u8> = regions.iter().map(|region| region.bytes.as_ptr()).collect();
        let lens: Vec<usize> = regions.iter().map(|region| region.bytes.len()).collect();
        let sizes: Vec<u64> = regions.iter().map(|region| region.size).collect();
        let readable: Vec<u8> = regions.iter().map(|region| u8::from(region.readable)).collect();
        let executable: Vec<u8> = regions.iter().map(|region| u8::from(region.executable)).collect();
        let writable: Vec<u8> = regions.iter().map(|region| u8::from(region.writable)).collect();

        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        let context_before = context::begin_native_attempt(&home_path);
        // SAFETY: the pointers and lengths describe `segments`, which outlive this call; the shim copies the
        // bytes before returning.
        let handle = unsafe {
            rampage_decomp_open(
                home.as_ptr(),
                langid.as_ptr(),
                regions.len(),
                bases.as_ptr(),
                ptrs.as_ptr(),
                lens.as_ptr(),
                sizes.as_ptr(),
                readable.as_ptr(),
                executable.as_ptr(),
                writable.as_ptr(),
            )
        };
        context::finish_native_attempt(context_before);
        if handle.is_null() {
            context::failed_native_attempt();
            return Err(Error::Ghidra("could not allocate decompiler".to_owned()));
        }
        // SAFETY: handle is non-null; the error string, if any, is owned by the handle and valid until close.
        let error = unsafe { rampage_decomp_error(handle) };
        if !error.is_null() {
            let message = unsafe { CStr::from_ptr(error) }.to_string_lossy().into_owned();
            unsafe { rampage_decomp_close(handle) };
            return Err(Error::Ghidra(message));
        }
        let (mut pointer, mut int, mut long) = (0, 0, 0);
        // SAFETY: the initialized handle and output field pointers are valid throughout the locked call.
        unsafe {
            rampage_decomp_data_organization(handle, &mut pointer, &mut int, &mut long);
        }
        let checked = abi::checked_data_organization([pointer, int, long]).and_then(|organization| {
            abi::validate_data_organization(arch.default_pointer_size(), &language_id, organization)
                .map(|()| organization)
        });
        let data_organization = match checked {
            Ok(organization) => organization,
            Err(error) => {
                context::failed_native_attempt();
                // SAFETY: initialization succeeded, but the selected C data model is incompatible with the target.
                unsafe {
                    rampage_decomp_close(handle);
                }
                return Err(error);
            }
        };
        Ok(Decompiler { handle, arch, data_organization, language_id, address_highest, float_abi: FloatAbi::default() })
    }

    pub fn data_organization(&self) -> DataOrganization {
        self.data_organization
    }

    pub fn language_id(&self) -> &str {
        &self.language_id
    }

    /// Renders a common runtime prototype with this handle's compiler-specific widths and calling convention.
    /// `off_t`/`time_t`/`mode_t`/`pid_t` are sized by placeholders (see `render_prototype`); other
    /// OS/library-dependent typedefs (`clock_t`, `pthread_t`) are intentionally not guessed.
    pub fn c_prototype(&self, name: &str) -> Option<String> {
        let compiler = self.language_id.rsplit(':').next()?;
        if !abi::has_c_runtime(compiler) {
            return None;
        }
        let cdecl = self.arch == Arch::X86 && abi::is_windows(compiler);
        if abi::is_windows(compiler)
            && (matches!(name.trim_start_matches('_'), "read" | "write" | "getcwd") || is_socket_call(name))
        {
            return None;
        }
        let prototype = render_prototype(name, self.data_organization, cdecl, abi::is_darwin(compiler))?;
        (self.float_abi != FloatAbi::Unknown || !prototype.contains("float")).then_some(prototype)
    }

    /// [`Self::c_prototype`] for the function `name` of an image: one that is not known to be the library's
    /// (`library`) gets none where the name is one programs use for functions of their own.
    pub fn runtime_prototype(&self, name: &str, library: bool) -> Option<String> {
        if !library && COMMON_NAMES.contains(&name.trim_start_matches('_')) {
            return None;
        }
        self.c_prototype(name)
    }

    /// Says how the image passes floating-point values, for the functions registered and the prototypes given after.
    /// Where the selected specification has no model for core registers, that counts as unknown.
    pub fn set_float_abi(&mut self, float_abi: FloatAbi) -> Result<(), Error> {
        self.float_abi = float_abi;
        if float_abi != FloatAbi::CoreRegisters {
            return Ok(());
        }
        if self.arch != Arch::Arm || !self.language_id.ends_with(":default") {
            self.float_abi = FloatAbi::Unknown;
            return Ok(());
        }
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: valid serialized handle; the returned error belongs to the handle.
        ffi_result(unsafe { rampage_decomp_core_register_floats(self.handle) })
    }

    /// Registers a known function address with a name, so calls to it render by name. Call before decompiling
    /// callers; names that fail to apply (e.g. a bad address) are silently skipped.
    pub fn add_symbol(&mut self, address: u64, name: &str) {
        let Ok(name) = CString::new(name) else { return };
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: handle is valid for the life of self; name is a valid C string for the call.
        unsafe { rampage_decomp_add_symbol(self.handle, address, name.as_ptr()) };
    }

    /// Parses C declarations (typedefs and prototypes) into the type database, so matching functions get typed
    /// signatures. Returns an error only when the text does not parse.
    pub fn parse_c(&mut self, declarations: &str) -> Result<(), Error> {
        let text = CString::new(declarations).map_err(|_| Error::Ghidra("declarations contain a NUL".to_owned()))?;
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: handle is valid for the life of self; text is a valid C string for the call.
        let error = unsafe { rampage_decomp_parse_c(self.handle, text.as_ptr()) };
        if error.is_null() {
            Ok(())
        } else {
            Err(Error::Ghidra(unsafe { CStr::from_ptr(error) }.to_string_lossy().into_owned()))
        }
    }

    /// Installs instruction-set context boundaries (Thumb on 32-bit ARM, MIPS16e on 32-bit MIPS), which need not be
    /// aligned instruction addresses.
    pub fn set_code_modes(&mut self, modes: &[(u64, bool)]) -> Result<(), Error> {
        if modes.is_empty() {
            return Ok(());
        }
        if !matches!(self.arch, Arch::Arm | Arch::Mips)
            || modes.iter().any(|&(address, _)| address > u64::from(u32::MAX))
            || modes.windows(2).any(|pair| pair[0].0 >= pair[1].0)
        {
            return Err(Error::Ghidra("mode points require sorted, unique ARM or MIPS context boundaries".to_owned()));
        }
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        for batch in modes.chunks(4096) {
            let addresses: Vec<_> = batch.iter().map(|&(address, _)| address).collect();
            let thumb: Vec<_> = batch.iter().map(|&(_, thumb)| u8::from(thumb)).collect();
            // SAFETY: arrays have identical lengths and remain valid throughout the serialized call.
            let error =
                unsafe { rampage_decomp_set_modes(self.handle, batch.len(), addresses.as_ptr(), thumb.as_ptr()) };
            if !error.is_null() {
                return Err(Error::Ghidra(unsafe { CStr::from_ptr(error) }.to_string_lossy().into_owned()));
            }
        }
        Ok(())
    }

    /// Decompiles the function at `address` to C. `name`, when non-empty, is used as the function's name.
    /// `thumb` decodes the function in the alternate instruction set: Thumb on 32-bit ARM, MIPS16e on 32-bit MIPS; it
    /// is ignored on other targets.
    pub fn decompile(&mut self, address: u64, name: &str, thumb: bool) -> Result<String, Error> {
        let name = CString::new(name).unwrap_or_default();
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        let limit = TIME_LIMIT.get().map_or(0, |limit| u64::try_from(limit.as_millis()).unwrap_or(u64::MAX).max(1));
        // SAFETY: handle is valid.
        unsafe { rampage_decomp_set_time_limit(self.handle, limit) };
        // SAFETY: handle is valid; the returned string is malloc'd by the shim and freed below.
        let text = unsafe { rampage_decomp_function(self.handle, address, name.as_ptr(), u8::from(thumb)) };
        if text.is_null() {
            let error = unsafe { rampage_decomp_error(self.handle) };
            let message = if error.is_null() {
                "decompilation failed".to_owned()
            } else {
                unsafe { CStr::from_ptr(error) }.to_string_lossy().into_owned()
            };
            return Err(Error::Ghidra(message));
        }
        let result = unsafe { CStr::from_ptr(text) }.to_string_lossy().into_owned();
        unsafe { rampage_decomp_free_string(text) };
        Ok(result)
    }
}

fn ffi_result(error: *const c_char) -> Result<(), Error> {
    if error.is_null() {
        Ok(())
    } else {
        // SAFETY: callers hold FFI_LOCK while copying the shim-owned, NUL-terminated error string.
        Err(Error::Ghidra(unsafe { CStr::from_ptr(error) }.to_string_lossy().into_owned()))
    }
}

impl Drop for Decompiler {
    fn drop(&mut self) {
        let _guard = FFI_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        // SAFETY: handle came from rampage_decomp_open and is closed exactly once.
        unsafe { rampage_decomp_close(self.handle) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // sum_to, max3, fnv1a compiled at -O2 for x86-64, extracted .text (see the decompiler design notes).
    const X64_TEXT: &[u8] = &[
        0x85, 0xff, 0x7e, 0x13, 0x8d, 0x47, 0xff, 0x8d, 0x4f, 0xfe, 0x48, 0x0f, 0xaf, 0xc8, 0x48, 0xd1, 0xe9, 0x8d,
        0x04, 0x79, 0xff, 0xc8, 0xc3, 0x31, 0xc0, 0xc3, 0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00, 0x89, 0xf8, 0x39, 0xfe,
        0x0f, 0x4f, 0xc6, 0x39, 0xc2, 0x0f, 0x4f, 0xc2, 0xc3, 0x0f, 0x1f, 0x00, 0x0f, 0xb6, 0x0f, 0x84, 0xc9, 0x74,
        0x1f, 0x48, 0xff, 0xc7, 0xb8, 0xc5, 0x9d, 0x1c, 0x81, 0x90, 0x0f, 0xb6, 0xc9, 0x31, 0xc1, 0x69, 0xc1, 0x93,
        0x01, 0x00, 0x01, 0x0f, 0xb6, 0x0f, 0x48, 0xff, 0xc7, 0x84, 0xc9, 0x75, 0xeb, 0xc3, 0xb8, 0xc5, 0x9d, 0x1c,
        0x81, 0xc3,
    ];

    #[test]
    fn decompiles_x86_64_when_ghidra_is_present() {
        if sleigh_home().is_none() {
            return;
        }
        let segments = [Segment { base: 0x1000, bytes: X64_TEXT, writable: false }];
        let mut decompiler = Decompiler::open(Arch::X86_64, false, &segments).expect("open");
        let text = decompiler.decompile(0x1000, "sum_to", false).expect("decompile");
        assert!(text.contains("sum_to"), "{text}");
        assert!(text.contains("return"), "{text}");
    }

    // A 14-case `switch` dispatching distinct arithmetic, compiled at -O2 for arm64 (clang), as the contiguous
    // __TEXT __text + __const bytes: the function at 0x328 and its byte jump table at 0x3d0. Decoding it exercises
    // the decompiler's indirect-branch (jump-table) recovery.
    const SWITCH_AARCH64: &[u8] = &[
        0x1f, 0x34, 0x00, 0x71, 0xe8, 0x04, 0x00, 0x54, 0xe8, 0x03, 0x00, 0x2a, 0x09, 0x00, 0x00, 0x90, 0x29, 0x41,
        0x0f, 0x91, 0x8a, 0x00, 0x00, 0x10, 0x2b, 0x69, 0x68, 0x38, 0x4a, 0x09, 0x0b, 0x8b, 0x40, 0x01, 0x1f, 0xd6,
        0x40, 0x00, 0x01, 0x0b, 0xc0, 0x03, 0x5f, 0xd6, 0xe0, 0x03, 0x01, 0x4b, 0xc0, 0x03, 0x5f, 0xd6, 0x48, 0x00,
        0x00, 0x32, 0x29, 0x0c, 0xc8, 0x1a, 0x20, 0x85, 0x08, 0x1b, 0xc0, 0x03, 0x5f, 0xd6, 0x20, 0x04, 0x02, 0x0b,
        0xc0, 0x03, 0x5f, 0xd6, 0x40, 0x00, 0x01, 0x4a, 0xc0, 0x03, 0x5f, 0xd6, 0x40, 0x7c, 0x01, 0x1b, 0xc0, 0x03,
        0x5f, 0xd6, 0x48, 0x00, 0x00, 0x32, 0x20, 0x0c, 0xc8, 0x1a, 0xc0, 0x03, 0x5f, 0xd6, 0x40, 0x00, 0x01, 0x0a,
        0xc0, 0x03, 0x5f, 0xd6, 0x20, 0x00, 0x02, 0x4b, 0xc0, 0x03, 0x5f, 0xd6, 0x20, 0x20, 0xc2, 0x1a, 0xc0, 0x03,
        0x5f, 0xd6, 0x40, 0x04, 0x01, 0x0b, 0xc0, 0x03, 0x5f, 0xd6, 0x20, 0x28, 0xc2, 0x1a, 0xc0, 0x03, 0x5f, 0xd6,
        0xe0, 0x03, 0x21, 0x2a, 0xc0, 0x03, 0x5f, 0xd6, 0x40, 0x00, 0x01, 0x2a, 0xc0, 0x03, 0x5f, 0xd6, 0x00, 0x00,
        0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6, 0x00, 0x13, 0x0c, 0x0e, 0x04, 0x15, 0x19, 0x11, 0x1d, 0x0a, 0x1b, 0x02,
        0x08, 0x17,
    ];

    #[test]
    fn switch_dispatch_is_surfaced_in_structured_results() {
        if sleigh_home().is_none() {
            return;
        }
        // The segment spans both the code and the read-only byte table it indexes. On an isolated snippet Ghidra
        // does not always complete table recovery (it lacks whole-program context), so this asserts the structured
        // result surfaces the switch either way: as a recovered jump table, or as a diagnosed indirect branch.
        let segments = [Segment { base: 0x328, bytes: SWITCH_AARCH64, writable: false }];
        let mut decompiler = Decompiler::open(Arch::Aarch64, false, &segments).expect("open");
        decompiler.decompile(0x328, "dispatch", false).expect("decompile");
        let result = decompiler.structured_result().expect("results");
        let recovered = result.jump_tables.iter().any(|table| table.targets.len() >= 2);
        let diagnosed = result.diagnostics.as_ref().is_some_and(|diagnostics| {
            diagnostics.unresolved_indirect_jumps > 0
                || diagnostics.partial_jump_tables > 0
                || diagnostics.unresolved_calls > 0
                || diagnostics.warnings.iter().any(|warning| warning.message.contains("indirect jump"))
        });
        assert!(recovered || diagnosed, "switch not surfaced: {result:?}");
    }

    #[test]
    fn s390x_is_unsupported() {
        assert!(language_id(Arch::S390x, true).is_none());
    }

    #[test]
    fn bundled_specifications_are_found_without_an_install() {
        // With no override, the specifications vendored with the crate should be used, so decompilation works
        // out of the box.
        if std::env::var_os("GHIDRA_INSTALL_DIR").is_some() {
            return;
        }
        let home = sleigh_home().expect("bundled specifications");
        assert!(home.file_name().unwrap().to_string_lossy().starts_with("specs-"), "{home:?}");
        assert!(home.join("Ghidra/Processors/x86/data/languages/x86.sla").is_file());
    }

    #[test]
    fn known_prototypes_apply_to_registered_symbols() {
        if sleigh_home().is_none() {
            return;
        }
        let segments = [Segment { base: 0x1000, bytes: X64_TEXT, writable: false }];
        let mut decompiler = Decompiler::open(Arch::X86_64, false, &segments).expect("open");
        // A prototype binds only to an existing symbol, so register the name first.
        decompiler.add_symbol(0x1000, "_puts");
        // The Mach-O stub name (_puts) keeps its exact spelling in the generated prototype.
        let prototype = c_prototype("_puts").expect("known prototype");
        assert!(prototype.contains("_puts"));
        decompiler.parse_c(&prototype).expect("prototype applies");
    }

    #[test]
    fn prototype_name_matching() {
        assert!(c_prototype("my_custom_function").is_none());
        // Non-identifier spellings cannot be parsed, so they get no prototype.
        assert!(c_prototype("puts@plt").is_none());
        assert!(c_prototype("malloc").unwrap().contains("malloc"));
    }

    #[test]
    fn posix_typedef_placeholders_resolve_to_correct_widths() {
        // tests/abi.rs checks lseek and time per target; this covers the remaining placeholders.
        let lp64 = DataOrganization { pointer: 8, int: 4, long: 8 };
        let pwrite = render_prototype("pwrite", lp64, false, false).expect("pwrite prototype");
        assert!(pwrite.contains("int8 pwrite(int4 fd, void *buf, uint8 n, int8 offset)"), "{pwrite}");
        let chmod = render_prototype("chmod", lp64, false, false).expect("chmod prototype");
        assert!(chmod.contains("int4 chmod(char *path, uint4 mode)"), "{chmod}");
        let getppid = render_prototype("getppid", lp64, false, false).expect("getppid prototype");
        assert!(getppid.contains("int4 getppid(void)"), "{getppid}");
        let ilp32 = DataOrganization { pointer: 4, int: 4, long: 4 };
        let ftello = render_prototype("ftello", ilp32, false, false).expect("ftello prototype");
        assert!(ftello.contains("int4 ftello(void *stream)"), "{ftello}");
        let darwin_ftello = render_prototype("ftello", ilp32, false, true).expect("ftello prototype");
        assert!(darwin_ftello.contains("int8 ftello(void *stream)"), "{darwin_ftello}");
        let umask = render_prototype("umask", lp64, false, true).expect("umask prototype");
        assert!(umask.contains("uint2 umask(uint2 mask)"), "{umask}");
    }

    #[test]
    fn every_bundled_prototype_parses() {
        if sleigh_home().is_none() {
            return;
        }
        // A buffer large enough to give every prototype its own symbol address.
        let code = vec![0xc3u8; C_PROTOTYPES.len() * 8 + 16];
        let segments = [Segment { base: 0x1000, bytes: &code, writable: false }];
        let regions: Vec<_> = segments
            .iter()
            .map(|segment| MemoryRegion {
                base: segment.base,
                bytes: segment.bytes,
                size: segment.bytes.len() as u64,
                readable: true,
                writable: false,
                executable: true,
            })
            .collect();
        for (arch, platform) in [
            (Arch::X86, Platform::Default),
            (Arch::X86, Platform::Windows),
            (Arch::X86_64, Platform::Default),
            (Arch::X86_64, Platform::Windows),
            (Arch::Aarch64, Platform::Windows),
            (Arch::Aarch64, Platform::Darwin),
            (Arch::X86_64, Platform::Darwin),
        ] {
            let options = DecompilerOptions { platform, compiler: None, arm_be8: false };
            let mut decompiler = Decompiler::open_with_options(arch, false, &regions, &options).expect("open");
            for (index, (name, _)) in C_PROTOTYPES.iter().enumerate() {
                let address = 0x1000 + (index as u64) * 8;
                // As the symbols of Mach-O images are spelled.
                let name = &if platform == Platform::Darwin { format!("_{name}") } else { name.to_string() };
                decompiler.add_symbol(address, name);
                if let Some(prototype) = decompiler.c_prototype(name) {
                    assert!(prototype.contains(&format!("{name}(")), "{prototype}");
                    decompiler
                        .parse_c(&prototype)
                        .unwrap_or_else(|error| panic!("{arch}/{platform:?}/{name}: {error}"));
                }
            }
        }
    }
}

#[cfg(test)]
mod native_width_tests {
    #[test]
    fn absent_native_machine_bounds_refuse_instead_of_becoming_64_bit() {
        assert!(super::native_address_highest(None).is_err());
        assert_eq!(
            super::native_address_highest(Some(rampage_arch::TargetWidth::Bits32)).unwrap(),
            u64::from(u32::MAX),
        );
        assert_eq!(super::native_address_highest(Some(rampage_arch::TargetWidth::Bits64)).unwrap(), u64::MAX);
    }
}
