/* Lets what `tools/wheel.py` builds run with glibc 2.17 and up, though it is linked with a newer one.
 *
 * Newer versions of glibc moved some functions to other libraries or gave them new names, and programs linked with
 * them ask for the new version only. Each function here takes the place of one of those (`-Wl,--wrap`), and calls
 * the old version, which every glibc still has. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <spawn.h>
#include <sys/stat.h>

#if defined(__x86_64__)
#define OLDEST "GLIBC_2.2.5"
#define STAT_VERSION 1
#elif defined(__aarch64__)
#define OLDEST "GLIBC_2.17"
#define STAT_VERSION 0
#else
#error "no such wheel"
#endif

#define OLD(type, name, parameters, arguments)                 \
    extern type old_##name parameters;                         \
    __asm__(".symver old_" #name "," #name "@" OLDEST);        \
    type __wrap_##name parameters { return old_##name arguments; }

OLD(void *, dlsym, (void *library, const char *name), (library, name))
OLD(int, pthread_attr_setguardsize, (pthread_attr_t * a, size_t size), (a, size))
OLD(int, pthread_attr_setstacksize, (pthread_attr_t * a, size_t size), (a, size))
OLD(int, pthread_create, (pthread_t * t, const pthread_attr_t *a, void *(*run)(void *), void *with), (t, a, run, with))
OLD(int, pthread_detach, (pthread_t t), (t))
OLD(void *, pthread_getspecific, (pthread_key_t key), (key))
OLD(int, pthread_join, (pthread_t t, void **result), (t, result))
OLD(int, pthread_key_create, (pthread_key_t * key, void (*end)(void *)), (key, end))
OLD(int, pthread_setspecific, (pthread_key_t key, const void *value), (key, value))

extern int __fxstat(int, int, struct stat *);
extern int __lxstat(int, const char *, struct stat *);
extern int __xstat(int, const char *, struct stat *);
extern int __fxstatat(int, int, const char *, struct stat *, int);
int __wrap_fstat(int file, struct stat *to) { return __fxstat(STAT_VERSION, file, to); }
int __wrap_lstat(const char *path, struct stat *to) { return __lxstat(STAT_VERSION, path, to); }
int __wrap_stat(const char *path, struct stat *to) { return __xstat(STAT_VERSION, path, to); }
int __wrap_fstatat(int folder, const char *path, struct stat *to, int flags) {
    return __fxstatat(STAT_VERSION, folder, path, to, flags);
}

/* New in 2.29. The programs start Git and Python in their own folder and don't need it. */
int __wrap_posix_spawn_file_actions_addchdir_np(posix_spawn_file_actions_t *actions, const char *path) {
    int (*add)(posix_spawn_file_actions_t *, const char *) =
        __extension__(int (*)(posix_spawn_file_actions_t *, const char *))
            old_dlsym(RTLD_DEFAULT, "posix_spawn_file_actions_addchdir_np");
    return add ? add(actions, path) : ENOSYS;
}

#ifdef PROGRAM
/* Before 2.34, a program had to run its own constructors. */
typedef void (*step)(int, char **, char **);
extern step __init_array_start[] __attribute__((visibility("hidden")));
extern step __init_array_end[] __attribute__((visibility("hidden")));
extern void _init(void);

static void start(int count, char **arguments, char **environment) {
    _init();
    for (step *s = __init_array_start; s < __init_array_end; s++) (*s)(count, arguments, environment);
}

OLD(int, __libc_start_main,
    (int (*run)(int, char **, char **), int count, char **arguments, void (*init)(int, char **, char **),
     void (*fini)(void), void (*end)(void), void *stack),
    (run, count, arguments, init ? init : start, fini, end, stack))
#endif
