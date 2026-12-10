// Escapist — usr/lib/roothideinit.dylib for the bootstrap.
//
// libroothide asks this library where the jailbreak root is (__roothideinit_JBROOT) and what its
// random part is (__roothideinit_JBRAND). The bootstrap's own copy answers with the place a
// jailbreak root has on a jailbroken device (/var/containers/Bundle/Application/.jbroot-…),
// which a sandboxed app cannot have; Escapist's jbroot lives in its own data container. This
// one answers with the real path of the jbroot it was loaded from, and otherwise behaves the same
// (PATH_LOCALE points into the jbroot). The installer puts it in place of the bootstrap's copy.
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <unistd.h>

#define EK_EXPORT __attribute__((visibility("default")))
#define EK_SUFFIX "/usr/lib/roothideinit.dylib"
#define EK_PREFIX ".jbroot-"

EK_EXPORT const char *__roothideinit_JBRAND = NULL;
EK_EXPORT const char *__roothideinit_JBROOT = NULL;

static void ek_find_root(void)
{
    Dl_info info;
    if (dladdr((const void *)ek_find_root, &info) == 0 || info.dli_fname == NULL) return;
    char real[PATH_MAX];
    if (realpath(info.dli_fname, real) == NULL) strlcpy(real, info.dli_fname, sizeof(real));
    size_t n = strlen(real), s = strlen(EK_SUFFIX);
    if (n <= s || strcmp(real + n - s, EK_SUFFIX) != 0) return;
    real[n - s] = '\0';
    const char *base = strrchr(real, '/');
    base = base ? base + 1 : real;
    if (strncmp(base, EK_PREFIX, strlen(EK_PREFIX)) != 0) return;
    const char *rand = base + strlen(EK_PREFIX);
    if (strlen(rand) != 16) return;
    for (const char *p = rand; *p; p++) {
        if (!((*p >= '0' && *p <= '9') || (*p >= 'A' && *p <= 'F') || (*p >= 'a' && *p <= 'f'))) return;
    }
    char upper[17];
    for (int i = 0; i < 16; i++) upper[i] = (rand[i] >= 'a' && rand[i] <= 'f') ? (char)(rand[i] - 32) : rand[i];
    upper[16] = '\0';
    __roothideinit_JBRAND = strdup(upper);
    __roothideinit_JBROOT = strdup(real);
}

static int ek_under_directory(const char *path, const char *directory)
{
    size_t n = strlen(directory);
    return strncmp(path, directory, n) == 0 && (path[n] == 0 || path[n] == '/');
}

static void ek_locale_path(void)
{
    if (__roothideinit_JBROOT == NULL || issetugid()) return;
    int saved = errno;
    const char *path = getenv("PATH_LOCALE");
    if (path == NULL) path = "/usr/share/locale";
    else if (!ek_under_directory(path, "/usr/share/locale") && !ek_under_directory(path, "/usr/local/share/locale")) { errno = saved; return; }
    char buf[PATH_MAX];
    size_t need = strlen(__roothideinit_JBROOT) + strlen(path);
    if (need < PATH_MAX - 44) {
        strlcpy(buf, __roothideinit_JBROOT, sizeof(buf));
        strlcat(buf, path, sizeof(buf));
        setenv("PATH_LOCALE", buf, 1);
    }
    errno = saved;
}

__attribute__((constructor)) static void ek_roothideinit(void)
{
    ek_find_root();
    ek_locale_path();
}
