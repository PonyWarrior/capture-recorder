// Linux/Proton capture loader: GumJS is preloaded into Wine before Wine replaces its main ELF image, then
// frida/record-all.js hooks the client's network functions (direct Frida attachment to a Proton/Wine process is
// unreliable).
//
// The loader waits for the client's PE image in /proc/self/maps, reads its SizeOfImage, connects to a local Unix
// socket, receives the receiver's initial config frame ({"type":"config","redact":...}), loads the agent with
// globalThis.protonRecorder = {base, size, name}, and forwards the agent's send() messages. Frame on the socket:
// [u32 json length][u32 binary length][json][binary]. A host->agent control frame is [u32 json length][json];
// "finish" makes the agent flush and detach its hooks before the receiver closes.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "frida-gumjs.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static pthread_mutex_t socket_lock = PTHREAD_MUTEX_INITIALIZER;
static int output_socket = -1;
static bool socket_dead = false;
static GumScript *agent_script = NULL;

static bool send_all(int fd, const void *data, size_t size) {
    const char *cursor = (const char *)data;
    while (size) {
        ssize_t n = send(fd, cursor, size, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        cursor += n;
        size -= (size_t)n;
    }
    return true;
}

static void on_message(const gchar *message, GBytes *data, gpointer user) {
    (void)user;
    gsize size = 0;
    const void *bytes = data ? g_bytes_get_data(data, &size) : NULL;
    size_t length = strlen(message);
    if (length > 64 * 1024 * 1024 || size > 256 * 1024 * 1024) return;
    uint32_t header[] = {(uint32_t)length, (uint32_t)size};
    pthread_mutex_lock(&socket_lock);
    if (!socket_dead && output_socket >= 0) {
        if (!send_all(output_socket, header, sizeof header) || !send_all(output_socket, message, length) ||
            (size && !send_all(output_socket, bytes, size))) {
            socket_dead = true;
            shutdown(output_socket, SHUT_RDWR);
            fprintf(stderr, "[capture-proton] receiver disconnected; client continues without capture output\n");
        }
    }
    pthread_mutex_unlock(&socket_lock);
}

static int connect_output(void) {
    const char *path = getenv("CAPTURE_SOCKET");
    if (!path || strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) return -1;
    struct sockaddr_un address = {};
    address.sun_family = AF_UNIX;
    strcpy(address.sun_path, path);
    for (int i = 0; i < 300; i++) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        if (!connect(fd, (struct sockaddr *)&address, sizeof address)) {
            struct timeval limit = {2, 0};
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit);
            return fd;
        }
        close(fd);
        usleep(100000);
    }
    return -1;
}

static bool read_exact(int fd, void *buffer, size_t size) {
    char *cursor = (char *)buffer;
    while (size) {
        ssize_t n = recv(fd, cursor, size, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        cursor += n;
        size -= (size_t)n;
    }
    return true;
}

// Host -> agent control messages. The receiver sends one frame for "finish"; the agent flushes its queue and reports
// "finished". Owns closing fd when the receiver disconnects so fd numbers cannot be reused while recv() is active.
static void *read_control(void *arg) {
    int fd = *(int *)arg;
    free(arg);
    for (;;) {
        uint32_t length = 0;
        if (!read_exact(fd, &length, sizeof length) || length == 0 || length > 64 * 1024) break;
        char *message = (char *)malloc((size_t)length + 1);
        if (!message) break;
        if (!read_exact(fd, message, length)) {
            free(message);
            break;
        }
        message[length] = 0;
        if (agent_script) gum_script_post(agent_script, message, NULL);
        free(message);
    }
    pthread_mutex_lock(&socket_lock);
    socket_dead = true;
    if (output_socket == fd) output_socket = -1;
    close(fd);
    pthread_mutex_unlock(&socket_lock);
    // Stop hooks if the receiver disconnected without sending "finish".
    if (agent_script) gum_script_post(agent_script, "{\"type\":\"finish\"}", NULL);
    return NULL;
}

// The client's PE image: the first mapping of CAPTURE_IMAGE at file offset 0. SizeOfImage is in the PE32+ optional
// header at +56. The agent verifies the exact build by signature, so the loader only needs a plausible image.
static bool find_image(const char *image, uintptr_t *base_out, uint32_t *size_out) {
    int mem = open("/proc/self/mem", O_RDONLY);
    if (mem < 0) return false;
    unsigned char header[4096];
    for (int attempt = 0; attempt < 600; attempt++) {
        FILE *maps = fopen("/proc/self/maps", "r");
        char line[PATH_MAX + 256];
        uintptr_t base = 0;
        if (maps) {
            unsigned long start = 0, end = 0, offset = 0;
            char access[5];
            while (fgets(line, sizeof line, maps)) {
                char *path = strchr(line, '/');
                if (path) path[strcspn(path, "\n")] = 0;
                if (path && !strcmp(path, image) &&
                    sscanf(line, "%lx-%lx %4s %lx", &start, &end, access, &offset) == 4 && offset == 0) {
                    base = (uintptr_t)start;
                    break;
                }
            }
            fclose(maps);
        }
        if (base && pread(mem, header, sizeof header, (off_t)base) == sizeof header &&
            header[0] == 'M' && header[1] == 'Z') {
            uint32_t pe = 0;
            memcpy(&pe, header + 0x3c, 4);
            if (pe < sizeof header - 84 && !memcmp(header + pe, "PE\0\0", 4) &&
                header[pe + 24] == 0x0b && header[pe + 25] == 0x02) {
                uint32_t image_size = 0;
                memcpy(&image_size, header + pe + 24 + 56, 4);
                if (image_size > 0x100000 && image_size < 0x10000000) {
                    *base_out = base;
                    *size_out = image_size;
                    close(mem);
                    return true;
                }
            }
        }
        usleep(100000);
    }
    close(mem);
    return false;
}

// Read the initial receiver->agent config frame ({"type":"config","redact":true|false}) before loading the JS agent
// so the receiver owns redaction and --no-redact never sticks in Steam launch options. Defaults to redact=true.
static bool read_initial_config(int fd, bool *redact_out) {
    *redact_out = true;
    struct timeval limit = {5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
    uint32_t length = 0;
    bool ok = read_exact(fd, &length, sizeof length) && length > 0 && length <= 64 * 1024;
    if (ok) {
        char *message = (char *)malloc((size_t)length + 1);
        if (message) {
            if (read_exact(fd, message, length)) {
                message[length] = 0;
                const char *key = strstr(message, "\"redact\"");
                if (key) {
                    const char *p = key + 8;
                    while (*p == ' ' || *p == '\t' || *p == ':') p++;
                    if (!strncmp(p, "false", 5)) *redact_out = false;
                }
            } else {
                ok = false;
            }
            free(message);
        } else {
            ok = false;
        }
    }
    struct timeval none = {0, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &none, sizeof none);
    return ok;
}

static void *load_recorder(void *unused) {
    (void)unused;
    const char *image = getenv("CAPTURE_IMAGE");
    const char *agent = getenv("CAPTURE_AGENT");
    if (!image || !agent) return NULL;
    uintptr_t base = 0;
    uint32_t size = 0;
    if (!find_image(image, &base, &size)) {
        fprintf(stderr, "[capture-proton] no supported PE image mapped\n");
        return NULL;
    }
    int fd = connect_output();
    if (fd < 0) {
        fprintf(stderr, "[capture-proton] no local receiver; capture disabled\n");
        return NULL;
    }
    bool redact = true;
    if (!read_initial_config(fd, &redact)) {
        fprintf(stderr, "[capture-proton] receiver closed before config; capture disabled\n");
        close(fd);
        return NULL;
    }
    gchar *body = NULL;
    if (!g_file_get_contents(agent, &body, NULL, NULL)) {
        fprintf(stderr, "[capture-proton] cannot read capture agent\n");
        close(fd);
        return NULL;
    }
    const char *exe_name = getenv("CAPTURE_EXE");
    if (!exe_name || !*exe_name) {
        const char *slash = strrchr(image, '/');
        exe_name = slash ? slash + 1 : image;
    }
    gchar *escaped_name = g_strescape(exe_name, NULL);
    const char *no_redact = redact ? "" : "globalThis.RECORD_NO_REDACT = true;\n";
    gchar *source = g_strdup_printf(
        "globalThis.protonRecorder={base:'0x%lx',size:%u,name:\"%s\"};\n%s%s",
        (unsigned long)base, size, escaped_name, no_redact, body);
    g_free(escaped_name);
    g_free(body);
    GMainContext *context = g_main_context_new();
    g_main_context_push_thread_default(context);
    GError *error = NULL;
    GumScript *script = gum_script_backend_create_sync(gum_script_backend_obtain_qjs(), "capture-proton", source, NULL,
                                                       NULL, &error);
    g_free(source);
    if (!script) {
        fprintf(stderr, "[capture-proton] %s\n", error->message);
        g_error_free(error);
        close(fd);
        g_main_context_pop_thread_default(context);
        g_main_context_unref(context);
        return NULL;
    }
    pthread_mutex_lock(&socket_lock);
    output_socket = fd;
    socket_dead = false;
    pthread_mutex_unlock(&socket_lock);
    agent_script = script;
    gum_script_set_message_handler(script, on_message, NULL, NULL);
    gum_script_load_sync(script, NULL);
    fprintf(stderr, "[capture-proton] agent loaded in pid %ld (base 0x%lx, size 0x%x)\n", (long)getpid(),
            (unsigned long)base, size);
    int *fd_arg = (int *)malloc(sizeof(int));
    pthread_t control;
    if (fd_arg && (*fd_arg = fd, !pthread_create(&control, NULL, read_control, fd_arg))) {
        pthread_detach(control);
    } else {
        free(fd_arg);
        pthread_mutex_lock(&socket_lock);
        socket_dead = true;
        if (output_socket == fd) output_socket = -1;
        close(fd);
        pthread_mutex_unlock(&socket_lock);
        gum_script_post(script, "{\"type\":\"finish\"}", NULL);
    }
    for (;;) g_main_context_iteration(context, TRUE);
    return NULL;
}

static bool is_target_exe(const char *name) {
    const char *configured = getenv("CAPTURE_EXE");
    if (configured && *configured) return !strcasecmp(name, configured);
    return !strcasecmp(name, "PathOfExileSteam.exe") || !strcasecmp(name, "PathOfExile.exe") ||
           !strcasecmp(name, "PathOfExile_x64Steam.exe");
}

__attribute__((constructor)) static void initialize(void) {
    const char *image = getenv("CAPTURE_IMAGE");
    const char *agent = getenv("CAPTURE_AGENT");
    if (!image || !agent) return;
    char exe[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (n < 0) return;
    exe[n] = 0;
    const char *leaf = strrchr(exe, '/');
    leaf = leaf ? leaf + 1 : exe;
    if (!strstr(leaf, "wine")) return;
    FILE *cmd = fopen("/proc/self/cmdline", "r");
    if (!cmd) return;
    char args[16384];
    size_t size = fread(args, 1, sizeof args - 1, cmd);
    fclose(cmd);
    args[size] = 0;
    // Wine's cmdline is NUL-delimited and starts with the Linux preloader, not the Windows executable. Scan every
    // argument: the crash-upload helper carries the same .exe plus --crash-upload-crash, and steam.exe passes the
    // game exe after steam.exe; only the first .exe argument is this process's Windows image.
    const char *client = NULL;
    for (size_t i = 0; i < size;) {
        const char *arg = args + i;
        if (strstr(arg, "--crash-upload-crash")) return;
        if (!client) {
            const char *name = arg;
            const char *slash = strrchr(name, '/');
            const char *backslash = strrchr(name, '\\');
            if (slash) name = slash + 1;
            if (backslash && backslash >= name) name = backslash + 1;
            size_t length = strlen(name);
            if (length >= 4 && !strcasecmp(name + length - 4, ".exe")) client = name;
        }
        i += strlen(arg) + 1;
    }
    if (!client || !is_target_exe(client)) return;
    gum_init_embedded();
    // Wine's preloader changes the main image metadata. Prime Gum's ELF/libc discovery before that happens.
    (void)gum_process_get_libc_module();
    pthread_t worker;
    if (!pthread_create(&worker, NULL, load_recorder, NULL)) pthread_detach(worker);
}
