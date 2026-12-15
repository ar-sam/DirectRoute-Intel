#include <arpa/inet.h>
#include <ctype.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int valid_v4(const char *s, unsigned char out[4]) {
    return s && strlen(s) < 16 && inet_pton(AF_INET, s, out) == 1;
}

static int public_v4(const unsigned char p[4]) {
    return p[0] != 0 && p[0] != 10 && p[0] != 127 && p[0] < 224 &&
           !(p[0] == 169 && p[1] == 254) &&
           !(p[0] == 172 && p[1] >= 16 && p[1] <= 31) &&
           !(p[0] == 192 && p[1] == 168) &&
           !(p[0] == 100 && p[1] >= 64 && p[1] <= 127) &&
           !(p[0] == 198 && (p[1] == 18 || p[1] == 19));
}

static int valid_iface(const char *s) {
    if (!s || strncmp(s, "en", 2) != 0 || strlen(s) < 3 || strlen(s) > 10) return 0;
    for (const char *p = s + 2; *p; p++) {
        if (!isdigit((unsigned char)*p)) return 0;
    }
    return 1;
}

static int valid_service(const char *s) {
    if (!s || !*s || s[0] == '-' || strlen(s) > 128) return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20 || *p == 0x7f) return 0;
    }
    return 1;
}

static int valid_pac_url(const char *s) {
    const char *prefix = "http://127.0.0.1:18764/proxy.pac?rev=";
    size_t plen = strlen(prefix);
    if (!s || strncmp(s, prefix, plen) != 0 || strlen(s) > 160) return 0;
    for (const char *p = s + plen; *p; p++) {
        if (!(isalnum((unsigned char)*p) || *p == '-')) return 0;
    }
    return *(s + plen) != '\0';
}

static void sanitize_fds(void) {
    for (int fd = 0; fd <= 2; fd++) {
        if (fcntl(fd, F_GETFD) < 0) {
            int devnull = open("/dev/null", O_RDWR);
            if (devnull >= 0 && devnull != fd) { dup2(devnull, fd); close(devnull); }
        }
    }
    for (int fd = 3; fd < 1024; fd++) close(fd);
}

int main(int argc, char **argv) {
    if (geteuid() != 0) return 1;
    if (setuid(0) != 0) return 1;
    umask(0022);
    sanitize_fds();
    char *const clean_env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", NULL};
    unsigned char ip_bytes[4], gw_bytes[4];

    if (argc == 5 && strcmp(argv[1], "add") == 0 &&
        valid_v4(argv[2], ip_bytes) && public_v4(ip_bytes) &&
        valid_v4(argv[3], gw_bytes) && valid_iface(argv[4])) {
        char *args[] = {"/sbin/route", "-n", "add", "-host", argv[2], "-ifscope", argv[4], argv[3], NULL};
        execve("/sbin/route", args, clean_env);
        return 127;
    }
    if (argc == 4 && strcmp(argv[1], "del") == 0 &&
        valid_v4(argv[2], ip_bytes) && public_v4(ip_bytes) && valid_iface(argv[3])) {
        char *args[] = {"/sbin/route", "-n", "delete", "-host", argv[2], "-ifscope", argv[3], NULL};
        execve("/sbin/route", args, clean_env);
        return 127;
    }
    if (argc == 4 && strcmp(argv[1], "pac-on") == 0 && valid_service(argv[2]) && valid_pac_url(argv[3])) {
        char *args[] = {"/usr/sbin/networksetup", "-setautoproxyurl", argv[2], argv[3], NULL};
        execve("/usr/sbin/networksetup", args, clean_env);
        return 127;
    }
    if (argc == 3 && strcmp(argv[1], "pac-off") == 0 && valid_service(argv[2])) {
        char *args[] = {"/usr/sbin/networksetup", "-setautoproxystate", argv[2], "off", NULL};
        execve("/usr/sbin/networksetup", args, clean_env);
        return 127;
    }
    return 2;
}
