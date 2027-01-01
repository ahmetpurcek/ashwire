/*
 * no_network.c — starts a test where there is no network but the loopback.
 *
 *     no_network <program> [arguments]
 *
 * Some tests press "scan" or look a name up. On the computer of whoever runs them that reached the
 * real devices of the real network, and Ashwire running there rightly raised alerts about it. In a
 * namespace of its own a test cannot, whatever it does. The user stays the same, without more rights.
 *
 * Where namespaces are not allowed the test runs all the same, without ASHWIRE_TEST_NO_NETWORK:
 * a test that would send something into the network has to ask for that first.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int put(const char *path, const char *text) {
    const int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    const int ok = write(fd, text, strlen(text)) == (ssize_t)strlen(text);
    close(fd);
    return ok ? 0 : -1;
}

static int loopback_up(void) {
    struct ifreq r;
    memset(&r, 0, sizeof(r));
    snprintf(r.ifr_name, sizeof(r.ifr_name), "lo");
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int rc = ioctl(fd, SIOCGIFFLAGS, &r);
    r.ifr_flags |= IFF_UP | IFF_RUNNING;
    if (!rc) rc = ioctl(fd, SIOCSIFFLAGS, &r);
    close(fd);
    return rc;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: no_network <program> [arguments]\n"); return 2; }
    unsetenv("ASHWIRE_TEST_NO_NETWORK");
    char user[40], group[40];
    snprintf(user, sizeof(user), "%u %u 1", (unsigned)getuid(), (unsigned)getuid());
    snprintf(group, sizeof(group), "%u %u 1", (unsigned)getgid(), (unsigned)getgid());
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) == 0) {
        /* From here on there is no way back: half of it is a broken test, not a test with a network. */
        if (put("/proc/self/setgroups", "deny") || put("/proc/self/uid_map", user) || put("/proc/self/gid_map", group) || loopback_up()) {
            perror("no_network");
            return 1;
        }
        setenv("ASHWIRE_TEST_NO_NETWORK", "1", 1);
    } else fprintf(stderr, "no_network: no namespace here (%s), the test runs with the network\n", strerror(errno));
    execv(argv[1], argv + 1);
    perror(argv[1]);
    return 1;
}
