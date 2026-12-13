/* FILE: scripts/macos_image/guest_xattr.c
 * Static helper for the build VM (busybox has no setfattr, no snapshot tool).
 *   guest_xattr set <file> <name> <hexvalue>   (name gets the driver's "osx." prefix)
 *   guest_xattr snap <mountpoint> <snapshot-name>
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/xattr.h>

struct apfs_ioctl_snap_name { char name[256]; };
#define APFS_IOC_TAKE_SNAPSHOT _IOW('@', 0x85, struct apfs_ioctl_snap_name)

static int set(const char *path, const char *name, const char *hex) {
    size_t n = strlen(hex) / 2;
    unsigned char *buf = malloc(n + 1);
    char full[512];
    for (size_t i = 0; i < n; i++) sscanf(hex + 2 * i, "%2hhx", &buf[i]);
    snprintf(full, sizeof full, "osx.%s", name);
    if (lsetxattr(path, full, buf, n, 0)) { perror(path); return 1; }
    return 0;
}

static int snap(const char *mnt, const char *name) {
    struct apfs_ioctl_snap_name arg = {0};
    int fd = open(mnt, O_RDONLY);
    strncpy(arg.name, name, sizeof arg.name - 1);
    if (fd < 0 || ioctl(fd, APFS_IOC_TAKE_SNAPSHOT, &arg)) { perror("snapshot"); return 1; }
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 5 && !strcmp(argv[1], "set")) return set(argv[2], argv[3], argv[4]);
    if (argc == 4 && !strcmp(argv[1], "snap")) return snap(argv[2], argv[3]);
    fprintf(stderr, "usage: guest_xattr set FILE NAME HEX | snap MNT NAME\n");
    return 2;
}
