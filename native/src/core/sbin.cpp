#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <dirent.h>
#include <unistd.h>
#include <string>

#include <base.hpp>
#include <consts.hpp>
#include <core.hpp>

using namespace std;

// Used by the "system mode" install: Magisk is started from an init script in the system
// partition instead of a patched boot image, so there is no magiskinit to prepare the tmpfs.

#define RAMFS_MAGIC 0x858458f6
#define TMPFS_MAGIC 0x01021994

static bool is_rootfs() {
    struct statfs sfs{};
    return statfs("/", &sfs) == 0 && (sfs.f_type == RAMFS_MAGIC || sfs.f_type == TMPFS_MAGIC);
}

static int tmpfs_mount(const char *from, const char *to) {
    return xmount(from, to, "tmpfs", 0, "mode=755");
}

// Recreate the content of the original /sbin inside the new tmpfs mounted on /sbin
static void recreate_sbin(const char *mirror, bool use_bind_mount) {
    auto dp = xopen_dir(mirror);
    if (!dp) return;
    int src = dirfd(dp.get());
    char buf[4096];
    for (dirent *entry; (entry = xreaddir(dp.get()));) {
        if (entry->d_name == "."sv || entry->d_name == ".."sv)
            continue;
        string sbin_path = "/sbin/"s + entry->d_name;
        // Do not override what is already in the new /sbin
        if (access(sbin_path.data(), F_OK) == 0)
            continue;
        struct stat st{};
        fstatat(src, entry->d_name, &st, AT_SYMLINK_NOFOLLOW);
        ssprintf(buf, sizeof(buf), "%s/%s", mirror, entry->d_name);
        if (S_ISLNK(st.st_mode)) {
            char target[4096];
            ssize_t len = readlinkat(src, entry->d_name, target, sizeof(target) - 1);
            if (len < 0) continue;
            target[len] = '\0';
            xsymlink(target, sbin_path.data());
        } else if (use_bind_mount) {
            auto mode = st.st_mode & 0777;
            // Create a dummy and bind mount the original on top
            if (S_ISDIR(st.st_mode))
                xmkdir(sbin_path.data(), mode);
            else
                close(xopen(sbin_path.data(), O_CREAT | O_WRONLY | O_CLOEXEC, mode));
            xmount(buf, sbin_path.data(), nullptr, MS_BIND, nullptr);
        } else {
            xsymlink(buf, sbin_path.data());
        }
    }
}

int mount_sbin() {
    if (is_rootfs()) {
        if (xmount(nullptr, "/", nullptr, MS_REMOUNT, nullptr) != 0)
            return -1;
        mkdir("/sbin", 0750);
        rm_rf("/root");
        mkdir("/root", 0750);
        clone_attr("/sbin", "/root");
        link_path("/sbin", "/root");
        if (tmpfs_mount("magisk", "/sbin") != 0)
            return -1;
        setfilecon("/sbin", "u:object_r:rootfs:s0");
        recreate_sbin("/root", false);
        xmount(nullptr, "/", nullptr, MS_REMOUNT | MS_RDONLY, nullptr);
    } else {
        if (tmpfs_mount("magisk", "/sbin") != 0)
            return -1;
        setfilecon("/sbin", "u:object_r:rootfs:s0");
        xmkdir("/sbin/" INTLROOT, 0755);
        xmkdir("/sbin/" MIRRDIR, 0755);
        xmkdir("/sbin/" MIRRDIR "/system_root", 0755);
        xmount("/", "/sbin/" MIRRDIR "/system_root", nullptr, MS_BIND, nullptr);
        recreate_sbin("/sbin/" MIRRDIR "/system_root/sbin", true);
        umount2("/sbin/" MIRRDIR "/system_root", MNT_DETACH);
    }
    return 0;
}

void install_applets(Utf8CStr path) {
    string s;
    for (int i = 0; applet_names[i]; ++i) {
        s = string(path.c_str()) + "/" + applet_names[i];
        symlink("./magisk", s.data());
    }
    s = string(path.c_str()) + "/supolicy";
    symlink("./magiskpolicy", s.data());
}

// Same as magiskinit: the socket name is replaced with a random one of the same length
static void patch_socket_name(const char *path) {
    static char rstr[sizeof(RANDOM_SOCKET_NAME)] = {};
    if (rstr[0] == '\0') {
        uint8_t rnd[(sizeof(RANDOM_SOCKET_NAME) - 1) / 2];
        if (syscall(__NR_getrandom, rnd, sizeof(rnd), 0) != (long) sizeof(rnd)) {
            int fd = xopen("/dev/urandom", O_RDONLY | O_CLOEXEC);
            xxread(fd, rnd, sizeof(rnd));
            close(fd);
        }
        for (size_t i = 0; i < sizeof(rnd); ++i)
            sprintf(rstr + i * 2, "%02x", rnd[i]);
    }
    mmap_data bin(path, true);
    bin.patch(RANDOM_SOCKET_NAME, rstr);
}

// Setup the Magisk tmpfs from the binaries in the system partition
int setup_sbin(Utf8CStr src_dir, Utf8CStr tmp) {
    const char *magisk_tmp = tmp.c_str();
    if (strcmp(magisk_tmp, "/sbin") != 0 && strcmp(magisk_tmp, "/debug_ramdisk") != 0) {
        LOGE("setup-sbin: only /sbin and /debug_ramdisk are supported\n");
        return -1;
    }

    if (strcmp(magisk_tmp, "/sbin") == 0) {
        if (mount_sbin() != 0)
            return -1;
    } else if (tmpfs_mount("magisk", magisk_tmp) != 0) {
        return -1;
    }

    for (auto name : { "magisk", "magiskpolicy", "stub.apk" }) {
        string src = string(src_dir.c_str()) + "/" + name;
        string dest = string(magisk_tmp) + "/" + name;
        if (access(src.data(), F_OK) == 0) {
            cp_afc(src.data(), dest.data());
            chmod(dest.data(), 0755);
            if (name == "magisk"sv)
                patch_socket_name(dest.data());
        }
    }

    if (chdir(magisk_tmp) != 0)
        return -1;
    xmkdir(INTLROOT, 0711);
    xmkdir(DEVICEDIR, 0711);
    xmkdir(WORKERDIR, 0);

    string config = string(src_dir.c_str()) + "/config";
    if (access(config.data(), F_OK) == 0)
        cp_afc(config.data(), MAIN_CONFIG);

    install_applets(tmp);
    return 0;
}
