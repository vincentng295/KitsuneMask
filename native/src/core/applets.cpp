#include <libgen.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

#include <consts.hpp>
#include <core.hpp>

using namespace std;

struct Applet {
    string_view name;
    int (*fn)(int, char *[]);
};

// magiskhide [args...] is the same as magisk --denylist [args...]
static int magiskhide_main(int argc, char *argv[]) {
    rust::Vec<rust::String> args;
    for (int i = 1; i < argc; ++i)
        args.push_back(rust::String(argv[i]));
    return denylist_cli(args);
}

constexpr Applet applets[] = {
    { "su", su_client_main },
    { "resetprop", resetprop_main },
    { "magiskhide", magiskhide_main },
};

constexpr Applet private_applets[] = {
};

int main(int argc, char *argv[]) {
    if (argc < 1)
        return 1;

    cmdline_logging();
    init_argv0(argc, argv);

    Utf8CStr argv0 = basename(argv[0]);

    umask(0);

    if (argv[0][0] == '\0') {
        // When argv[0] is an empty string, we're calling private applets
        if (argc < 2)
            return 1;
        --argc;
        ++argv;
        for (const auto &app : private_applets) {
            if (argv[0] == app.name) {
                return app.fn(argc, argv);
            }
        }
        fprintf(stderr, "%s: applet not found\n", argv[0]);
        return 1;
    }

    if (argv0 == "magisk" || argv0 == "magisk32" || argv0 == "magisk64") {
        if (argc > 2 && argv[1] == "--auto-selinux"sv) {
            // Switch to a SELinux context that is allowed to do everything
            int fd = open("/proc/self/attr/current", O_RDWR | O_CLOEXEC);
            if (fd >= 0) {
                if (write(fd, MAGISK_PROC_CON, sizeof(MAGISK_PROC_CON)) <= 0 &&
                    // Fall back to the root domain if the magisk one is not available yet
                    write(fd, "u:r:su:s0", sizeof("u:r:su:s0")) <= 0) {
                    fprintf(stderr, "Unable to switch SELinux context\n");
                }
                close(fd);
            }
            // Drop "--auto-selinux" and keep the program name
            argv[1] = argv[0];
            --argc;
            ++argv;
        }
        if (argc > 1 && argv[1][0] != '-') {
            // Calling applet with "magisk [applet] args..."
            --argc;
            ++argv;
            argv0 = argv[0];
        } else {
            return magisk_main(argc, argv);
        }
    }

    for (const auto &app : applets) {
        if (argv0 == app.name) {
            return app.fn(argc, argv);
        }
    }
    fprintf(stderr, "%s: applet not found\n", argv0.c_str());
    return 1;
}
