#include <sys/types.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <set>
#include <map>

#include <sqlite.hpp>
#include <core.hpp>

#include "deny.hpp"

using namespace std;

// For the following data structures:
// If package name == ISOLATED_MAGIC, or app ID == -1, it means isolated service
// If package name == WEBVIEW_ZYGOTE_MAGIC, or app ID == 1053, it means webview zygote

// Package name -> list of process names
static unique_ptr<map<string, set<string, StringCmp>, StringCmp>> pkg_to_procs_;
#define pkg_to_procs (*pkg_to_procs_)

// app ID -> list of pkg names (string_view points to a pkg_to_procs key)
static unique_ptr<map<int, set<string_view>>> app_id_to_pkgs_;
#define app_id_to_pkgs (*app_id_to_pkgs_)

// Locks the data structures above
static pthread_mutex_t data_lock = PTHREAD_MUTEX_INITIALIZER;

atomic<bool> denylist_enforced = false;

// SuList: the list holds processes that are given Magisk, everything else is clean
bool sulist_enabled = false;
static const char *table_name = "denylist";

static int get_app_id(const string &pkg) {
    if (pkg == ISOLATED_MAGIC)
        return -1;
    if (pkg == WEBVIEW_ZYGOTE_MAGIC)
        return WEBVIEW_ZYGOTE_UID;
    return MagiskD::Get().get_app_id(pkg);
}

static void update_app_id(int app_id, const string &pkg, bool remove) {
    if (app_id <= 0)
        return;
    if (remove) {
        if (auto it = app_id_to_pkgs.find(app_id); it != app_id_to_pkgs.end()) {
            it->second.erase(pkg);
            if (it->second.empty()) {
                app_id_to_pkgs.erase(it);
            }
        }
    } else {
        app_id_to_pkgs[app_id].emplace(pkg);
    }
}

// Leave /proc fd opened as we're going to read from it repeatedly
static DIR *procfp;

void crawl_procfs(const std::function<bool(int)> &fn) {
    rewinddir(procfp);
    dirent *dp;
    int pid;
    while ((dp = readdir(procfp))) {
        pid = parse_int(dp->d_name);
        if (pid > 0 && !fn(pid))
            break;
    }
}

static void *proc_monitor_entry(void *) {
    proc_monitor();
    return nullptr;
}

void rescan_apps() {
    LOGD("denylist: rescanning apps\n");
    mutex_guard lock(data_lock);
    scan_deny_apps();
}

static bool str_eql(string_view a, string_view b) { return a == b; }
static bool str_starts_with(string_view a, string_view b) { return a.starts_with(b); }

template<bool str_op(string_view, string_view) = str_eql>
static bool proc_name_match(int pid, string_view name) {
    char buf[4019];
    sprintf(buf, "/proc/%d/cmdline", pid);
    if (auto fp = open_file(buf, "re")) {
        fgets(buf, sizeof(buf), fp.get());
        if (str_op(buf, name)) {
            return true;
        }
    }
    return false;
}

bool proc_context_match(int pid, string_view context) {
    char buf[PATH_MAX];
    char con[1024] = {0};

    sprintf(buf, "/proc/%d", pid);
    if (lgetfilecon(buf, byte_data{ con, sizeof(con) })) {
        return string_view(con).starts_with(context);
    }
    return false;
}

template<bool matcher(int, string_view) = &proc_name_match>
static void kill_process(const char *name, bool multi = false) {
    crawl_procfs([=](int pid) -> bool {
        if (matcher(pid, name)) {
            kill(pid, SIGKILL);
            LOGD("denylist: kill PID=[%d] (%s)\n", pid, name);
            return multi;
        }
        return true;
    });
}

static bool validate(const char *pkg, const char *proc) {
    bool pkg_valid = false;
    bool proc_valid = true;

    if (str_eql(pkg, ISOLATED_MAGIC)) {
        pkg_valid = true;
        for (char c; (c = *proc); ++proc) {
            if (isalnum(c) || c == '_' || c == '.')
                continue;
            if (c == ':')
                break;
            proc_valid = false;
            break;
        }
    } else if (str_eql(pkg, WEBVIEW_ZYGOTE_MAGIC)) {
        pkg_valid = true;
        proc_valid = str_eql(proc, WEBVIEW_ZYGOTE_MAGIC);
    } else {
        for (char c; (c = *pkg); ++pkg) {
            if (isalnum(c) || c == '_')
                continue;
            if (c == '.') {
                pkg_valid = true;
                continue;
            }
            pkg_valid = false;
            break;
        }

        for (char c; (c = *proc); ++proc) {
            if (isalnum(c) || c == '_' || c == ':' || c == '.')
                continue;
            proc_valid = false;
            break;
        }
    }
    return pkg_valid && proc_valid;
}

static bool add_hide_set(const char *pkg, const char *proc) {
    auto p = pkg_to_procs[pkg].emplace(proc);
    if (!p.second)
        return false;
    LOGI("%s add: [%s/%s]\n", table_name, pkg, proc);
    if (!denylist_enforced)
        return true;
    if (str_eql(pkg, ISOLATED_MAGIC)) {
        // Kill all matching isolated processes
        kill_process<&proc_name_match<str_starts_with>>(proc, true);
    } else {
        kill_process(proc);
    }
    return true;
}

void scan_deny_apps() {
    if (!app_id_to_pkgs_)
        return;

    app_id_to_pkgs.clear();

    char sql[4096];
    for (auto it = pkg_to_procs.begin(); it != pkg_to_procs.end();) {
        int app_id = get_app_id(it->first);
        if (app_id == 0) {
            LOGI("denylist rm: [%s]\n", it->first.data());
            ssprintf(sql, sizeof(sql), "DELETE FROM %s WHERE package_name='%s'",
                     table_name, it->first.data());
            db_exec(sql);
            it = pkg_to_procs.erase(it);
        } else {
            update_app_id(app_id, it->first, false);
            it++;
        }
    }
}

static void clear_data() {
    pkg_to_procs_.reset(nullptr);
    app_id_to_pkgs_.reset(nullptr);
}

static bool ensure_data() {
    if (pkg_to_procs_)
        return true;

    LOGI("%s: initializing internal data structures\n", table_name);

    // The sulist table is created on demand to keep the DB version compatible with upstream
    if (sulist_enabled) {
        db_exec("CREATE TABLE IF NOT EXISTS sulist "
                "(package_name TEXT, process TEXT, PRIMARY KEY(package_name, process))");
    }

    default_new(pkg_to_procs_);
    string select_cmd = string("SELECT * FROM ") + table_name;
    bool res = db_exec(select_cmd.data(), {}, [](StringSlice columns, const DbValues &values) {
        const char *package_name;
        const char *process;
        for (int i = 0; i < columns.size(); ++i) {
            const auto &name = columns[i];
            if (name == "package_name") {
                package_name = values.get_text(i);
            } else if (name == "process") {
                process = values.get_text(i);
            }
        }
        add_hide_set(package_name, process);
    });
    if (!res)
        goto error;

    default_new(app_id_to_pkgs_);
    scan_deny_apps();

    return true;

error:
    clear_data();
    return false;
}

static int add_list(const char *pkg, const char *proc) {
    if (proc[0] == '\0')
        proc = pkg;

    if (!validate(pkg, proc))
        return DenyResponse::INVALID_PKG;

    {
        mutex_guard lock(data_lock);
        if (!ensure_data())
            return DenyResponse::ERROR;
        int app_id = get_app_id(pkg);
        if (app_id == 0)
            return DenyResponse::INVALID_PKG;
        if (!add_hide_set(pkg, proc))
            return DenyResponse::ITEM_EXIST;
        auto it = pkg_to_procs.find(pkg);
        update_app_id(app_id, it->first, false);
    }

    // Add to database
    char sql[4096];
    ssprintf(sql, sizeof(sql),
            "INSERT INTO %s (package_name, process) VALUES('%s', '%s')", table_name, pkg, proc);
    return db_exec(sql) ? DenyResponse::OK : DenyResponse::ERROR;
}

int add_list(int client) {
    string pkg = read_string(client);
    string proc = read_string(client);
    return add_list(pkg.data(), proc.data());
}

static int rm_list(const char *pkg, const char *proc) {
    {
        mutex_guard lock(data_lock);
        if (!ensure_data())
            return DenyResponse::ERROR;

        bool remove = false;

        auto it = pkg_to_procs.find(pkg);
        if (it != pkg_to_procs.end()) {
            if (proc[0] == '\0') {
                update_app_id(get_app_id(pkg), it->first, true);
                pkg_to_procs.erase(it);
                remove = true;
                LOGI("denylist rm: [%s]\n", pkg);
            } else if (it->second.erase(proc) != 0) {
                remove = true;
                LOGI("denylist rm: [%s/%s]\n", pkg, proc);
                if (it->second.empty()) {
                    update_app_id(get_app_id(pkg), it->first, true);
                    pkg_to_procs.erase(it);
                }
            }
        }

        if (!remove)
            return DenyResponse::ITEM_NOT_EXIST;
    }

    char sql[4096];
    if (proc[0] == '\0')
        ssprintf(sql, sizeof(sql), "DELETE FROM %s WHERE package_name='%s'", table_name, pkg);
    else
        ssprintf(sql, sizeof(sql),
                "DELETE FROM %s WHERE package_name='%s' AND process='%s'", table_name, pkg, proc);
    return db_exec(sql) ? DenyResponse::OK : DenyResponse::ERROR;
}

int rm_list(int client) {
    string pkg = read_string(client);
    string proc = read_string(client);
    return rm_list(pkg.data(), proc.data());
}

void ls_list(int client) {
    {
        mutex_guard lock(data_lock);
        if (!ensure_data()) {
            write_int(client, static_cast<int>(DenyResponse::ERROR));
            return;
        }

        scan_deny_apps();
        write_int(client,static_cast<int>(DenyResponse::OK));

        for (const auto &[pkg, procs] : pkg_to_procs) {
            for (const auto &proc : procs) {
                write_int(client, pkg.size() + proc.size() + 1);
                xwrite(client, pkg.data(), pkg.size());
                xwrite(client, "|", 1);
                xwrite(client, proc.data(), proc.size());
            }
        }
    }
    write_int(client, 0);
    close(client);
}

void update_sulist_config(bool enable) {
    MagiskD::Get().set_db_setting(DbEntryKey::SulistConfig, enable);
}

// Fall back to the plain DenyList when SuList cannot be used
static void reset_sulist() {
    if (sulist_enabled) {
        sulist_enabled = false;
        table_name = "denylist";
        update_sulist_config(false);
    }
}

int enable_deny() {
    if (denylist_enforced) {
        return DenyResponse::OK;
    } else {
        mutex_guard lock(data_lock);

        if (access("/proc/self/ns/mnt", F_OK) != 0) {
            LOGW("The kernel does not support mount namespace\n");
            reset_sulist();
            return DenyResponse::NO_NS;
        }

        if (sulist_enabled && strcmp(get_magisk_tmp(), "/sbin") == 0) {
            // Giving a process its own copy of /sbin is not supported
            LOGE("SuList is not supported when the Magisk tmpfs is /sbin\n");
            reset_sulist();
            return DenyResponse::ERROR;
        }

        if (procfp == nullptr && (procfp = opendir("/proc")) == nullptr) {
            reset_sulist();
            return DenyResponse::ERROR;
        }

        LOGI("* Enable %s\n", sulist_enabled ? "SuList" : "DenyList");

        if (!ensure_data()) {
            reset_sulist();
            return DenyResponse::ERROR;
        }

        denylist_enforced = true;

        // Trace zygote with ptrace. DenyList reverts the mounts of every listed process
        // right after it is forked, SuList does the opposite.
        if (new_daemon_thread(&proc_monitor_entry)) {
            denylist_enforced = false;
            reset_sulist();
            return DenyResponse::ERROR;
        }

        if (sulist_enabled) {
            // Modules might need to modify SystemUI and Settings
            add_hide_set("com.android.systemui", "com.android.systemui");
            add_hide_set("com.android.settings", "com.android.settings");
        }
    }

    MagiskD::Get().set_db_setting(DbEntryKey::DenylistConfig, true);
    return DenyResponse::OK;
}

int disable_deny() {
    // SuList cannot be turned off without a reboot
    if (sulist_enabled)
        return DenyResponse::SULIST_NO_DISABLE;

    if (denylist_enforced.exchange(false)) {
        LOGI("* Disable DenyList\n");
        if (monitor_thread != (pthread_t) -1)
            pthread_kill(monitor_thread, SIGTERMTHRD);
    }
    MagiskD::Get().set_db_setting(DbEntryKey::DenylistConfig, false);
    return DenyResponse::OK;
}

void initialize_denylist() {
    if (!denylist_enforced) {
        if (MagiskD::Get().get_db_setting(DbEntryKey::DenylistConfig)) {
            // Need to know the SuList status before enabling
            if (MagiskD::Get().get_db_setting(DbEntryKey::SulistConfig)) {
                sulist_enabled = true;
                table_name = "sulist";
            }
            enable_deny();
        }
    }
}

bool is_deny_target(int uid, string_view process, int max_len) {
    mutex_guard lock(data_lock);
    if (!ensure_data())
        return false;

    int app_id = to_app_id(uid);

    // The manager always has Magisk in SuList mode, and never is a DenyList target
    int manager_uid = MagiskD::Get().get_manager_uid(uid / 100000);
    if (manager_uid >= 0 && to_app_id(manager_uid) == app_id)
        return sulist_enabled;

    if (app_id >= 90000) {
        if (auto it = pkg_to_procs.find(ISOLATED_MAGIC); it != pkg_to_procs.end()) {
            for (const auto &s : it->second) {
                if (s.length() > max_len && process.length() > max_len && s.starts_with(process))
                    return true;
                if (process.starts_with(s))
                    return true;
            }
        }
        return false;
    } else {
        auto it = app_id_to_pkgs.find(app_id);
        if (it == app_id_to_pkgs.end())
            return false;
        for (const auto &pkg : it->second) {
            const auto &procs = pkg_to_procs.find(pkg)->second;
            if (procs.count(process))
                return true;
            for (const auto &s : procs) {
                if (s.length() > max_len && process.length() > max_len && s.starts_with(process))
                    return true;
            }
        }
    }
    return false;
}

bool is_uid_on_list(int uid) {
    mutex_guard lock(data_lock);
    if (!app_id_to_pkgs_ || !pkg_to_procs_)
        return false;
    auto it = app_id_to_pkgs.find(to_app_id(uid));
    if (it == app_id_to_pkgs.end())
        return false;
    for (const auto &pkg : it->second) {
        if (auto p = pkg_to_procs.find(pkg); p != pkg_to_procs.end() && !p->second.empty())
            return true;
    }
    return false;
}
