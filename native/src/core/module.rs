use crate::consts::{
    INTERNAL_DIR, MAGISK_FILE_CON, MODULEMNT, MODULEROOT, MODULEUPGRADE, PREINITMIRR, WORKERDIR,
};
use crate::daemon::MagiskD;
use crate::ffi::{ModuleInfo, exec_module_scripts, exec_script, get_magisk_tmp, switch_mnt_ns};
use crate::mount::setup_module_mount;
use crate::resetprop::load_prop_file;
use base::{
    DirEntry, Directory, FsPathBuilder, LoggedResult, OsResult, ResultExt, SilentLogExt, Utf8CStr,
    Utf8CStrBuf, Utf8CString, WalkResult, clone_attr, cstr, debug, error, info, parse_mount_info,
    warn,
};
use nix::fcntl::OFlag;
use nix::mount::{MsFlags, mount};
use nix::unistd::UnlinkatFlags;
use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::AsRawFd;
use std::path::{Component, Path};
use std::process::Command;

const MAGISK_BIN_INJECT_PARTITIONS: [&Utf8CStr; 4] = [
    cstr!("/system/"),
    cstr!("/vendor/"),
    cstr!("/product/"),
    cstr!("/system_ext/"),
];

const SECONDARY_READ_ONLY_PARTITIONS: [&Utf8CStr; 3] =
    [cstr!("/vendor"), cstr!("/product"), cstr!("/system_ext")];

const SECONDARY_PARTITION_NAMES: [&str; 3] = ["vendor", "product", "system_ext"];

// Additional supported partitions without a /system/<part> symlink. Modules can only
// target these through the `MODDIR/root/<partition>` mount API.
const EXTRA_PARTITIONS: [&str; 19] = [
    "odm",
    "vendor_dlkm",
    "odm_dlkm",
    "prism",
    "optics",
    "oem",
    "apex",
    // my_* partitions
    "my_custom",
    "my_engineering",
    "my_heytap",
    "my_manifest",
    "my_preload",
    "my_product",
    "my_region",
    "my_stock",
    "my_version",
    "my_company",
    "my_carrier",
    "my_bigball",
];

/// State of the dynamically mounted MagiskSU
#[derive(Default)]
pub struct SuMountState {
    enabled: bool,
    // Mount points created by mount_su
    targets: Vec<String>,
}

type FsNodeMap = BTreeMap<String, FsNode>;

macro_rules! module_log {
    ($($args:tt)+) => {
        debug!("{:8}: {} <- {}", $($args)+)
    }
}

#[allow(unused_variables)]
fn bind_mount(reason: &str, src: &Utf8CStr, dest: &Utf8CStr, rec: bool) {
    module_log!(reason, dest, src);
    // Ignore any kind of error here. If a single bind mount fails due to selinux permissions or
    // kernel limitations, don't let it break module mount entirely.
    src.bind_mount_to(dest, rec).log_ok();
    dest.remount_mount_point_flags(MsFlags::MS_RDONLY).log_ok();
}

fn mount_dummy<'a>(
    reason: &str,
    src: &Utf8CStr,
    dest: &'a Utf8CStr,
    is_dir: bool,
) -> OsResult<'a, ()> {
    if is_dir {
        dest.mkdir(0o000)?;
    } else {
        dest.create(OFlag::O_CREAT | OFlag::O_RDONLY | OFlag::O_CLOEXEC, 0o000)?;
    }
    bind_mount(reason, src, dest, false);
    Ok(())
}

// File path that act like a stack, popping out the last element
// automatically when out of scope. Using Rust's lifetime mechanism,
// we can ensure the buffer will never be incorrectly copied or modified.
// After calling append or reborrow, the mutable reference's lifetime is
// "transferred" to the returned object, and the compiler will guarantee
// that the original mutable reference can only be reused if and only if
// the newly created instance is destroyed.
struct PathTracker<'a> {
    path: &'a mut dyn Utf8CStrBuf,
    len: usize,
}

impl PathTracker<'_> {
    fn from<'a>(path: &'a mut dyn Utf8CStrBuf) -> PathTracker<'a> {
        let len = path.len();
        PathTracker { path, len }
    }

    fn append(&mut self, name: &str) -> PathTracker<'_> {
        let len = self.path.len();
        self.path.append_path(name);
        PathTracker {
            path: self.path,
            len,
        }
    }

    fn reborrow(&mut self) -> PathTracker<'_> {
        Self::from(self.path)
    }
}

impl Drop for PathTracker<'_> {
    // Revert back to the original state after finish using the buffer
    fn drop(&mut self) {
        self.path.truncate(self.len);
    }
}

// The comments for this struct assume real = "/system/bin"
struct ModulePaths<'a> {
    real: PathTracker<'a>,
    module: PathTracker<'a>,
    module_mnt: PathTracker<'a>,
}

impl ModulePaths<'_> {
    fn new<'a>(
        real: &'a mut dyn Utf8CStrBuf,
        module: &'a mut dyn Utf8CStrBuf,
        module_mnt: &'a mut dyn Utf8CStrBuf,
    ) -> ModulePaths<'a> {
        real.append_path("/");
        module.append_path(MODULEROOT);
        module_mnt
            .append_path(get_magisk_tmp())
            .append_path(MODULEMNT);
        ModulePaths {
            real: PathTracker::from(real),
            module: PathTracker::from(module),
            module_mnt: PathTracker::from(module_mnt),
        }
    }

    // For the `MODDIR/root/<partition>` API, real = "/<partition>",
    // module = "/data/adb/modules/{module}/root/<partition>"
    fn append_root_part(&mut self, part: &str) -> ModulePaths<'_> {
        let sub = format!("root/{part}");
        ModulePaths {
            real: self.real.append(part),
            module: self.module.append(&sub),
            module_mnt: self.module_mnt.append(&sub),
        }
    }

    fn set_module(&mut self, module: &str) -> ModulePaths<'_> {
        ModulePaths {
            real: self.real.reborrow(),
            module: self.module.append(module),
            module_mnt: self.module_mnt.append(module),
        }
    }

    fn append(&mut self, name: &str) -> ModulePaths<'_> {
        ModulePaths {
            real: self.real.append(name),
            module: self.module.append(name),
            module_mnt: self.module_mnt.append(name),
        }
    }

    // Returns "/system/bin"
    fn real(&self) -> &Utf8CStr {
        self.real.path
    }

    // Returns "/data/adb/modules/{module}/system/bin"
    fn module(&self) -> &Utf8CStr {
        self.module.path
    }

    // Returns "$MAGISK_TMP/.magisk/modules/{module}/system/bin"
    fn module_mnt(&self) -> &Utf8CStr {
        self.module_mnt.path
    }
}

// The comments for this struct assume real = "/system/bin"
struct MountPaths<'a> {
    real: PathTracker<'a>,
    worker: PathTracker<'a>,
}

impl MountPaths<'_> {
    fn new<'a>(real: &'a mut dyn Utf8CStrBuf, worker: &'a mut dyn Utf8CStrBuf) -> MountPaths<'a> {
        real.append_path("/");
        worker.append_path(get_magisk_tmp()).append_path(WORKERDIR);
        MountPaths {
            real: PathTracker::from(real),
            worker: PathTracker::from(worker),
        }
    }

    fn append(&mut self, name: &str) -> MountPaths<'_> {
        MountPaths {
            real: self.real.append(name),
            worker: self.worker.append(name),
        }
    }

    fn reborrow(&mut self) -> MountPaths<'_> {
        MountPaths {
            real: self.real.reborrow(),
            worker: self.worker.reborrow(),
        }
    }

    // Returns "/system/bin"
    fn real(&self) -> &Utf8CStr {
        self.real.path
    }

    // Returns "$MAGISK_TMP/.magisk/worker/system/bin"
    fn worker(&self) -> &Utf8CStr {
        self.worker.path
    }
}

enum FsNode {
    Directory { children: FsNodeMap },
    File { src: Utf8CString },
    Symlink { target: Utf8CString },
    MagiskLink,
    Whiteout,
}

impl FsNode {
    fn new_dir() -> FsNode {
        FsNode::Directory {
            children: BTreeMap::new(),
        }
    }

    fn collect(&mut self, mut paths: ModulePaths) -> LoggedResult<()> {
        let FsNode::Directory { children } = self else {
            return Ok(());
        };
        let mut dir = Directory::open(paths.module())?;

        while let Some(entry) = dir.read()? {
            let entry_paths = paths.append(entry.name());
            let path = entry_paths.module();
            if entry.is_dir() {
                let node = children
                    .entry(entry.name().to_string())
                    .or_insert_with(FsNode::new_dir);
                node.collect(entry_paths)?;
            } else if entry.is_symlink() {
                // Read the link and store its target
                let mut link = cstr::buf::default();
                path.read_link(&mut link)?;
                children
                    .entry(entry.name().to_string())
                    .or_insert_with(|| FsNode::Symlink {
                        target: link.to_owned(),
                    });
            } else {
                if entry.is_char_device() {
                    let attr = path.get_attr()?;
                    if attr.is_whiteout() {
                        children
                            .entry(entry.name().to_string())
                            .or_insert_with(|| FsNode::Whiteout);
                        continue;
                    }
                }
                if entry_paths.real().exists() {
                    clone_attr(entry_paths.real(), path)?;
                }
                children
                    .entry(entry.name().to_string())
                    .or_insert_with(|| FsNode::File {
                        // Make sure to mount from module_mnt, not module
                        src: entry_paths.module_mnt().to_owned(),
                    });
            }
        }

        Ok(())
    }

    // The parent node has to be tmpfs if:
    // - Target does not exist
    // - Source or target is a symlink (since we cannot bind mount symlink)
    // - Source is whiteout (used for removal)
    fn parent_should_be_tmpfs(&self, target_path: &Utf8CStr) -> bool {
        match self {
            FsNode::Directory { .. } | FsNode::File { .. } => {
                if let Ok(attr) = target_path.get_attr() {
                    attr.is_symlink()
                } else {
                    true
                }
            }
            _ => true,
        }
    }

    fn children(&mut self) -> Option<&mut FsNodeMap> {
        match self {
            FsNode::Directory { children } => Some(children),
            _ => None,
        }
    }

    fn commit(&mut self, mut path: MountPaths, is_root_dir: bool) -> LoggedResult<()> {
        match self {
            FsNode::Directory { children } => {
                let mut is_tmpfs = false;

                // First determine whether tmpfs is required
                children.retain(|name, node| {
                    if name == ".replace" {
                        return if is_root_dir {
                            warn!("Unable to replace '{}', ignore request", path.real());
                            false
                        } else {
                            is_tmpfs = true;
                            true
                        };
                    }

                    let path = path.append(name);
                    if node.parent_should_be_tmpfs(path.real()) {
                        if is_root_dir {
                            // Ignore the unsupported child node
                            warn!("Unable to add '{}', skipped", path.real());
                            return false;
                        }
                        is_tmpfs = true;
                    }
                    true
                });

                if is_tmpfs {
                    self.commit_tmpfs(path.reborrow())?;
                    // Transitioning from non-tmpfs to tmpfs, we need to actually mount the
                    // worker dir to dest after all children are committed.
                    bind_mount("move", path.worker(), path.real(), true);
                    path.real().set_mount_shared(false).log_ok();
                } else {
                    for (name, node) in children {
                        let path = path.append(name);
                        node.commit(path, false)?;
                    }
                }
            }
            FsNode::File { src } => {
                bind_mount("mount", src, path.real(), false);
            }
            _ => {
                error!("Unable to handle '{}': parent should be tmpfs", path.real());
            }
        }

        Ok(())
    }

    fn commit_tmpfs(&mut self, mut path: MountPaths) -> LoggedResult<()> {
        match self {
            FsNode::Directory { children } => {
                path.worker().mkdirs(0o000)?;
                if path.real().exists() {
                    clone_attr(path.real(), path.worker())?;
                } else if let Some(p) = path.worker().parent_dir() {
                    let parent = Utf8CString::from(p);
                    clone_attr(&parent, path.worker())?;
                }

                // Check whether a file named '.replace' exists
                if let Some(FsNode::File { src }) = children.remove(".replace")
                    && let Some(replace_dir) = src.parent_dir()
                {
                    for (name, node) in children {
                        let path = path.append(name);
                        match node {
                            FsNode::Directory { .. } => {
                                // For replace, we don't need to traverse any deeper for mirroring.
                                // We can simply just bind mount the module dir to worker dir.
                                let src = Utf8CString::from(replace_dir).join_path(name);
                                mount_dummy("mount", &src, path.worker(), true)?;
                            }
                            _ => node.commit_tmpfs(path)?,
                        }
                    }

                    // If performing replace, we skip mirroring
                    return Ok(());
                }

                // Traverse the real directory and mount mirror files
                if let Ok(mut dir) = Directory::open(path.real()) {
                    while let Ok(Some(entry)) = dir.read() {
                        if children.contains_key(entry.name().as_str()) {
                            // Should not be mirrored, next
                            continue;
                        }

                        let path = path.append(entry.name());

                        if entry.is_dir() {
                            // At the first glance, it looks like we can directly mount the
                            // real dir to worker dir as mirror. However, this should NOT be done,
                            // because init will track these mounts with dev.mnt, causing issues.
                            // We unfortunately have to traverse recursively for mirroring.
                            FsNode::new_dir().commit_tmpfs(path)?;
                        } else if entry.is_symlink() {
                            let mut link = cstr::buf::default();
                            entry.read_link(&mut link).log_ok();
                            FsNode::Symlink {
                                target: link.to_owned(),
                            }
                            .commit_tmpfs(path)?;
                        } else {
                            // Mount the mirror file
                            mount_dummy("mirror", path.real(), path.worker(), false)?;
                        }
                    }
                }

                // Finally, commit children
                for (name, node) in children {
                    let path = path.append(name);
                    node.commit_tmpfs(path)?;
                }
            }
            FsNode::File { src } => {
                mount_dummy("mount", src, path.worker(), false)?;
            }
            FsNode::Symlink { target } => {
                module_log!("mklink", path.worker(), target);
                path.worker().create_symlink_to(target)?;
                if path.real().exists() {
                    clone_attr(path.real(), path.worker())?;
                }
            }
            FsNode::MagiskLink => {
                if let Some(name) = path.real().file_name()
                    && name == "supolicy"
                {
                    module_log!("mklink", path.worker(), "./magiskpolicy");
                    path.worker().create_symlink_to(cstr!("./magiskpolicy"))?;
                } else {
                    module_log!("mklink", path.worker(), "./magisk");
                    path.worker().create_symlink_to(cstr!("./magisk"))?;
                }
            }
            FsNode::Whiteout => {
                module_log!("delete", path.real(), "null");
            }
        }
        Ok(())
    }
}

fn get_path_env() -> String {
    std::env::var_os("PATH")
        .and_then(|s| s.into_string().ok())
        .unwrap_or_default()
}

fn inject_magisk_bins(system: &mut FsNode, is_emulator: bool) {
    fn inject(children: &mut FsNodeMap) {
        let mut path = cstr::buf::default().join_path(get_magisk_tmp());

        // Inject binaries

        let len = path.len();
        path.append_path("magisk");
        children.insert(
            "magisk".to_string(),
            FsNode::File {
                src: path.to_owned(),
            },
        );

        path.truncate(len);
        path.append_path("magiskpolicy");
        children.insert(
            "magiskpolicy".to_string(),
            FsNode::File {
                src: path.to_owned(),
            },
        );

        // Inject applet symlinks
        children.insert("su".to_string(), FsNode::MagiskLink);
        children.insert("resetprop".to_string(), FsNode::MagiskLink);
        children.insert("magiskhide".to_string(), FsNode::MagiskLink);
        children.insert("supolicy".to_string(), FsNode::MagiskLink);
    }

    // Strip /system prefix to insert correct node
    fn strip_system_prefix(orig_item: &str) -> String {
        match orig_item.strip_prefix("/system/") {
            Some(rest) => format!("/{rest}"),
            None => orig_item.to_string(),
        }
    }

    let path_env = get_path_env();
    let mut candidates = vec![];

    for orig_item in path_env.split(':') {
        // Filter non-suitable paths
        if !MAGISK_BIN_INJECT_PARTITIONS
            .iter()
            .any(|p| orig_item.starts_with(p.as_str()))
        {
            continue;
        }
        // Flatten apex path is not suitable too
        if orig_item.starts_with("/system/apex/") {
            continue;
        }

        // We want to keep /system/xbin/su on emulators (for debugging)
        if is_emulator && orig_item.starts_with("/system/xbin") {
            continue;
        }

        // Override existing su first
        let su_path = Utf8CString::from(format!("{orig_item}/su"));
        if su_path.exists() {
            let item = strip_system_prefix(orig_item);
            candidates.push((item, 0));
            break;
        }

        let path = Utf8CString::from(orig_item);
        if let Ok(attr) = path.get_attr()
            && (attr.st.st_mode & 0x0001) != 0
            && let Ok(mut dir) = Directory::open(&path)
        {
            let mut count = 0;
            if dir
                .pre_order_walk(|e| {
                    if e.is_file() {
                        count += 1;
                    }
                    Ok(WalkResult::Continue)
                })
                .is_err()
            {
                // Skip, we cannot ensure the result is correct
                continue;
            }
            let item = strip_system_prefix(orig_item);
            candidates.push((item, count));
        }
    }

    // Sort by amount of files
    candidates.sort_by_key(|&(_, count)| count);

    'path_loop: for candidate in candidates {
        let components = Path::new(&candidate.0)
            .components()
            .filter(|c| matches!(c, Component::Normal(_)))
            .filter_map(|c| c.as_os_str().to_str());

        let mut curr = match system {
            FsNode::Directory { children } => children,
            _ => continue,
        };

        for dir in components {
            let node = curr.entry(dir.to_owned()).or_insert_with(FsNode::new_dir);
            match node {
                FsNode::Directory { children } => curr = children,
                _ => continue 'path_loop,
            }
        }

        // Found a suitable path, done
        inject(curr);
        return;
    }

    // If still not found, directly inject into /system/bin
    let node = system
        .children()
        .map(|c| c.entry("bin".to_string()).or_insert_with(FsNode::new_dir));
    if let Some(FsNode::Directory { children }) = node {
        inject(children)
    }
}

fn upgrade_modules() -> LoggedResult<()> {
    let mut upgrade = Directory::open(cstr!(MODULEUPGRADE)).silent()?;
    let root = Directory::open(cstr!(MODULEROOT))?;
    while let Some(e) = upgrade.read()? {
        if !e.is_dir() {
            continue;
        }
        let module_name = e.name();
        let mut disable = false;
        // Cleanup old module if exists
        if root.contains_path(module_name) {
            let module = root.open_as_dir_at(module_name)?;
            // If the old module is disabled, we need to also disable the new one
            disable = module.contains_path(cstr!("disable"));
            module.remove_all()?;
            root.unlink_at(module_name, UnlinkatFlags::RemoveDir)?;
        }
        info!("Upgrade / New module: {module_name}");
        e.rename_to(&root, module_name)?;
        if disable {
            let path = cstr::buf::default()
                .join_path(module_name)
                .join_path("disable");
            let _ = root.open_as_file_at(
                &path,
                OFlag::O_RDONLY | OFlag::O_CREAT | OFlag::O_CLOEXEC,
                0,
            )?;
        }
    }
    upgrade.remove_all()?;
    cstr!(MODULEUPGRADE).remove()?;
    Ok(())
}

fn for_each_module(mut func: impl FnMut(&DirEntry) -> LoggedResult<()>) -> LoggedResult<()> {
    let mut root = Directory::open(cstr!(MODULEROOT))?;
    while let Some(ref e) = root.read()? {
        if e.is_dir() && e.name() != ".core" {
            func(e)?;
        }
    }
    Ok(())
}

pub fn disable_modules() {
    for_each_module(|e| {
        clean_early_mount(e.name().as_str());
        let dir = e.open_as_dir()?;
        dir.open_as_file_at(
            cstr!("disable"),
            OFlag::O_RDONLY | OFlag::O_CREAT | OFlag::O_CLOEXEC,
            0,
        )?;
        Ok(())
    })
    .log_ok();
}

fn run_uninstall_script(module_name: &Utf8CStr) {
    let script = cstr::buf::default()
        .join_path(MODULEROOT)
        .join_path(module_name)
        .join_path("uninstall.sh");
    exec_script(&script);
}

pub fn remove_modules() {
    for_each_module(|e| {
        clean_early_mount(e.name().as_str());
        let dir = e.open_as_dir()?;
        if dir.contains_path(cstr!("uninstall.sh")) {
            run_uninstall_script(e.name());
        }
        Ok(())
    })
    .log_ok();
    cstr!(MODULEROOT).remove_all().log_ok();
}

// Early mount files of a module are copied to the preinit partition, drop them when the
// module is removed or disabled so they stop being applied on next boot
fn clean_early_mount(name: &str) {
    let path = cstr::buf::default()
        .join_path(get_magisk_tmp())
        .join_path(PREINITMIRR)
        .join_path(name)
        .join_path("early-mount");
    if path.exists() {
        path.remove_all().log_ok();
    }
}

// Module sepolicy.rule files are normally loaded by magiskinit from the preinit partition.
// Rules that were never loaded (module files added or changed without a reboot) are applied
// here right away, the preinit copy is synced afterwards by sync_preinit_sepolicy_rules().
fn preinit_rule_path() -> String {
    format!("{}/{}/sepolicy.rule", get_magisk_tmp(), PREINITMIRR)
}

fn read_module_rules(modules: &[ModuleInfo]) -> Vec<(String, String)> {
    let mut names: Vec<&str> = modules.iter().map(|m| m.name.as_str()).collect();
    names.sort();
    names
        .into_iter()
        .filter_map(|name| {
            let path = format!("{MODULEROOT}/{name}/sepolicy.rule");
            std::fs::read_to_string(&path)
                .ok()
                .map(|content| (path, content))
        })
        .collect()
}

pub fn apply_pending_sepolicy_rules(modules: &[ModuleInfo]) {
    let loaded = std::fs::read_to_string(preinit_rule_path()).unwrap_or_default();
    let magiskpolicy = format!("{}/magiskpolicy", get_magisk_tmp());
    for (path, content) in read_module_rules(modules) {
        let rule = content.trim();
        if rule.is_empty() || loaded.contains(rule) {
            continue;
        }
        info!("sepolicy: applying [{path}]");
        let ok = Command::new(&magiskpolicy)
            .args(["--live", "--apply", &path])
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            warn!("sepolicy: failed to apply [{path}]");
        }
    }
}

// Same format as copy_preinit_files() in util_functions.sh
pub fn sync_preinit_sepolicy_rules(modules: &[ModuleInfo]) {
    let path = preinit_rule_path();
    // The preinit directory is not available on every device
    if !Path::new(&path).parent().is_some_and(|p| p.exists()) {
        return;
    }
    let mut all = String::new();
    for (_, content) in read_module_rules(modules) {
        all.push_str(&content);
        all.push('\n');
    }
    let loaded = std::fs::read_to_string(&path).unwrap_or_default();
    if loaded != all {
        info!("sepolicy: refresh preinit rules");
        std::fs::write(&path, all).log_ok();
    }
}

fn collect_modules() -> Vec<ModuleInfo> {
    let mut modules = Vec::new();

    for_each_module(|e| {
        let name = e.name();
        let dir = e.open_as_dir()?;
        if dir.contains_path(cstr!("remove")) {
            info!("{name}: remove");
            if dir.contains_path(cstr!("uninstall.sh")) {
                run_uninstall_script(name);
            }
            clean_early_mount(name);
            dir.remove_all()?;
            e.unlink()?;
            return Ok(());
        }
        dir.unlink_at(cstr!("update"), UnlinkatFlags::NoRemoveDir)
            .ok();
        if dir.contains_path(cstr!("disable")) {
            clean_early_mount(name);
            return Ok(());
        }
        modules.push(ModuleInfo {
            name: name.to_string(),
        });
        Ok(())
    })
    .log_ok();

    modules
}

impl MagiskD {
    pub fn handle_modules(&self) {
        setup_module_mount();
        upgrade_modules().ok();

        let modules = collect_modules();
        exec_module_scripts(cstr!("post-fs-data"), &modules);

        // Recollect modules (module scripts could remove itself)
        let modules = collect_modules();
        apply_pending_sepolicy_rules(&modules);
        self.apply_modules(&modules, true);

        self.module_list.set(modules).ok();
    }

    // SuList: give a process its own Magisk tmpfs and module mounts. It should be called in
    // a forked child, as it enters the mount namespace of the target process.
    pub fn sulist_mount(&self, pid: i32) {
        let r = || -> LoggedResult<()> {
            let tmp = get_magisk_tmp();
            if tmp == "/sbin" {
                // Not supported, see enable_deny()
                return Ok(());
            }

            // Keep a handle on the original Magisk tmpfs, it is not reachable after
            // switching mount namespace
            let src_dir = Directory::open(tmp)?;
            let src_fd = src_dir.as_raw_fd();

            if switch_mnt_ns(pid) != 0 {
                return Ok(());
            }
            debug!("sulist: handling PID=[{pid}]");

            // Make sure none of our mounts leak out of this namespace
            cstr!("/").set_mount_private(true)?;

            // Magisk tmpfs
            mount(
                Some("magisk"),
                tmp,
                Some("tmpfs"),
                MsFlags::empty(),
                Some("mode=755"),
            )
            .log()?;
            tmp.set_secontext(cstr!(MAGISK_FILE_CON)).log_ok();

            // Copy binaries and create applet links
            for name in ["magisk", "magiskpolicy"] {
                let src = Utf8CString::from(format!("/proc/self/fd/{src_fd}/{name}"));
                if !src.exists() {
                    continue;
                }
                let dest = cstr::buf::default().join_path(tmp).join_path(name);
                std::fs::copy(src.as_str(), dest.as_str()).log()?;
                clone_attr(&src, &dest).log_ok();
            }
            for (link, target) in [
                ("su", cstr!("./magisk")),
                ("resetprop", cstr!("./magisk")),
                ("magiskhide", cstr!("./magisk")),
                ("supolicy", cstr!("./magiskpolicy")),
            ] {
                let l = cstr::buf::default().join_path(tmp).join_path(link);
                l.create_symlink_to(target).log_ok();
            }

            // Internal directory, it is bind mounted on itself so everything inside
            // can be dropped at once when we are done
            let intl = cstr::buf::default().join_path(tmp).join_path(INTERNAL_DIR);
            intl.mkdir(0o755)?;
            intl.set_secontext(cstr!(MAGISK_FILE_CON)).log_ok();
            intl.bind_mount_to(&intl, false)?;
            setup_module_mount();

            let worker = cstr::buf::default().join_path(tmp).join_path(WORKERDIR);
            worker.mkdir(0)?;
            mount(
                Some("magisk"),
                &*worker,
                Some("tmpfs"),
                MsFlags::empty(),
                Some("mode=755"),
            )
            .log()?;
            worker.set_mount_private(false).log_ok();

            // Mount module files and MagiskSU
            if let Some(modules) = self.module_list.get() {
                self.apply_modules(modules, false);
            }
            let _ = self.mount_su();

            // Hide the internal directory, mounts created from it stay alive
            intl.unmount().log_ok();
            Ok(())
        }();
        r.log_ok();
    }

    pub fn su_mounted(&self) -> bool {
        self.su_mount.lock().enabled
    }

    // Mount MagiskSU (su, resetprop, etc.) into PATH. This is done after boot completes
    // so Magisk is not visible to anything started early (e.g. zygote).
    pub fn enable_mount_su(&self) {
        let mut state = self.su_mount.lock();
        if state.enabled {
            return;
        }
        info!("* Mount MagiskSU");
        state.targets = self.mount_su();
        state.enabled = true;
    }

    // Undo enable_mount_su(), used when zygote restarts
    pub fn disable_unmount_su(&self) {
        let mut state = self.su_mount.lock();
        if !state.enabled {
            return;
        }
        info!("* Unmount MagiskSU");
        // Deeper mount points were sorted last, unmount them first
        for mut target in state.targets.drain(..).rev() {
            Utf8CStr::from_string(&mut target).unmount().ok();
        }
        state.enabled = false;
    }

    fn mount_su(&self) -> Vec<String> {
        // Nothing to inject if Magisk binaries are already available in PATH
        if get_magisk_tmp() == "/sbin" && get_path_env().split(':').any(|s| s == "/sbin") {
            return Vec::new();
        }

        fn magisk_mounts() -> BTreeSet<String> {
            parse_mount_info("self")
                .into_iter()
                .filter(|info| info.source == "magisk")
                .map(|info| info.target)
                .collect()
        }
        let before = magisk_mounts();

        let mut worker_buf = cstr::buf::default();
        worker_buf
            .append_path(get_magisk_tmp())
            .append_path(WORKERDIR);
        let worker = worker_buf.as_utf8_cstr();

        // Stack a clean tmpfs on top of the worker dir, it is dropped afterwards.
        // Mounts made out of it stay alive without the worker.
        if mount(
            Some("magisk"),
            worker,
            Some("tmpfs"),
            MsFlags::empty(),
            Some("mode=755"),
        )
        .is_err()
        {
            warn!("mount_su: unable to mount worker tmpfs");
            return Vec::new();
        }
        worker.set_mount_private(false).log_ok();

        let mut system = FsNode::new_dir();
        inject_magisk_bins(&mut system, self.is_emulator);

        let mut buf1 = cstr::buf::dynamic(256);
        let mut buf2 = cstr::buf::dynamic(256);
        let mut paths = MountPaths::new(&mut buf1, &mut buf2);
        system.commit(paths.append("system"), true).log_ok();

        worker.unmount().ok();

        let tmp = get_magisk_tmp();
        let mut targets: Vec<String> = magisk_mounts()
            .difference(&before)
            .filter(|t| !Path::new(t).starts_with(tmp.as_str()))
            .cloned()
            .collect();
        // Sorted: parents come before their children
        targets.sort();
        targets
    }

    fn apply_modules(&self, module_list: &[ModuleInfo], load_props: bool) {
        let mut system = FsNode::new_dir();

        // Roots of partitions which can only be modified with the `root` mount API
        let mut extra_roots: BTreeMap<&str, FsNode> = BTreeMap::new();
        for part in EXTRA_PARTITIONS {
            let real = Utf8CString::from(format!("/{part}"));
            if let Ok(attr) = real.get_attr()
                && attr.is_dir()
            {
                extra_roots.insert(part, FsNode::new_dir());
            }
        }

        // Create buffers for paths
        let mut buf1 = cstr::buf::dynamic(256);
        let mut buf2 = cstr::buf::dynamic(256);
        let mut buf3 = cstr::buf::dynamic(256);

        let mut paths = ModulePaths::new(&mut buf1, &mut buf2, &mut buf3);

        // Step 1: Create virtual filesystem tree
        //
        // In this step, there is zero logic applied during tree construction; we simply collect and
        // record the union of all module filesystem trees under each of their /system directory.

        for info in module_list {
            let mut paths = paths.set_module(&info.name);

            // Read props
            let prop = paths.append("system.prop");
            if load_props && prop.module().exists() {
                load_prop_file(prop.module());
            }
            drop(prop);

            // Check whether skip mounting
            let skip = paths.append("skip_mount");
            if skip.module().exists() {
                continue;
            }
            drop(skip);

            // Double check whether the system folder exists
            let sys = paths.append("system");
            if sys.module().exists() {
                info!("{}: loading module files", &info.name);
                system.collect(sys).log_ok();
            } else {
                drop(sys);
            }

            // New mount API: MODDIR/root/<partition>
            let root_api = paths.append("root");
            let has_root_api = root_api.module().exists();
            drop(root_api);
            if has_root_api {
                info!("{}: loading new mount files api", &info.name);
                let parts = ["system"]
                    .into_iter()
                    .chain(SECONDARY_PARTITION_NAMES)
                    .chain(EXTRA_PARTITIONS);
                for part in parts {
                    let p = paths.append_root_part(part);
                    if !p.module().exists() {
                        continue;
                    }
                    let node = if part == "system" {
                        Some(&mut system)
                    } else if SECONDARY_PARTITION_NAMES.contains(&part) {
                        // Treated as /system/<part>, extracted in step 3
                        system
                            .children()
                            .map(|c| c.entry(part.to_string()).or_insert_with(FsNode::new_dir))
                    } else {
                        extra_roots.get_mut(part)
                    };
                    if let Some(node) = node {
                        node.collect(p).log_ok();
                    }
                }
            }
        }

        // Step 2: Magisk's own binaries (su, etc.) are not injected here. They are mounted
        // dynamically after boot completes, see enable_mount_su().

        // Step 3: Extract all supported read-only partition roots
        //
        // For simplicity and backwards compatibility on older Android versions, when constructing
        // Magisk modules, we always assume that there is only a single read-only partition mounted
        // at /system. However, on modern Android there are actually multiple read-only partitions
        // mounted at their respective paths. We need to extract these subtrees out of the main
        // tree and treat them as individual trees.

        let mut roots = BTreeMap::new(); /* mapOf(partition_name -> FsNode) */
        if let FsNode::Directory { children } = &mut system {
            for dir in SECONDARY_READ_ONLY_PARTITIONS {
                // Only treat these nodes as root iff it is actually a directory in rootdir
                if let Ok(attr) = dir.get_attr()
                    && attr.is_dir()
                {
                    let name = dir.trim_start_matches('/');
                    if let Some(root) = children.remove(name) {
                        roots.insert(name, root);
                    }
                }
            }
        }
        roots.insert("system", system);
        roots.extend(extra_roots);

        drop(paths);
        let mut paths = MountPaths::new(&mut buf1, &mut buf2);

        for (dir, mut root) in roots {
            // Step 4: Convert virtual filesystem tree into concrete operations
            //
            // Compare the virtual filesystem tree we constructed against the real filesystem
            // structure on-device to generate a series of "operations".
            // The "core" of the logic is to decide which directories need to be rebuilt in the
            // tmpfs worker directory, and real sub-nodes need to be mirrored inside it.

            let paths = paths.append(dir);
            root.commit(paths, true).log_ok();
        }
    }
}
