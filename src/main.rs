use std::collections::BTreeMap;
use std::env;
use std::ffi::CStr;
use std::ffi::CString;
use std::ffi::OsStr;
use std::fs;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::ExitStatus;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::thread;

use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use clap::ArgAction;
use clap::Parser;
use clap::builder::BoolishValueParser;
use seccompiler::BpfProgram;
use seccompiler::SeccompAction;
use seccompiler::SeccompFilter;
use seccompiler::TargetArch;
use seccompiler::apply_filter;

const DEFAULT_READABLE_ROOTS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr",
    "/etc",
    "/lib",
    "/lib64",
    "/nix/store",
    "/run/current-system/sw",
];
const SANDBOX_EXECUTABLE_PATH: &str = "/.bjail/bin/bjail";
/// Host directories that may hold the private staging tmpfs. One is used only
/// when it is empty, so mounting over it hides nothing a command could need.
const STAGE_DIR_CANDIDATES: &[&str] = &["/mnt", "/media", "/srv", "/var/empty"];
/// Set to `0` to always let bubblewrap mount every readable path itself.
const STAGED_MOUNTS_ENV: &str = "BJAIL_STAGED_MOUNTS";
/// Set to print why staged mounts were not used.
const DEBUG_ENV: &str = "BJAIL_DEBUG";
/// Path lookups wait on the filesystem (a network or FUSE mount answers each
/// one), so several are kept in flight at once.
const LOOKUP_THREADS: usize = 8;
const PARALLEL_LOOKUP_THRESHOLD: usize = 16;
/// File descriptors left free for everything else while lookups hold theirs.
const RESERVED_FILE_DESCRIPTORS: usize = 64;
const MAX_STAGE_BATCH: usize = 4096;
const MIN_STAGE_BATCH: usize = 16;
#[cfg(target_arch = "x86_64")]
const ADDITIONAL_DENIED_PROCESS_SYSCALLS: &[i64] = &[libc::SYS_fork, libc::SYS_vfork];
#[cfg(not(target_arch = "x86_64"))]
const ADDITIONAL_DENIED_PROCESS_SYSCALLS: &[i64] = &[];

#[derive(Debug, Parser)]
#[command(
    name = "bjail",
    about = "Run a command inside a minimal bubblewrap-based sandbox",
    trailing_var_arg = true
)]
struct OuterCli {
    /// Writable workspace root mounted back into the sandbox.
    #[arg(long, default_value_os_t = default_sandbox_path())]
    sandbox_path: PathBuf,

    /// Whether the sandbox keeps host network access.
    #[arg(long, action = ArgAction::Set, default_value_t = false, value_parser = BoolishValueParser::new())]
    network: bool,

    /// Whether the sandboxed payload may create child processes.
    #[arg(long, action = ArgAction::Set, default_value_t = true, value_parser = BoolishValueParser::new())]
    subprocess: bool,

    /// Extra readable paths. When any are provided, bjail switches to whitelist mode.
    #[arg(long = "readable-path", action = ArgAction::Append)]
    readable_paths: Vec<PathBuf>,

    /// Also allow the directories listed in this bjail process's PATH environment variable.
    #[arg(long, action = ArgAction::SetTrue)]
    allow_env_path: bool,

    /// Bind mount the host /tmp directory as writable inside the sandbox.
    #[arg(long = "writable-host-tmp", action = ArgAction::SetTrue)]
    writable_host_tmp: bool,

    /// Do not bind mount the host /tmp directory as writable inside the sandbox.
    #[arg(long = "no-writable-host-tmp", action = ArgAction::SetTrue)]
    no_writable_host_tmp: bool,

    /// Paths that should become unreadable after mounts are applied.
    #[arg(long = "blocked-path", action = ArgAction::Append)]
    blocked_paths: Vec<PathBuf>,

    #[arg(required = true)]
    command: Vec<String>,
}

#[derive(Debug, Parser)]
#[command(name = "bjail", hide = true)]
struct InnerCli {
    #[arg(long, hide = true, default_value_t = false)]
    apply_seccomp_then_exec: bool,

    #[arg(long, action = ArgAction::Set, default_value_t = false, value_parser = BoolishValueParser::new())]
    network: bool,

    #[arg(long, action = ArgAction::Set, default_value_t = true, value_parser = BoolishValueParser::new())]
    subprocess: bool,

    #[arg(long)]
    shell_command: String,
}

/// A path that exists on the host, with the one fact every later step needs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ResolvedPath {
    path: PathBuf,
    is_dir: bool,
}

#[derive(Debug, Clone)]
struct FilesystemPolicy {
    sandbox_path: PathBuf,
    readable_paths: Vec<ResolvedPath>,
    writable_host_tmp: bool,
    blocked_paths: Vec<ResolvedPath>,
}

#[derive(Debug)]
struct BwrapArgs {
    args: Vec<String>,
    preserved_files: Vec<File>,
}

/// A host path held open, so it can be mounted without walking to it again.
#[derive(Debug)]
struct OpenedPath {
    handle: OwnedFd,
    canonical: PathBuf,
    is_dir: bool,
}

#[derive(Debug)]
enum LookupError {
    Missing,
    Unsupported,
    Metadata(io::Error),
    Canonicalize(io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StageRootKind {
    /// A default system root, mounted at the path as written.
    System,
    /// A directory from PATH, already canonical.
    EnvPath,
    /// A `--readable-path`, mounted at its canonical location.
    Readable,
}

#[derive(Debug, Clone)]
struct StageRoot {
    source: PathBuf,
    kind: StageRootKind,
}

/// Everything the child needs to build the whitelist root before bubblewrap runs.
#[derive(Debug)]
struct StagePlan {
    stage_dir: PathBuf,
    roots: Vec<StageRoot>,
    uid: libc::uid_t,
    gid: libc::gid_t,
    parent_pid: libc::pid_t,
    debug: bool,
}

fn main() {
    if let Err(err) = real_main() {
        eprintln!("bjail: {err:#}");
        std::process::exit(1);
    }
}

fn real_main() -> Result<()> {
    let args: Vec<_> = env::args_os().collect();
    let exit_code = if matches!(
        args.get(1).and_then(|arg| arg.to_str()),
        Some("--apply-seccomp-then-exec")
    ) {
        let cli = InnerCli::parse_from(args);
        run_inner(&cli)?
    } else {
        let cli = OuterCli::parse_from(args);
        run_outer(&cli)?
    };

    std::process::exit(exit_code);
}

fn run_outer(cli: &OuterCli) -> Result<i32> {
    let current_exe = env::current_exe().context("failed to resolve current executable")?;
    let current_exe = canonicalize_existing_path(&current_exe)?;
    let mut fs_policy = resolve_base_policy(cli)?;
    let shell_command = build_shell_command(&cli.command, cli.subprocess)?;

    if let Some(status) = run_with_staged_mounts(cli, &fs_policy, &current_exe, &shell_command)? {
        return Ok(exit_code_from_status(status));
    }

    add_readable_paths(cli, &mut fs_policy);
    let inner_exec_path = if fs_policy.readable_paths.is_empty() {
        current_exe.clone()
    } else {
        PathBuf::from(SANDBOX_EXECUTABLE_PATH)
    };
    let inner_argv = build_inner_argv(&inner_exec_path, cli, &shell_command);
    let bwrap = build_bwrap_argv(
        &fs_policy,
        None,
        &current_exe,
        &inner_exec_path,
        cli.network,
        &inner_argv,
    )?;

    let _preserved_files = bwrap.preserved_files;
    let status = Command::new("bwrap")
        .args(&bwrap.args)
        .status()
        .map_err(bwrap_launch_error)?;

    Ok(exit_code_from_status(status))
}

fn run_inner(cli: &InnerCli) -> Result<i32> {
    if !cli.subprocess {
        set_no_new_privs()?;
        install_no_subprocess_seccomp()?;
    }

    let err = Command::new("bash")
        .arg("--noprofile")
        .arg("--norc")
        .arg("-lc")
        .arg(&cli.shell_command)
        .exec();
    Err(err).context("failed to exec bash inside sandbox")
}

fn bwrap_launch_error(err: io::Error) -> anyhow::Error {
    if err.kind() == io::ErrorKind::NotFound {
        anyhow::anyhow!("`bwrap` is required but was not found in PATH")
    } else {
        anyhow::Error::new(err).context("failed to launch bubblewrap")
    }
}

/// Run the command with the whitelist root built by bjail itself.
///
/// Bubblewrap reads the whole mount table again for every path it binds, so a
/// long list of readable paths costs quadratic time. Here a child process
/// enters its own user and mount namespace, binds every readable path under a
/// private tmpfs with plain `mount(2)` calls, and hands bubblewrap that tmpfs
/// as the root: one recursive bind, whatever the number of paths. The command
/// sees the same tree as with per-path bubblewrap mounts.
///
/// Returns `None` when staging is not possible here; the caller then lets
/// bubblewrap mount every path, which is slower but always available.
fn run_with_staged_mounts(
    cli: &OuterCli,
    fs_policy: &FilesystemPolicy,
    current_exe: &Path,
    shell_command: &str,
) -> Result<Option<ExitStatus>> {
    let Some(plan) = plan_staged_mounts(cli, fs_policy, current_exe) else {
        return Ok(None);
    };
    let debug = plan.debug;
    let stage_dir = plan.stage_dir.clone();

    let inner_exec_path = PathBuf::from(SANDBOX_EXECUTABLE_PATH);
    let inner_argv = build_inner_argv(&inner_exec_path, cli, shell_command);
    let bwrap = build_bwrap_argv(
        fs_policy,
        Some(&stage_dir),
        current_exe,
        &inner_exec_path,
        cli.network,
        &inner_argv,
    )?;

    let _preserved_files = bwrap.preserved_files;
    let mut command = Command::new("bwrap");
    command.args(&bwrap.args);
    // The closure runs in the forked child, so a failure leaves this process
    // untouched and free to fall back. Nothing here has started a thread yet,
    // which is what makes ordinary code safe after the fork.
    unsafe {
        command.pre_exec(move || {
            stage_readable_roots(&plan).map_err(|err| {
                if plan.debug {
                    eprintln!("bjail: debug: staged mounts not used: {err:#}");
                }
                io::Error::other(format!("{err:#}"))
            })
        });
    }

    match command.status() {
        Ok(status) => Ok(Some(status)),
        Err(err) => {
            if debug {
                eprintln!("bjail: debug: falling back to per-path bubblewrap mounts: {err}");
            }
            Ok(None)
        }
    }
}

fn plan_staged_mounts(
    cli: &OuterCli,
    fs_policy: &FilesystemPolicy,
    current_exe: &Path,
) -> Option<StagePlan> {
    if env::var_os(STAGED_MOUNTS_ENV).is_some_and(|value| value == "0") {
        return None;
    }
    if cli.readable_paths.is_empty() && fs_policy.readable_paths.is_empty() {
        return None;
    }

    let readable_paths: Vec<PathBuf> = cli
        .readable_paths
        .iter()
        .map(|path| absolutize_path(path).ok())
        .collect::<Option<_>>()?;

    let mut roots: Vec<StageRoot> = DEFAULT_READABLE_ROOTS
        .iter()
        .map(PathBuf::from)
        .filter(|path| path.exists())
        .map(|source| StageRoot {
            source,
            kind: StageRootKind::System,
        })
        .collect();
    roots.extend(fs_policy.readable_paths.iter().map(|resolved| StageRoot {
        source: resolved.path.clone(),
        kind: StageRootKind::EnvPath,
    }));
    roots.extend(readable_paths.into_iter().map(|source| StageRoot {
        source,
        kind: StageRootKind::Readable,
    }));

    let debug = debug_enabled();
    let mut reserved: Vec<&Path> = vec![
        Path::new("/tmp"),
        fs_policy.sandbox_path.as_path(),
        current_exe,
    ];
    reserved.extend(roots.iter().map(|root| root.source.as_path()));
    reserved.extend(
        fs_policy
            .blocked_paths
            .iter()
            .map(|path| path.path.as_path()),
    );
    let Some(stage_dir) = find_stage_dir(&reserved) else {
        if debug {
            eprintln!(
                "bjail: debug: staged mounts not used: none of {STAGE_DIR_CANDIDATES:?} is an empty directory clear of the sandbox paths"
            );
        }
        return None;
    };

    Some(StagePlan {
        stage_dir,
        roots,
        uid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getegid() },
        parent_pid: unsafe { libc::getpid() },
        debug,
    })
}

fn debug_enabled() -> bool {
    env::var_os(DEBUG_ENV).is_some_and(|value| !value.is_empty() && value != "0")
}

fn find_stage_dir(reserved: &[&Path]) -> Option<PathBuf> {
    STAGE_DIR_CANDIDATES
        .iter()
        .map(PathBuf::from)
        .find(|candidate| {
            is_empty_plain_dir(candidate)
                && !reserved
                    .iter()
                    .any(|path| candidate.starts_with(path) || path.starts_with(candidate))
        })
}

fn is_empty_plain_dir(path: &Path) -> bool {
    let is_plain_dir = fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir())
        && path.canonicalize().is_ok_and(|canonical| canonical == path);
    is_plain_dir && fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_none())
}

/// Runs in the forked child, just before it becomes bubblewrap.
fn stage_readable_roots(plan: &StagePlan) -> Result<()> {
    die_with_parent(plan.parent_pid)?;
    enter_private_namespaces(plan.uid, plan.gid)?;
    mount_fs(
        Some(Path::new("tmpfs")),
        &plan.stage_dir,
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=0755"),
    )
    .with_context(|| format!("failed to mount a tmpfs on `{}`", plan.stage_dir.display()))?;

    // Directories made here are what the command sees as `/workspace` and the
    // like; bubblewrap creates its own with mode 0755 whatever the umask.
    let previous_umask = unsafe { libc::umask(0o022) };
    let staged = populate_stage(plan);
    unsafe { libc::umask(previous_umask) };

    // Warnings wait until staging has worked: on a fallback the parent
    // resolves the same paths again and reports them itself.
    for warning in staged? {
        eprintln!("{warning}");
    }
    Ok(())
}

/// The child must not outlive bjail: bubblewrap asks for the same with
/// `--die-with-parent`, but only once it runs.
fn die_with_parent(parent_pid: libc::pid_t) -> Result<()> {
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error()).context("failed to set the parent death signal");
    }
    if unsafe { libc::getppid() } != parent_pid {
        bail!("bjail exited before the sandbox was ready");
    }
    Ok(())
}

fn enter_private_namespaces(uid: libc::uid_t, gid: libc::gid_t) -> Result<()> {
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) } != 0 {
        return Err(io::Error::last_os_error())
            .context("failed to create a user and mount namespace");
    }

    write_proc_file("/proc/self/uid_map", &format!("{uid} {uid} 1\n"))
        .context("failed to write uid_map")?;
    match write_proc_file("/proc/self/setgroups", "deny") {
        Err(err) if err.kind() != io::ErrorKind::NotFound => {
            return Err(err).context("failed to write setgroups");
        }
        _ => {}
    }
    write_proc_file("/proc/self/gid_map", &format!("{gid} {gid} 1\n"))
        .context("failed to write gid_map")?;

    // Keep receiving mounts from the host, never send any back.
    mount_fs(
        None,
        Path::new("/"),
        None,
        libc::MS_REC | libc::MS_SLAVE,
        None,
    )
    .context("failed to make the mount namespace a slave of the host")
}

fn write_proc_file(path: &str, contents: &str) -> io::Result<()> {
    use std::io::Write;

    fs::OpenOptions::new()
        .write(true)
        .open(path)?
        .write_all(contents.as_bytes())
}

fn populate_stage(plan: &StagePlan) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    let mut readable_count = 0usize;

    // Each lookup keeps its path open until it is mounted, so the open file
    // limit bounds how many are resolved at once.
    let batch_size = stage_batch_size();
    reserve_file_descriptors(plan.roots.len().min(batch_size) + RESERVED_FILE_DESCRIPTORS / 2);
    for batch in plan.roots.chunks(batch_size) {
        let opened = parallel_map(batch, |root| open_existing_path(&root.source));

        let mut mounts = Vec::with_capacity(batch.len());
        for (root, opened) in batch.iter().zip(opened) {
            match opened {
                Ok(opened) => {
                    let target = stage_target(root, &opened, &plan.stage_dir)?;
                    if root.kind != StageRootKind::System {
                        readable_count += 1;
                    }
                    mounts.push((target, opened));
                }
                Err(err) if root.kind == StageRootKind::Readable => {
                    warnings.push(err.warning("readable path", &root.source));
                }
                Err(_) => {}
            }
        }

        // Parents before children, as bubblewrap would mount them.
        mounts.sort_by(|left, right| left.0.cmp(&right.0));
        mounts.dedup_by(|later, earlier| later.0 == earlier.0);
        for (target, opened) in &mounts {
            bind_into_stage(&plan.stage_dir, target, opened)
                .with_context(|| format!("failed to stage `{}`", target.display()))?;
        }
    }

    if readable_count == 0 {
        bail!("no readable path exists");
    }

    remount_stage_read_only(&plan.stage_dir)?;
    Ok(warnings)
}

fn stage_batch_size() -> usize {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let open_files = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0 {
        usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX)
    } else {
        0
    };

    open_files
        .saturating_sub(RESERVED_FILE_DESCRIPTORS)
        .clamp(MIN_STAGE_BATCH, MAX_STAGE_BATCH)
}

/// Make room for `count` open files before any thread starts.
///
/// The kernel doubles a process's descriptor table as it fills, and while
/// other threads share the table each doubling waits for them, tens of
/// milliseconds at a time. Asking for a high descriptor number once, while
/// this is the only thread, grows the table without that wait.
fn reserve_file_descriptors(count: usize) {
    let Ok(lowest) = libc::c_int::try_from(count) else {
        return;
    };
    let Ok(file) = File::open("/dev/null") else {
        return;
    };

    let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, lowest) };
    if fd >= 0 {
        unsafe { libc::close(fd) };
    }
}

/// Where a root is mounted inside the sandbox, or an error when only
/// bubblewrap can place it.
fn stage_target(root: &StageRoot, opened: &OpenedPath, stage_dir: &Path) -> Result<PathBuf> {
    let target = match root.kind {
        StageRootKind::Readable => opened.canonical.clone(),
        StageRootKind::System | StageRootKind::EnvPath => root.source.clone(),
    };

    for path in [&target, &opened.canonical] {
        if stage_dir.starts_with(path) || path.starts_with(stage_dir) {
            bail!(
                "`{}` overlaps the staging directory `{}`",
                path.display(),
                stage_dir.display()
            );
        }
    }
    // Bubblewrap mounts its own /dev over the staged root, which would hide
    // anything placed below it.
    if target.starts_with("/dev") {
        bail!("`{}` is under /dev", target.display());
    }

    Ok(target)
}

fn bind_into_stage(stage_dir: &Path, target: &Path, opened: &OpenedPath) -> Result<()> {
    let relative = target
        .strip_prefix("/")
        .context("mount target is not absolute")?;
    let dest = stage_dir.join(relative);

    if opened.is_dir {
        fs::create_dir_all(&dest)?;
    } else {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        if fs::symlink_metadata(&dest).is_err() {
            File::create(&dest)?;
        }
    }

    // Mounting from the open handle reaches the path without another lookup.
    mount_fs(
        Some(&proc_fd_path(&opened.handle)),
        &dest,
        None,
        libc::MS_BIND | libc::MS_REC,
        None,
    )?;
    Ok(())
}

/// A recursive bind copies the mounts below a path with their own flags, so
/// every mount under the stage is made read-only, as bubblewrap does for
/// `--ro-bind`. The mount table is read once for all of them.
fn remount_stage_read_only(stage_dir: &Path) -> Result<()> {
    let mountinfo = fs::read("/proc/self/mountinfo").context("failed to read the mount table")?;

    for (mount_point, no_exec) in staged_mount_points(&mountinfo, stage_dir) {
        let mut flags =
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV;
        if no_exec {
            // A flag the host set cannot be dropped from inside a user namespace.
            flags |= libc::MS_NOEXEC;
        }
        mount_fs(None, &mount_point, None, flags, None)
            .with_context(|| format!("failed to make `{}` read-only", mount_point.display()))?;
    }

    Ok(())
}

/// Mount points strictly below `stage_dir`, each with whether it is `noexec`.
fn staged_mount_points(mountinfo: &[u8], stage_dir: &Path) -> Vec<(PathBuf, bool)> {
    mountinfo
        .split(|byte| *byte == b'\n')
        .filter_map(|line| {
            let mut fields = line.split(|byte| *byte == b' ');
            let mount_point = unescape_mountinfo_path(fields.nth(4)?);
            let options = fields.next()?;
            if mount_point == stage_dir || !mount_point.starts_with(stage_dir) {
                return None;
            }

            let no_exec = options
                .split(|byte| *byte == b',')
                .any(|option| option == b"noexec");
            Some((mount_point, no_exec))
        })
        .collect()
}

/// The kernel writes space, tab, newline and backslash in a mount point as
/// `\` followed by three octal digits.
fn unescape_mountinfo_path(field: &[u8]) -> PathBuf {
    let mut bytes = Vec::with_capacity(field.len());
    let mut index = 0;

    while index < field.len() {
        let escaped = field
            .get(index + 1..index + 4)
            .filter(|_| field[index] == b'\\')
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        match escaped {
            Some(byte) => {
                bytes.push(byte);
                index += 4;
            }
            None => {
                bytes.push(field[index]);
                index += 1;
            }
        }
    }

    PathBuf::from(OsStr::from_bytes(&bytes))
}

fn mount_fs(
    source: Option<&Path>,
    target: &Path,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    fn pointer(value: &Option<CString>) -> *const libc::c_char {
        value
            .as_ref()
            .map_or(std::ptr::null(), |value| value.as_ptr())
    }

    let source = source.map(path_to_cstring).transpose()?;
    let target = path_to_cstring(target)?;
    let fstype = fstype.map(CString::new).transpose()?;
    let data = data.map(CString::new).transpose()?;

    let result = unsafe {
        libc::mount(
            pointer(&source),
            target.as_ptr(),
            pointer(&fstype),
            flags,
            pointer(&data).cast(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn path_to_cstring(path: &Path) -> io::Result<CString> {
    Ok(CString::new(path.as_os_str().as_bytes())?)
}

fn proc_fd_path(handle: &OwnedFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()))
}

/// Everything about the sandbox except the `--readable-path` list, which is
/// resolved where it is mounted.
fn resolve_base_policy(cli: &OuterCli) -> Result<FilesystemPolicy> {
    let sandbox_path = canonicalize_sandbox_path(&cli.sandbox_path)?;
    let mut readable_paths = Vec::new();
    if cli.allow_env_path {
        readable_paths.extend(
            readable_path_dirs_from_env()?
                .into_iter()
                .map(|path| ResolvedPath { path, is_dir: true }),
        );
    }
    let mut blocked_paths = resolve_optional_existing_paths(&cli.blocked_paths, "blocked path");

    readable_paths.sort();
    readable_paths.dedup();
    blocked_paths.sort();
    blocked_paths.dedup();

    Ok(FilesystemPolicy {
        sandbox_path,
        readable_paths,
        writable_host_tmp: cli.writable_host_tmp || !cli.no_writable_host_tmp,
        blocked_paths,
    })
}

fn add_readable_paths(cli: &OuterCli, fs_policy: &mut FilesystemPolicy) {
    fs_policy
        .readable_paths
        .extend(resolve_optional_existing_paths(
            &cli.readable_paths,
            "readable path",
        ));
    fs_policy.readable_paths.sort();
    fs_policy.readable_paths.dedup();
}

/// Resolve the paths that exist, warning about and skipping the rest.
fn resolve_optional_existing_paths(paths: &[PathBuf], kind: &str) -> Vec<ResolvedPath> {
    let mut absolute_paths = Vec::with_capacity(paths.len());
    for path in paths {
        match absolutize_path(path) {
            Ok(path) => absolute_paths.push(path),
            Err(err) => eprintln!(
                "bjail: warning: skipping {kind} `{}` because it could not be resolved: {err:#}",
                path.display()
            ),
        }
    }

    let resolved = parallel_map(&absolute_paths, |path| {
        open_existing_path(path).map(|opened| ResolvedPath {
            path: opened.canonical,
            is_dir: opened.is_dir,
        })
    });

    let mut resolved_paths = Vec::with_capacity(resolved.len());
    for (path, resolved) in absolute_paths.iter().zip(resolved) {
        match resolved {
            Ok(resolved) => resolved_paths.push(resolved),
            Err(err) => eprintln!("{}", err.warning(kind, path)),
        }
    }

    resolved_paths
}

impl LookupError {
    fn from_open(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::NotFound {
            Self::Missing
        } else {
            Self::Metadata(err)
        }
    }

    fn warning(&self, kind: &str, path: &Path) -> String {
        let reason = match self {
            Self::Missing => "it does not exist".to_string(),
            Self::Unsupported => "only regular files and directories are supported".to_string(),
            Self::Metadata(err) => format!("metadata lookup failed: {err}"),
            Self::Canonicalize(err) => format!("canonicalization failed: {err}"),
        };
        format!(
            "bjail: warning: skipping {kind} `{}` because {reason}",
            path.display()
        )
    }
}

/// Look a path up once: whether it exists, what it is and where it really is.
///
/// A filesystem that does not let the kernel cache lookups answers every
/// `stat` and every path component again, so the path is opened a single time
/// and the rest is read from the open handle.
fn open_existing_path(path: &Path) -> Result<OpenedPath, LookupError> {
    let c_path = path_to_cstring(path).map_err(LookupError::Metadata)?;

    let (handle, is_dir) = match open_path_handle(&c_path, libc::O_DIRECTORY) {
        Ok(handle) => (handle, true),
        Err(err) if err.raw_os_error() == Some(libc::ENOTDIR) => {
            let file = File::from(open_path_handle(&c_path, 0).map_err(LookupError::from_open)?);
            let metadata = file.metadata().map_err(LookupError::Metadata)?;
            if !metadata.is_dir() && !metadata.is_file() {
                return Err(LookupError::Unsupported);
            }
            (OwnedFd::from(file), metadata.is_dir())
        }
        Err(err) => return Err(LookupError::from_open(err)),
    };

    let canonical = match fs::read_link(proc_fd_path(&handle)) {
        Ok(canonical) if canonical.is_absolute() => canonical,
        _ => path.canonicalize().map_err(LookupError::Canonicalize)?,
    };

    Ok(OpenedPath {
        handle,
        canonical,
        is_dir,
    })
}

fn open_path_handle(path: &CStr, extra_flags: libc::c_int) -> io::Result<OwnedFd> {
    loop {
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC | extra_flags) };
        if fd >= 0 {
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }

        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Apply `map` to every item, keeping the order, with a few lookups in flight
/// at once when the list is long enough to be worth the threads.
fn parallel_map<T, R, F>(items: &[T], map: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    if items.len() < PARALLEL_LOOKUP_THRESHOLD {
        return items.iter().map(map).collect();
    }

    let next = AtomicUsize::new(0);
    let work = || {
        let mut done = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(index) else {
                break;
            };
            done.push((index, map(item)));
        }
        done
    };

    let mut results: Vec<Option<R>> = items.iter().map(|_| None).collect();
    thread::scope(|scope| {
        // A thread that cannot be started is simply not used: this one works
        // through the list too.
        let helpers: Vec<_> = (1..LOOKUP_THREADS)
            .filter_map(|_| thread::Builder::new().spawn_scoped(scope, work).ok())
            .collect();

        let mut done = work();
        for helper in helpers {
            match helper.join() {
                Ok(helped) => done.extend(helped),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        for (index, result) in done {
            results[index] = Some(result);
        }
    });

    results
        .into_iter()
        .map(|result| result.expect("every item is mapped exactly once"))
        .collect()
}

fn readable_path_dirs_from_env() -> Result<Vec<PathBuf>> {
    let current_dir = env::current_dir().context("failed to resolve current directory")?;
    Ok(readable_path_dirs_from_value(
        env::var_os("PATH"),
        &current_dir,
    ))
}

fn readable_path_dirs_from_value(
    path_value: Option<std::ffi::OsString>,
    current_dir: &Path,
) -> Vec<PathBuf> {
    let Some(path_value) = path_value else {
        return Vec::new();
    };

    let mut dirs = Vec::new();
    for entry in env::split_paths(&path_value) {
        let absolute = if entry.is_absolute() {
            entry
        } else {
            current_dir.join(entry)
        };

        let Ok(metadata) = fs::metadata(&absolute) else {
            continue;
        };
        if !metadata.is_dir() {
            continue;
        }

        let Ok(canonical) = canonicalize_existing_path(&absolute) else {
            continue;
        };
        dirs.push(canonical);
    }

    dirs
}

fn absolutize_path(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(env::current_dir()
            .context("failed to resolve current directory")?
            .join(path))
    }
}

fn canonicalize_existing_path(path: &Path) -> Result<PathBuf> {
    path.canonicalize()
        .with_context(|| format!("failed to canonicalize `{}`", path.display()))
}

fn canonicalize_sandbox_path(path: &Path) -> Result<PathBuf> {
    let absolute = absolutize_path(path)?;
    let metadata = fs::metadata(&absolute)
        .with_context(|| format!("sandbox path `{}` does not exist", absolute.display()))?;
    if !metadata.is_dir() {
        bail!("sandbox path `{}` must be a directory", absolute.display());
    }

    let canonical = canonicalize_existing_path(&absolute)?;
    if canonical == Path::new("/") {
        bail!("sandbox path must not be `/`");
    }

    Ok(canonical)
}

fn build_inner_argv(exec_path: &Path, cli: &OuterCli, shell_command: &str) -> Vec<String> {
    vec![
        exec_path.to_string_lossy().into_owned(),
        "--apply-seccomp-then-exec".to_string(),
        format!("--network={}", cli.network),
        format!("--subprocess={}", cli.subprocess),
        "--shell-command".to_string(),
        shell_command.to_string(),
    ]
}

fn build_bwrap_argv(
    fs_policy: &FilesystemPolicy,
    staged_root: Option<&Path>,
    current_exe: &Path,
    inner_exec_path: &Path,
    network: bool,
    inner_argv: &[String],
) -> Result<BwrapArgs> {
    let whitelist_mode = staged_root.is_some() || !fs_policy.readable_paths.is_empty();
    let BwrapArgs {
        args: filesystem_args,
        preserved_files,
    } = create_filesystem_args(
        fs_policy,
        staged_root,
        whitelist_mode.then_some((current_exe, inner_exec_path)),
    )?;
    let sandbox = fs_policy.sandbox_path.to_string_lossy().into_owned();

    let mut args = vec!["--new-session".to_string(), "--die-with-parent".to_string()];
    args.extend(filesystem_args);
    args.extend([
        "--unshare-user".to_string(),
        "--unshare-pid".to_string(),
        "--proc".to_string(),
        "/proc".to_string(),
        "--chdir".to_string(),
        sandbox,
    ]);

    if !network {
        args.push("--unshare-net".to_string());
    }

    args.push("--".to_string());
    args.extend(inner_argv.iter().cloned());

    Ok(BwrapArgs {
        args,
        preserved_files,
    })
}

fn create_filesystem_args(
    fs_policy: &FilesystemPolicy,
    staged_root: Option<&Path>,
    executable_mapping: Option<(&Path, &Path)>,
) -> Result<BwrapArgs> {
    let mut args = Vec::new();
    let mut preserved_files = Vec::new();

    if let Some(staged_root) = staged_root {
        // A tmpfs that already holds every readable root, mounted by bjail.
        args.extend([
            "--bind".to_string(),
            path_to_string(staged_root),
            "/".to_string(),
            "--dev".to_string(),
            "/dev".to_string(),
        ]);
    } else if !fs_policy.readable_paths.is_empty() {
        args.extend(["--tmpfs".to_string(), "/".to_string()]);
        args.extend(["--dev".to_string(), "/dev".to_string()]);

        let mut readable_roots: BTreeMap<PathBuf, bool> = DEFAULT_READABLE_ROOTS
            .iter()
            .map(PathBuf::from)
            .filter_map(|path| {
                let is_dir = fs::metadata(&path).ok()?.is_dir();
                Some((path, is_dir))
            })
            .collect();
        readable_roots.extend(
            fs_policy
                .readable_paths
                .iter()
                .map(|resolved| (resolved.path.clone(), resolved.is_dir)),
        );

        for (readable_root, is_dir) in readable_roots {
            append_bind_mount_args(
                &mut args,
                &mut preserved_files,
                &readable_root,
                is_dir,
                true,
                Path::new("/"),
            )?;
        }
    } else {
        args.extend([
            "--ro-bind".to_string(),
            "/".to_string(),
            "/".to_string(),
            "--dev".to_string(),
            "/dev".to_string(),
        ]);
    }

    if fs_policy.writable_host_tmp {
        let host_tmp = Path::new("/tmp");
        let is_dir = fs::metadata(host_tmp)
            .with_context(|| format!("failed to read metadata for `{}`", host_tmp.display()))?
            .is_dir();
        append_bind_mount_args(
            &mut args,
            &mut preserved_files,
            host_tmp,
            is_dir,
            false,
            Path::new("/"),
        )?;
    }

    if let Some((source, dest)) = executable_mapping {
        append_bind_mount_mapping_args(
            &mut args,
            &mut preserved_files,
            source,
            dest,
            false,
            true,
            Path::new("/"),
        )?;
    }

    append_bind_mount_args(
        &mut args,
        &mut preserved_files,
        &fs_policy.sandbox_path,
        true,
        false,
        Path::new("/"),
    )?;

    let mut blocked_paths = fs_policy.blocked_paths.clone();
    blocked_paths.sort_by_key(|blocked| blocked.path.components().count());
    for blocked_path in blocked_paths {
        append_blocked_path_args(&mut args, &mut preserved_files, &blocked_path)?;
    }

    Ok(BwrapArgs {
        args,
        preserved_files,
    })
}

fn append_bind_mount_args(
    args: &mut Vec<String>,
    preserved_files: &mut Vec<File>,
    path: &Path,
    is_dir: bool,
    read_only: bool,
    anchor: &Path,
) -> Result<()> {
    append_bind_mount_mapping_args(args, preserved_files, path, path, is_dir, read_only, anchor)
}

fn append_bind_mount_mapping_args(
    args: &mut Vec<String>,
    preserved_files: &mut Vec<File>,
    source: &Path,
    dest: &Path,
    is_dir: bool,
    read_only: bool,
    anchor: &Path,
) -> Result<()> {
    ensure_mount_target_exists(args, preserved_files, dest, is_dir, anchor)?;
    args.push(if read_only {
        "--ro-bind".to_string()
    } else {
        "--bind".to_string()
    });
    args.push(path_to_string(source));
    args.push(path_to_string(dest));
    Ok(())
}

fn ensure_mount_target_exists(
    args: &mut Vec<String>,
    preserved_files: &mut Vec<File>,
    dest: &Path,
    is_dir: bool,
    anchor: &Path,
) -> Result<()> {
    append_mount_target_parent_dir_args(args, dest, is_dir, anchor);

    if is_dir {
        args.push("--dir".to_string());
        args.push(path_to_string(dest));
    } else {
        let fd = preserved_fd_for_dev_null(preserved_files)?;
        args.push("--file".to_string());
        args.push(fd.to_string());
        args.push(path_to_string(dest));
    }

    Ok(())
}

fn append_blocked_path_args(
    args: &mut Vec<String>,
    preserved_files: &mut Vec<File>,
    blocked: &ResolvedPath,
) -> Result<()> {
    if blocked.is_dir {
        args.push("--perms".to_string());
        args.push("000".to_string());
        args.push("--tmpfs".to_string());
        args.push(path_to_string(&blocked.path));
        args.push("--remount-ro".to_string());
        args.push(path_to_string(&blocked.path));
    } else {
        let fd = preserved_fd_for_dev_null(preserved_files)?;
        args.push("--perms".to_string());
        args.push("000".to_string());
        args.push("--ro-bind-data".to_string());
        args.push(fd.to_string());
        args.push(path_to_string(&blocked.path));
    }

    Ok(())
}

fn append_mount_target_parent_dir_args(
    args: &mut Vec<String>,
    mount_target: &Path,
    is_dir: bool,
    anchor: &Path,
) {
    let mount_target_dir = if is_dir {
        mount_target
    } else if let Some(parent) = mount_target.parent() {
        parent
    } else {
        return;
    };

    let mut dirs: Vec<PathBuf> = mount_target_dir
        .ancestors()
        .take_while(|path| *path != anchor)
        .filter(|path| !path.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .collect();
    dirs.reverse();

    for dir in dirs {
        args.push("--dir".to_string());
        args.push(path_to_string(&dir));
    }
}

fn path_to_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Bubblewrap closes a descriptor once it has read it, so every use gets its own.
fn preserved_fd_for_dev_null(preserved_files: &mut Vec<File>) -> Result<i32> {
    let file = File::open("/dev/null").context("failed to open /dev/null")?;
    let fd = file.as_raw_fd();
    clear_cloexec(fd)?;
    preserved_files.push(file);

    Ok(fd)
}

fn clear_cloexec(fd: i32) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to read fd flags");
    }

    let result = unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) };
    if result < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to clear FD_CLOEXEC");
    }

    Ok(())
}

fn build_shell_command(command: &[String], subprocess: bool) -> Result<String> {
    if command.is_empty() {
        bail!("missing command to run inside the sandbox");
    }

    let joined = command
        .iter()
        .map(|arg| quote_shell_word(arg))
        .collect::<Vec<_>>()
        .join(" ");

    if subprocess {
        Ok(joined)
    } else {
        Ok(format!("exec {joined}"))
    }
}

fn quote_shell_word(word: &str) -> String {
    if word.is_empty() {
        return "''".to_string();
    }

    let safe = word.bytes().all(|byte| {
        matches!(
            byte,
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'/' | b'.' | b'-' | b':'
        )
    });
    if safe {
        return word.to_string();
    }

    format!("'{}'", word.replace('\'', r#"'\''"#))
}

fn set_no_new_privs() -> Result<()> {
    let result = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("failed to enable no_new_privs");
    }
    Ok(())
}

fn install_no_subprocess_seccomp() -> Result<()> {
    fn deny_syscall(rules: &mut BTreeMap<i64, Vec<seccompiler::SeccompRule>>, nr: i64) {
        rules.insert(nr, vec![]);
    }

    let mut rules = BTreeMap::new();
    deny_syscall(&mut rules, libc::SYS_clone);
    deny_syscall(&mut rules, libc::SYS_clone3);
    for syscall in ADDITIONAL_DENIED_PROCESS_SYSCALLS {
        deny_syscall(&mut rules, *syscall);
    }

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        current_arch(),
    )
    .context("failed to build seccomp filter")?;

    let program: BpfProgram = filter
        .try_into()
        .context("failed to compile seccomp filter")?;
    apply_filter(&program).context("failed to apply seccomp filter")?;
    Ok(())
}

fn current_arch() -> TargetArch {
    if cfg!(target_arch = "x86_64") {
        TargetArch::x86_64
    } else if cfg!(target_arch = "aarch64") {
        TargetArch::aarch64
    } else {
        panic!("unsupported architecture for seccomp");
    }
}

fn exit_code_from_status(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;

        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }

    1
}

fn default_sandbox_path() -> PathBuf {
    env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn dir(path: &Path) -> ResolvedPath {
        ResolvedPath {
            path: path.to_path_buf(),
            is_dir: true,
        }
    }

    #[test]
    fn shell_command_uses_exec_when_subprocesses_are_disabled() {
        let command = vec!["cat".to_string(), "file.txt".to_string()];
        let shell = build_shell_command(&command, false).expect("shell command");
        assert_eq!(shell, "exec cat file.txt");
    }

    #[test]
    fn shell_command_quotes_unsafe_words() {
        let command = vec!["cat".to_string(), "weird file's name.txt".to_string()];
        let shell = build_shell_command(&command, true).expect("shell command");
        assert_eq!(shell, "cat 'weird file'\\''s name.txt'");
    }

    #[test]
    fn writable_host_tmp_is_enabled_by_default() {
        let cli = OuterCli::parse_from(["bjail", "true"]);
        let policy = resolve_base_policy(&cli).expect("filesystem policy");

        assert!(policy.writable_host_tmp);
    }

    #[test]
    fn no_writable_host_tmp_disables_default_host_tmp_mount() {
        let cli = OuterCli::parse_from(["bjail", "--no-writable-host-tmp", "true"]);
        let policy = resolve_base_policy(&cli).expect("filesystem policy");

        assert!(!policy.writable_host_tmp);
    }

    #[test]
    fn writable_host_tmp_overrides_no_writable_host_tmp() {
        let cli = OuterCli::parse_from([
            "bjail",
            "--no-writable-host-tmp",
            "--writable-host-tmp",
            "true",
        ]);
        let policy = resolve_base_policy(&cli).expect("filesystem policy");

        assert!(policy.writable_host_tmp);
    }

    #[test]
    fn bwrap_argv_unshares_network_when_disabled() {
        let temp = tempdir().expect("tempdir");
        let sandbox = temp.path().join("workspace");
        fs::create_dir_all(&sandbox).expect("create sandbox");
        let inner = vec![
            "/tmp/bjail".to_string(),
            "--apply-seccomp-then-exec".to_string(),
        ];
        let policy = FilesystemPolicy {
            sandbox_path: sandbox.clone(),
            readable_paths: Vec::new(),
            writable_host_tmp: false,
            blocked_paths: Vec::new(),
        };
        let argv = build_bwrap_argv(
            &policy,
            None,
            Path::new("/tmp/bjail"),
            Path::new("/tmp/bjail"),
            false,
            &inner,
        )
        .expect("bwrap argv");
        let sandbox = path_to_string(&sandbox);

        assert!(argv.args.contains(&"--unshare-net".to_string()));
        assert!(
            argv.args
                .windows(2)
                .any(|window| window == ["--chdir", sandbox.as_str()])
        );
    }

    #[test]
    fn bwrap_argv_keeps_network_when_enabled() {
        let temp = tempdir().expect("tempdir");
        let sandbox = temp.path().join("workspace");
        fs::create_dir_all(&sandbox).expect("create sandbox");
        let inner = vec![
            "/tmp/bjail".to_string(),
            "--apply-seccomp-then-exec".to_string(),
        ];
        let policy = FilesystemPolicy {
            sandbox_path: sandbox,
            readable_paths: Vec::new(),
            writable_host_tmp: false,
            blocked_paths: Vec::new(),
        };
        let argv = build_bwrap_argv(
            &policy,
            None,
            Path::new("/tmp/bjail"),
            Path::new("/tmp/bjail"),
            true,
            &inner,
        )
        .expect("bwrap argv");
        assert!(!argv.args.contains(&"--unshare-net".to_string()));
    }

    #[test]
    fn whitelist_mode_uses_tmpfs_root_and_mounts_readable_path() {
        let temp = tempdir().expect("tempdir");
        let readable = temp.path().join("docs");
        let sandbox = temp.path().join("workspace");
        fs::create_dir_all(&readable).expect("create readable");
        fs::create_dir_all(&sandbox).expect("create sandbox");

        let policy = FilesystemPolicy {
            sandbox_path: sandbox.clone(),
            readable_paths: vec![dir(&readable)],
            writable_host_tmp: false,
            blocked_paths: Vec::new(),
        };

        let args = create_filesystem_args(&policy, None, None).expect("filesystem args");
        let readable = path_to_string(&readable);
        let sandbox = path_to_string(&sandbox);

        assert_eq!(args.args[0..4], ["--tmpfs", "/", "--dev", "/dev"]);
        assert!(
            args.args
                .windows(3)
                .any(|window| window == ["--ro-bind", readable.as_str(), readable.as_str()])
        );
        assert!(
            args.args
                .windows(3)
                .any(|window| window == ["--bind", sandbox.as_str(), sandbox.as_str()])
        );
    }

    #[test]
    fn writable_host_tmp_mounts_host_tmp_read_write() {
        let temp = tempdir().expect("tempdir");
        let readable = temp.path().join("docs");
        let sandbox = temp.path().join("workspace");
        fs::create_dir_all(&readable).expect("create readable");
        fs::create_dir_all(&sandbox).expect("create sandbox");

        let policy = FilesystemPolicy {
            sandbox_path: sandbox,
            readable_paths: vec![dir(&readable)],
            writable_host_tmp: true,
            blocked_paths: Vec::new(),
        };

        let args = create_filesystem_args(&policy, None, None).expect("filesystem args");
        assert!(
            args.args
                .windows(3)
                .any(|window| window == ["--bind", "/tmp", "/tmp"])
        );
        assert!(
            !args
                .args
                .windows(3)
                .any(|window| window == ["--ro-bind", "/tmp", "/tmp"])
        );
    }

    #[test]
    fn readable_path_dirs_from_env_uses_existing_directories_only() {
        let temp = tempdir().expect("tempdir");
        let bin = temp.path().join("bin");
        let relative = PathBuf::from("relative-bin");
        let relative_bin = temp.path().join(&relative);
        fs::create_dir_all(&bin).expect("create bin");
        fs::create_dir_all(&relative_bin).expect("create relative bin");

        let dirs = readable_path_dirs_from_value(
            Some(
                env::join_paths([
                    bin.as_path(),
                    Path::new("/definitely/missing"),
                    relative.as_path(),
                ])
                .expect("join PATH"),
            ),
            temp.path(),
        );

        assert!(dirs.contains(&bin.canonicalize().expect("canonical bin")));
        assert!(dirs.contains(&relative_bin.canonicalize().expect("canonical relative bin")));
        assert_eq!(dirs.len(), 2);
    }

    #[test]
    fn readable_path_dirs_from_env_returns_empty_without_path() {
        let temp = tempdir().expect("tempdir");
        let dirs = readable_path_dirs_from_value(None, temp.path());

        assert!(dirs.is_empty());
    }

    #[test]
    fn missing_readable_path_is_skipped() {
        let temp = tempdir().expect("tempdir");
        let readable = temp.path().join("docs");
        let missing = temp.path().join("missing");
        fs::create_dir_all(&readable).expect("create readable");

        let resolved =
            resolve_optional_existing_paths(&[readable.clone(), missing], "readable path");

        assert_eq!(
            resolved,
            vec![dir(&readable.canonicalize().expect("canonical readable"))]
        );
    }

    #[test]
    fn missing_blocked_path_is_skipped() {
        let temp = tempdir().expect("tempdir");
        let blocked = temp.path().join("secret.txt");
        fs::write(&blocked, "secret").expect("write blocked");
        let missing = temp.path().join("missing.txt");

        let resolved = resolve_optional_existing_paths(&[blocked.clone(), missing], "blocked path");

        assert_eq!(
            resolved,
            vec![ResolvedPath {
                path: blocked.canonicalize().expect("canonical blocked"),
                is_dir: false,
            }]
        );
    }

    #[test]
    fn blocked_directory_is_masked_with_tmpfs() {
        let temp = tempdir().expect("tempdir");
        let sandbox = temp.path().join("workspace");
        let blocked = sandbox.join("secret");
        fs::create_dir_all(&blocked).expect("create blocked");

        let policy = FilesystemPolicy {
            sandbox_path: sandbox,
            readable_paths: Vec::new(),
            writable_host_tmp: false,
            blocked_paths: vec![dir(&blocked)],
        };

        let args = create_filesystem_args(&policy, None, None).expect("filesystem args");
        let blocked = path_to_string(&blocked);
        assert!(
            args.args
                .windows(4)
                .any(|window| { window == ["--perms", "000", "--tmpfs", blocked.as_str(),] })
        );
        assert!(
            args.args
                .windows(2)
                .any(|window| window == ["--remount-ro", blocked.as_str()])
        );
    }

    #[test]
    fn blocked_file_uses_bind_data_mask() {
        let temp = tempdir().expect("tempdir");
        let sandbox = temp.path().join("workspace");
        fs::create_dir_all(&sandbox).expect("create sandbox");
        let blocked = sandbox.join("secret.txt");
        fs::write(&blocked, "secret").expect("write blocked file");

        let policy = FilesystemPolicy {
            sandbox_path: sandbox,
            readable_paths: Vec::new(),
            writable_host_tmp: false,
            blocked_paths: vec![ResolvedPath {
                path: blocked.clone(),
                is_dir: false,
            }],
        };

        let args = create_filesystem_args(&policy, None, None).expect("filesystem args");
        assert!(
            args.args.windows(4).any(|window| {
                window[0] == "--perms"
                    && window[1] == "000"
                    && window[2] == "--ro-bind-data"
                    && window[3].parse::<i32>().is_ok()
            }),
            "blocked file should install ro-bind-data",
        );
    }

    #[test]
    fn staged_root_replaces_the_per_path_mounts() {
        let temp = tempdir().expect("tempdir");
        let sandbox = temp.path().join("workspace");
        fs::create_dir_all(&sandbox).expect("create sandbox");

        let policy = FilesystemPolicy {
            sandbox_path: sandbox.clone(),
            readable_paths: Vec::new(),
            writable_host_tmp: false,
            blocked_paths: Vec::new(),
        };
        let inner = vec![SANDBOX_EXECUTABLE_PATH.to_string()];
        let argv = build_bwrap_argv(
            &policy,
            Some(Path::new("/mnt")),
            Path::new("/usr/local/bin/bjail"),
            Path::new(SANDBOX_EXECUTABLE_PATH),
            true,
            &inner,
        )
        .expect("bwrap argv");
        let sandbox = path_to_string(&sandbox);

        assert_eq!(
            argv.args[0..7],
            [
                "--new-session",
                "--die-with-parent",
                "--bind",
                "/mnt",
                "/",
                "--dev",
                "/dev"
            ]
        );
        assert!(!argv.args.contains(&"--tmpfs".to_string()));
        assert!(argv.args.windows(3).any(|window| {
            window == ["--ro-bind", "/usr/local/bin/bjail", SANDBOX_EXECUTABLE_PATH]
        }));
        assert!(
            argv.args
                .windows(3)
                .any(|window| window == ["--bind", sandbox.as_str(), sandbox.as_str()])
        );
    }

    #[test]
    fn open_existing_path_reports_kind_and_canonical_path() {
        let temp = tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical tempdir");
        let docs = root.join("docs");
        let note = docs.join("note.txt");
        let link = root.join("link");
        fs::create_dir_all(&docs).expect("create docs");
        fs::write(&note, "note").expect("write note");
        std::os::unix::fs::symlink(&docs, &link).expect("create symlink");

        let opened = open_existing_path(&link).expect("open symlinked directory");
        assert!(opened.is_dir);
        assert_eq!(opened.canonical, docs);

        let opened = open_existing_path(&link.join("note.txt")).expect("open file");
        assert!(!opened.is_dir);
        assert_eq!(opened.canonical, note);

        assert!(matches!(
            open_existing_path(&root.join("missing")),
            Err(LookupError::Missing)
        ));
        assert!(matches!(
            open_existing_path(&note.join("below-a-file")),
            Err(LookupError::Metadata(_))
        ));
    }

    #[test]
    fn many_readable_paths_resolve_in_order() {
        let temp = tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical tempdir");
        let mut paths = Vec::new();
        let mut expected = Vec::new();
        for index in 0..(PARALLEL_LOOKUP_THRESHOLD * 8) {
            let room = root.join(format!("room-{index:03}"));
            if index % 5 == 0 {
                paths.push(room);
                continue;
            }
            fs::create_dir(&room).expect("create room");
            paths.push(room.clone());
            expected.push(dir(&room));
        }

        assert_eq!(
            resolve_optional_existing_paths(&paths, "readable path"),
            expected
        );
    }

    #[test]
    fn parallel_map_keeps_item_order() {
        let items: Vec<usize> = (0..1000).collect();
        let doubled = parallel_map(&items, |item| item * 2);

        assert_eq!(
            doubled,
            items.iter().map(|item| item * 2).collect::<Vec<_>>()
        );
    }

    #[test]
    fn staged_mount_points_lists_mounts_below_the_stage_only() {
        let mountinfo = b"\
22 1 254:0 / / rw,relatime - ext4 /dev/vda rw
40 22 0:30 / /mnt rw,nosuid,nodev,relatime - tmpfs tmpfs rw,mode=755
41 40 254:0 /usr /mnt/usr rw,relatime - ext4 /dev/vda rw
42 40 0:40 /rooms/a\\040b /mnt/workspace/rooms/a\\040b rw,nosuid,nodev,noexec,relatime shared:5 - fuse.agentfs agentfs rw
43 22 0:41 / /mntother rw,relatime - tmpfs tmpfs rw
";

        assert_eq!(
            staged_mount_points(mountinfo, Path::new("/mnt")),
            vec![
                (PathBuf::from("/mnt/usr"), false),
                (PathBuf::from("/mnt/workspace/rooms/a b"), true),
            ]
        );
    }

    #[test]
    fn stage_target_rejects_paths_bubblewrap_must_place() {
        let temp = tempdir().expect("tempdir");
        let opened = open_existing_path(temp.path()).expect("open tempdir");
        let stage_dir = Path::new("/mnt");
        let root = |source: &str, kind| StageRoot {
            source: PathBuf::from(source),
            kind,
        };

        assert_eq!(
            stage_target(&root("/bin", StageRootKind::System), &opened, stage_dir)
                .expect("system root"),
            PathBuf::from("/bin")
        );
        assert_eq!(
            stage_target(&root("/link", StageRootKind::Readable), &opened, stage_dir)
                .expect("readable path"),
            opened.canonical
        );
        assert!(
            stage_target(&root("/dev/shm", StageRootKind::System), &opened, stage_dir).is_err()
        );
        assert!(
            stage_target(
                &root("/mnt/data", StageRootKind::System),
                &opened,
                stage_dir
            )
            .is_err()
        );
        assert!(stage_target(&root("/", StageRootKind::System), &opened, stage_dir).is_err());
    }
}
