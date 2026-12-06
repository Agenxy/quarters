// SPDX-License-Identifier: AGPL-3.0-or-later
//! Linux profile and opt-in mount-home backend.

mod confinement;
mod exec;
pub(super) use exec::platform_exec_descriptor;
mod report_descriptor;
pub(super) use report_descriptor::platform_open_report_descriptor;

use super::{Capabilities, CapabilityStatus, ConfinementPlan, ConfinementRequest};
use crate::{ErrorKind, HostEnvironment, QuartersError, Result};
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sched::{CloneFlags, unshare};
use nix::unistd::{Gid, Uid, getgroups};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub(super) struct PlatformPreparedConfinement(confinement::PreparedConfinement);

pub(super) fn platform_capabilities() -> Capabilities {
    let userns = user_namespace_status();
    Capabilities {
        platform: "linux".to_owned(),
        environment_profile: true,
        workspace_profile: CapabilityStatus {
            available: true,
            status: "experimental".to_owned(),
            detail:
                "creates conventional user directories beneath the alternate HOME; applications may ignore HOME/XDG"
                    .to_owned(),
        },
        core_foundation_home: false,
        home_view: userns,
        confinement: confinement::capability_status(),
        authority_boundary:
            "real Linux account and DAC permissions remain; --home-view changes paths but disables ordinary sudo"
                .to_owned(),
    }
}

pub(super) fn platform_confinement_plan(request: &ConfinementRequest<'_>) -> Result<ConfinementPlan> {
    confinement::plan(request)
}

pub(super) fn platform_prepare_filesystem_confinement(plan: &ConfinementPlan) -> Result<PlatformPreparedConfinement> {
    confinement::prepare(plan).map(PlatformPreparedConfinement)
}

pub(super) fn platform_enter_filesystem_confinement(prepared: PlatformPreparedConfinement) -> Result<()> {
    confinement::restrict_current_thread(prepared.0)
}

pub(super) fn platform_resolve_confined_executable(
    program: &OsStr,
    search_path: &OsStr,
    plan: &ConfinementPlan,
) -> Result<crate::platform::ConfinedExecutable> {
    confinement::resolve_executable(program, search_path, plan)
}

pub(super) fn platform_extend_environment(_values: &mut BTreeMap<OsString, OsString>, _home: &Path) {}

/// Directory descriptors only need to be entered and inspected, so Linux opens
/// them as `O_PATH`, which also works for search-only directories.
pub(super) fn platform_directory_open_flags() -> i32 {
    (nix::fcntl::OFlag::O_PATH
        | nix::fcntl::OFlag::O_DIRECTORY
        | nix::fcntl::OFlag::O_NOFOLLOW
        | nix::fcntl::OFlag::O_CLOEXEC)
        .bits()
}

pub(super) const fn platform_device_number(device: nix::libc::dev_t) -> u64 {
    device
}

/// Network, cluster and FUSE filesystem magics; a call into one of these can
/// block on a remote peer or a userspace daemon.
const NON_LOCAL_FILESYSTEM_MAGICS: &[i128] = &[
    0x0000_6969, // NFS
    0x0000_517B, // SMB
    0xFF53_4D42, // CIFS
    0xFE53_4D42, // SMB2
    0x6573_5546, // FUSE
    0x0102_1997, // 9p
    0x00C3_6400, // Ceph
    0x5346_414F, // AFS
    0x7375_7245, // Coda
    0x0000_564C, // NCP
    0x0116_1970, // GFS2
    0x0BD0_0BD0, // Lustre
];

pub(super) fn platform_filesystem_is_local(directory: &nix::dir::Dir) -> nix::Result<bool> {
    let filesystem = nix::sys::statfs::fstatfs(directory)?;
    // The magic's integer type differs between libc implementations.
    let magic = i128::from(filesystem.filesystem_type().0);
    Ok(!NON_LOCAL_FILESYSTEM_MAGICS.contains(&magic))
}

pub(super) fn platform_runtime_base(host: &HostEnvironment) -> PathBuf {
    let environment_home = host.get("HOME").map(Path::new);
    let passwd_home = nix::unistd::User::from_uid(Uid::current())
        .ok()
        .flatten()
        .map(|user| user.dir);
    host.original_xdg_runtime()
        .map(PathBuf::from)
        .filter(|runtime| runtime_is_outside_homes(runtime, environment_home, passwd_home.as_deref()))
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

fn runtime_is_outside_homes(runtime: &Path, environment_home: Option<&Path>, passwd_home: Option<&Path>) -> bool {
    runtime.is_absolute()
        && environment_home.is_none_or(|home| !runtime.starts_with(home))
        && passwd_home.is_none_or(|home| !runtime.starts_with(home))
}

pub(super) fn platform_workspace_directories() -> &'static [&'static str] {
    &[]
}

pub(super) fn platform_derived_cache_directories() -> &'static [&'static str] {
    &[]
}

pub(super) fn platform_enter_home_view(space_home: &Path, host_home: &Path, runtime: &Path) -> Result<()> {
    let (space_descriptor, host_descriptor) = validate_home_view_paths(space_home, host_home)?;
    let mount_staging = runtime.join("mount");
    let staging_descriptor = open_owned_home_directory(&mount_staging, "runtime mount staging")?;
    ensure_no_extra_groups()?;
    let uid = Uid::current().as_raw();
    let gid = Gid::current().as_raw();
    unshare(CloneFlags::CLONE_NEWUSER).map_err(|error| namespace_error("create a user namespace", error))?;
    write_namespace_map(Path::new("/proc/self/uid_map"), format!("{uid} {uid} 1\n"))?;
    if let Err(error) = fs::write("/proc/self/setgroups", "deny\n")
        && error.kind() != std::io::ErrorKind::NotFound
    {
        return Err(QuartersError::io(
            "disable setgroups in the user namespace",
            Path::new("/proc/self/setgroups"),
            error,
        ));
    }
    write_namespace_map(Path::new("/proc/self/gid_map"), format!("{gid} {gid} 1\n"))?;
    unshare(CloneFlags::CLONE_NEWNS).map_err(|error| namespace_error("create a mount namespace", error))?;
    mount::<str, str, str, str>(None, "/", None, MsFlags::MS_REC | MsFlags::MS_PRIVATE, None)
        .map_err(|error| namespace_error("make mounts private", error))?;
    attach_home_view(
        space_home,
        &space_descriptor,
        host_home,
        &host_descriptor,
        &staging_descriptor,
        &mount_staging,
    )?;
    std::env::set_current_dir(host_home)
        .map_err(|error| QuartersError::io("enter the mounted home", host_home, error))?;
    verify_current_directory(&space_descriptor)
}

fn attach_home_view(
    space_home: &Path,
    space_descriptor: &File,
    host_home: &Path,
    host_descriptor: &File,
    staging_descriptor: &File,
    mount_staging: &Path,
) -> Result<()> {
    verify_path_matches_descriptor(
        staging_descriptor,
        mount_staging,
        "runtime mount staging",
        "runtime mount staging changed after validation",
    )?;
    mount(
        Some(space_home),
        mount_staging,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .map_err(|error| namespace_error("stage the space-home mount tree", error))?;
    let mounted = open_owned_home_directory(mount_staging, "mounted space-home staging")?;
    verify_descriptors_match(
        space_descriptor,
        &mounted,
        "the staged home view does not match the space home",
    )?;
    verify_path_matches_descriptor(
        host_descriptor,
        host_home,
        "account",
        "account home changed after validation",
    )?;
    mount(
        Some(mount_staging),
        host_home,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .map_err(|error| namespace_error("attach the space home over the passwd home", error))?;
    drop(mounted);
    umount2(mount_staging, MntFlags::MNT_DETACH)
        .map_err(|error| namespace_error("detach the home-view staging mount", error))
}

fn verify_path_matches_descriptor(descriptor: &File, path: &Path, label: &str, message: &str) -> Result<()> {
    let current = open_owned_home_directory(path, label)?;
    verify_descriptors_match(descriptor, &current, message)
}

fn verify_descriptors_match(expected: &File, actual: &File, message: &str) -> Result<()> {
    let expected = expected
        .metadata()
        .map_err(|error| QuartersError::io("inspect expected home-view directory", Path::new("."), error))?;
    let actual = actual
        .metadata()
        .map_err(|error| QuartersError::io("inspect actual home-view directory", Path::new("."), error))?;
    if expected.dev() == actual.dev() && expected.ino() == actual.ino() {
        return Ok(());
    }
    Err(QuartersError::new(ErrorKind::CorruptState, message))
}

fn verify_current_directory(space_descriptor: &File) -> Result<()> {
    let expected = space_descriptor
        .metadata()
        .map_err(|error| QuartersError::io("inspect the space home descriptor", Path::new("."), error))?;
    let actual = fs::metadata(".")
        .map_err(|error| QuartersError::io("inspect the mounted current directory", Path::new("."), error))?;
    if expected.dev() == actual.dev() && expected.ino() == actual.ino() {
        return Ok(());
    }
    Err(QuartersError::new(
        ErrorKind::CorruptState,
        "the mounted current directory does not match the requested space home",
    ))
}

fn user_namespace_status() -> CapabilityStatus {
    if let Some(detail) = supplementary_group_block() {
        return CapabilityStatus {
            available: false,
            status: "unavailable".to_owned(),
            detail,
        };
    }
    let apparmor_restricted = read_boolean_sysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    let namespaces = fs::read_to_string("/proc/sys/user/max_user_namespaces")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok());
    let available = apparmor_restricted != Some(true) && namespaces != Some(0);
    let detail = if apparmor_restricted == Some(true) {
        "AppArmor restricts unprivileged user namespaces"
    } else if namespaces == Some(0) {
        "user.max_user_namespaces is zero"
    } else {
        "kernel policy does not show a known user-namespace block; launch still verifies the syscall"
    };
    CapabilityStatus {
        available,
        status: if available { "experimental" } else { "unavailable" }.to_owned(),
        detail: detail.to_owned(),
    }
}

fn ensure_no_extra_groups() -> Result<()> {
    if let Some(detail) = supplementary_group_block() {
        return Err(QuartersError::new(ErrorKind::Unsupported, detail)
            .with_hint("omit --home-view to preserve the host's complete group authority"));
    }
    Ok(())
}

fn supplementary_group_block() -> Option<String> {
    match getgroups() {
        Ok(groups) => {
            let count = extra_group_count(&groups, Gid::current());
            (count > 0).then(|| {
                format!(
                    "the account has {count} supplementary group(s), which an unprivileged home view cannot preserve"
                )
            })
        }
        Err(error) => Some(format!("could not inspect supplementary groups: {error}")),
    }
}

fn extra_group_count(groups: &[Gid], primary: Gid) -> usize {
    groups.iter().filter(|group| **group != primary).count()
}

fn read_boolean_sysctl(path: &str) -> Option<bool> {
    fs::read_to_string(path).ok().map(|value| value.trim() == "1")
}

fn validate_home_view_paths(space_home: &Path, host_home: &Path) -> Result<(File, File)> {
    if space_home == host_home {
        return Err(QuartersError::new(
            ErrorKind::InvalidInput,
            "space and host home paths must differ",
        ));
    }
    let space = open_owned_home_directory(space_home, "space")?;
    let host = open_owned_home_directory(host_home, "account")?;
    Ok((space, host))
}

fn open_owned_home_directory(path: &Path, label: &str) -> Result<File> {
    if !path.is_absolute() {
        return Err(QuartersError::new(
            ErrorKind::InvalidInput,
            format!("{label} home must be an existing absolute directory"),
        ));
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(nix::libc::O_CLOEXEC | nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW);
    let file = options
        .open(path)
        .map_err(|error| QuartersError::io("open home-view directory", path, error))?;
    let metadata = file
        .metadata()
        .map_err(|error| QuartersError::io("inspect home-view directory", path, error))?;
    if metadata.is_dir() && metadata.uid() == Uid::current().as_raw() {
        return Ok(file);
    }
    Err(QuartersError::new(
        ErrorKind::CorruptState,
        format!("{label} home is not a current-user directory"),
    ))
}

fn write_namespace_map(path: &Path, contents: String) -> Result<()> {
    fs::write(path, contents).map_err(|error| QuartersError::io("write a user-namespace identity map", path, error))
}

fn namespace_error(operation: &str, source: nix::errno::Errno) -> QuartersError {
    QuartersError::new(ErrorKind::Unsupported, format!("could not {operation}"))
        .with_hint("omit --home-view for the portable environment-profile mode")
        .with_source(source)
}

#[cfg(test)]
mod tests {
    use super::{extra_group_count, runtime_is_outside_homes};
    use nix::unistd::Gid;
    use std::path::Path;

    #[test]
    fn primary_group_is_not_treated_as_supplementary_authority() {
        let primary = Gid::from_raw(20);
        assert_eq!(extra_group_count(&[primary], primary), 0);
        assert_eq!(extra_group_count(&[primary, Gid::from_raw(80)], primary), 1);
    }

    #[test]
    fn runtime_remains_outside_environment_and_passwd_homes() {
        let environment_home = Path::new("/tmp/profile-home");
        let passwd_home = Path::new("/home/person");
        assert!(!runtime_is_outside_homes(
            Path::new("/home/person/runtime"),
            Some(environment_home),
            Some(passwd_home),
        ));
        assert!(runtime_is_outside_homes(
            Path::new("/run/user/1000"),
            Some(environment_home),
            Some(passwd_home),
        ));
    }
}
