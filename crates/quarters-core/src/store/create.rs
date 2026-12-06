// SPDX-License-Identifier: AGPL-3.0-or-later
//! Atomic space creation transaction and initial user-state files.

use super::lifecycle::{StagingIdentity, remove_tree_restoring_owner_access};
use super::{
    MANIFEST_FILE, Store, create_private_dir, entry_exists, epoch_millis, open_or_create_private_lock, sync_directory,
    sync_parent_directory, write_private_file,
};
use crate::store_policy::validate_shell;
use crate::{
    ErrorKind, QuartersError, Result, STABLE_SCHEMA_VERSION, Space, SpaceId, SpaceLayout, SpaceManifest, SpaceName,
};
use fs4::FileExt;
use std::fs::{self, DirBuilder, File};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

impl Store {
    /// Create a new private space and publish it with one rename.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid shell, an existing or unfinished
    /// target, or any filesystem or manifest failure.
    pub fn create(&self, name: SpaceName, default_shell: PathBuf) -> Result<Space> {
        self.create_with_layout(name, default_shell, SpaceLayout::Profile)
    }

    /// Create a new private space with an explicit user-directory layout.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid shell, an existing or unfinished
    /// target, unavailable system randomness, or any filesystem or manifest
    /// failure.
    pub fn create_with_layout(&self, name: SpaceName, default_shell: PathBuf, layout: SpaceLayout) -> Result<Space> {
        self.ensure_layout()?;
        validate_shell(&default_shell)?;
        let setup_observation = self.begin_mutation()?;
        self.ensure_no_rename_target(&name)?;
        self.ensure_no_rollback_target(&name)?;
        let destination = setup_observation.layout().space_path(&name);
        if entry_exists(&destination)? {
            return Err(QuartersError::new(
                ErrorKind::AlreadyExists,
                format!("space '{name}' already exists"),
            ));
        }
        let temporary = setup_observation.layout().temporary_path(&name)?;
        reject_unfinished_path(&temporary)?;
        create_private_dir(&temporary)?;
        let creation_lock_path = temporary.join(crate::store_recovery::CREATION_LOCK_FILE);
        let creation_lock = acquire_creation_lock(&temporary, &creation_lock_path)?;
        let staging_identity = StagingIdentity::capture(&temporary, &creation_lock)?;
        drop(setup_observation);
        let requested_name = name.as_str().to_owned();
        let _manifest = match populate_space(&temporary, name, default_shell, layout) {
            Ok(manifest) => manifest,
            Err(error) => {
                let _cleanup = staging_identity.cleanup(&temporary);
                return Err(error);
            }
        };
        let publication = (|| {
            staging_identity.verify(&temporary, &creation_lock_path)?;
            let observation = self.begin_mutation()?;
            let publication_name = SpaceName::parse(requested_name.clone())?;
            self.ensure_no_rename_target(&publication_name)?;
            self.ensure_no_rollback_target(&publication_name)?;
            reject_publish_collision(&destination, &requested_name)?;
            staging_identity.verify(&temporary, &creation_lock_path)?;
            Ok(observation)
        })();
        let _publish_observation = match publication {
            Ok(observation) => observation,
            Err(error) => {
                let _cleanup = staging_identity.cleanup(&temporary);
                return Err(error);
            }
        };
        if let Err(error) = fs::remove_file(&creation_lock_path) {
            let failure = QuartersError::io("remove creation marker", &creation_lock_path, error);
            let _cleanup = staging_identity.cleanup(&temporary);
            return Err(failure);
        }
        if let Err(error) = sync_directory(&temporary) {
            let _cleanup = staging_identity.cleanup(&temporary);
            return Err(error);
        }
        if let Err(error) = fs::rename(&temporary, &destination) {
            let failure = QuartersError::io("publish space", &destination, error);
            let _cleanup = staging_identity.cleanup(&temporary);
            return Err(failure);
        }
        if let Err(error) = sync_parent_directory(&destination) {
            drop(creation_lock);
            return Err(error.with_hint(format!(
                "space '{requested_name}' was published completely, but directory durability could not be confirmed; \
                    inspect it before retrying"
            )));
        }
        drop(creation_lock);
        Self::open_path(destination)
    }
}

fn reject_unfinished_path(path: &Path) -> Result<()> {
    if !entry_exists(path)? {
        return Ok(());
    }
    Err(QuartersError::new(
        ErrorKind::CorruptState,
        format!("unfinished creation path exists at {}", path.display()),
    )
    .with_hint("inspect and remove only that unfinished directory, then retry"))
}

pub(super) fn acquire_creation_lock(temporary: &Path, lock_path: &Path) -> Result<File> {
    let creation_lock = match open_or_create_private_lock(lock_path) {
        Ok(file) => file,
        Err(error) => {
            let _cleanup = remove_tree_restoring_owner_access(temporary);
            return Err(error);
        }
    };
    if let Err(error) = <File as FileExt>::try_lock(&creation_lock) {
        let _cleanup = remove_tree_restoring_owner_access(temporary);
        return Err(match error {
            fs4::TryLockError::WouldBlock => {
                QuartersError::new(ErrorKind::CorruptState, "a new creation lock was already held")
            }
            fs4::TryLockError::Error(error) => QuartersError::io("lock space creation", lock_path, error),
        });
    }
    Ok(creation_lock)
}

fn reject_publish_collision(destination: &Path, name: &str) -> Result<()> {
    match entry_exists(destination) {
        Ok(false) => Ok(()),
        Ok(true) => Err(QuartersError::new(
            ErrorKind::AlreadyExists,
            format!("space '{name}' already exists"),
        )),
        Err(error) => Err(error),
    }
}

pub(super) fn populate_space(
    root: &Path,
    name: SpaceName,
    default_shell: PathBuf,
    layout: SpaceLayout,
) -> Result<SpaceManifest> {
    let home = root.join("home");
    create_private_dir(&home)?;
    for relative in private_directories() {
        create_private_dir(&home.join(relative))?;
    }
    if layout == SpaceLayout::Workspace {
        for relative in workspace_directories() {
            create_private_dir(&home.join(relative))?;
        }
        for relative in crate::platform::workspace_directories() {
            create_private_dir(&home.join(relative))?;
        }
    }
    create_shell_files(&home)?;
    create_git_config(&home)?;
    write_private_file(
        &home.join(".ssh/config"),
        b"# Quarters-owned SSH configuration.\n# OpenSSH expands ~ from the host passwd home; use explicit space \
            paths.\nHost *\n  AddKeysToAgent no\n",
    )?;
    write_private_file(&root.join(".active"), b"")?;
    let manifest = SpaceManifest {
        schema_version: STABLE_SCHEMA_VERSION,
        layout: Some(layout),
        space_id: Some(SpaceId::generate()?),
        name,
        created_unix_ms: epoch_millis()?,
        default_shell,
        authority_model: "host-account-state-profile".to_owned(),
    };
    write_manifest(root, &manifest)?;
    Ok(manifest)
}

fn workspace_directories() -> &'static [&'static str] {
    &[
        "Desktop",
        "Documents",
        "Downloads",
        "Music",
        "Pictures",
        "Public",
        "Templates",
        "Videos",
    ]
}

fn private_directories() -> &'static [&'static str] {
    &[
        ".cache",
        ".cargo",
        ".claude",
        ".codex",
        ".config/gh",
        ".config/npm",
        ".gnupg",
        ".local/bin",
        ".local/share",
        ".local/state/shell",
        ".ssh",
    ]
}

pub(super) fn ensure_directory_skeleton(home: &Path, layout: SpaceLayout) -> Result<()> {
    for relative in private_directories() {
        ensure_directory_if_absent(&home.join(relative))?;
    }
    if layout == SpaceLayout::Workspace {
        for relative in workspace_directories()
            .iter()
            .copied()
            .chain(crate::platform::workspace_directories().iter().copied())
        {
            ensure_directory_if_absent(&home.join(relative))?;
        }
    }
    Ok(())
}

fn ensure_directory_if_absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_dir() && metadata.uid() == nix::unistd::Uid::current().as_raw() {
                return Ok(());
            }
            Err(QuartersError::new(
                ErrorKind::CorruptState,
                format!(
                    "template skeleton path is not a current-user directory: {}",
                    path.display()
                ),
            ))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder
                .create(path)
                .map_err(|error| QuartersError::io("create template directory skeleton", path, error))
        }
        Err(error) => Err(QuartersError::io("inspect template directory skeleton", path, error)),
    }
}

fn create_shell_files(home: &Path) -> Result<()> {
    write_private_file(
        &home.join(".zshrc"),
        b"# Quarters-owned starting point. This file belongs to this space.\nexport \
            HISTFILE=\"${XDG_STATE_HOME:-$HOME/.local/state}/shell/zsh_history\"\nsetopt APPEND_HISTORY \
            INC_APPEND_HISTORY SHARE_HISTORY\nif command -v quarters >/dev/null 2>&1; then\n  eval \"$(quarters \
            shell-init zsh 2>/dev/null)\"\nfi\n",
    )?;
    write_private_file(
        &home.join(".bashrc"),
        b"# Quarters-owned starting point. This file belongs to this \
            space.\nHISTFILE=\"${XDG_STATE_HOME:-$HOME/.local/state}/shell/bash_history\"\nexport HISTFILE\nif \
            command -v quarters >/dev/null 2>&1; then\n  eval \"$(quarters shell-init bash 2>/dev/null)\"\nfi\n",
    )
}

fn create_git_config(home: &Path) -> Result<()> {
    write_private_file(
        &home.join(".gitconfig"),
        b"# Host credential helpers are deliberately cleared.\n[credential]\n\thelper =\n\tuseHttpPath = true\n",
    )
}

pub(super) fn write_manifest(root: &Path, manifest: &SpaceManifest) -> Result<()> {
    let path = root.join(MANIFEST_FILE);
    let mut bytes = serde_json::to_vec_pretty(manifest).map_err(|error| {
        QuartersError::new(ErrorKind::System, "could not serialize the space manifest").with_source(error)
    })?;
    bytes.push(b'\n');
    write_private_file(&path, &bytes)
}

pub(super) fn replace_manifest(root: &Path, manifest: &SpaceManifest, operation: &str) -> Result<()> {
    crate::store_policy::validate_stored_manifest(manifest)?;
    let temporary = root.join(format!(".quarters-{operation}.tmp"));
    let destination = root.join(MANIFEST_FILE);
    let mut bytes = serde_json::to_vec_pretty(manifest).map_err(|error| {
        QuartersError::new(ErrorKind::System, "could not serialize the replacement space manifest").with_source(error)
    })?;
    bytes.push(b'\n');
    write_private_file(&temporary, &bytes)?;
    if let Err(error) = fs::rename(&temporary, &destination) {
        let _cleanup = fs::remove_file(&temporary);
        return Err(QuartersError::io("replace space manifest", &destination, error));
    }
    sync_directory(root)
}
