// SPDX-License-Identifier: AGPL-3.0-or-later
//! Linux runtime-directory and private-agent boundary acceptance.

#![cfg(target_os = "linux")]

use serde_json::Value;
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};
#[path = "support/test_store.rs"]
mod test_store;
use test_store::TestTemp as TempDir;

#[path = "support/agent_guard.rs"]
mod agent_guard;
use agent_guard::AgentGuard;

fn quarters(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_quarters"));
    command.arg("--root").arg(root);
    command
}

fn run(command: &mut Command) -> Result<Output, Box<dyn Error>> {
    use std::os::unix::process::ExitStatusExt;
    use std::process::Stdio;

    // Spawned rather than `output()` so a failure names the process and the
    // signal, if any, that ended it.
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    let output = child.wait_with_output()?;
    if output.status.success() {
        return Ok(output);
    }
    Err(format!(
        "{command:?} (pid {pid}) failed with code {:?}, signal {:?}: {}",
        output.status.code(),
        output.status.signal(),
        String::from_utf8_lossy(&output.stderr)
    )
    .into())
}

fn create(root: &Path, home: &Path, name: &str) -> Result<(), Box<dyn Error>> {
    run(quarters(root)
        .env("HOME", home)
        .env_remove("XDG_RUNTIME_DIR")
        .args(["create", name]))?;
    Ok(())
}

#[test]
fn runtime_falls_back_when_xdg_runtime_is_missing_or_below_home() -> Result<(), Box<dyn Error>> {
    let temporary = TempDir::new()?;
    let root = temporary.path().join("store");
    let host_home = temporary.path().join("host-home");
    fs::create_dir(&host_home)?;
    create(&root, &host_home, "missing-xdg")?;
    let missing = environment(&root, &host_home, None, "missing-xdg")?;
    let expected_prefix = format!("/tmp/quarters-{}/", nix::unistd::Uid::current().as_raw());
    assert!(missing.starts_with(&expected_prefix));

    let nested = host_home.join("runtime");
    fs::create_dir(&nested)?;
    fs::set_permissions(&nested, fs::Permissions::from_mode(0o700))?;
    create(&root, &host_home, "nested-xdg")?;
    let nested_result = environment(&root, &host_home, Some(&nested), "nested-xdg")?;
    assert!(nested_result.starts_with(&expected_prefix));

    for name in ["missing-xdg", "nested-xdg"] {
        run(quarters(&root)
            .env("HOME", &host_home)
            .env_remove("XDG_RUNTIME_DIR")
            .args(["rm", name, "--confirm", name]))?;
    }
    Ok(())
}

#[test]
fn private_agent_refuses_an_overlong_socket_path() -> Result<(), Box<dyn Error>> {
    let temporary = TempDir::new()?;
    let root = temporary.path().join("store");
    let host_home = temporary.path().join("home");
    let runtime = temporary.path().join("r".repeat(90));
    fs::create_dir(&host_home)?;
    fs::create_dir(&runtime)?;
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))?;
    create(&root, &host_home, "long-socket")?;

    let _agent = AgentGuard::new(&root, &["long-socket"]);
    let output = quarters(&root)
        .env("HOME", &host_home)
        .env("XDG_RUNTIME_DIR", &runtime)
        .args(["agent", "start", "long-socket"])
        .output()?;
    assert_eq!(output.status.code(), Some(6));
    assert!(String::from_utf8(output.stderr)?.contains("socket path exceeds the portable Unix limit"));

    run(quarters(&root)
        .env("HOME", &host_home)
        .env("XDG_RUNTIME_DIR", &runtime)
        .args(["rm", "long-socket", "--confirm", "long-socket"]))?;
    Ok(())
}

fn environment(root: &Path, home: &Path, runtime: Option<&Path>, name: &str) -> Result<String, Box<dyn Error>> {
    let mut command = quarters(root);
    command.env("HOME", home);
    if let Some(runtime) = runtime {
        command.env("XDG_RUNTIME_DIR", runtime);
    } else {
        command.env_remove("XDG_RUNTIME_DIR");
    }
    let output = run(command.args(["--json", "env", name]))?;
    let report: Value = serde_json::from_slice(&output.stdout)?;
    report["result"]["environment"]["XDG_RUNTIME_DIR"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "missing XDG_RUNTIME_DIR".into())
}
