// Copyright 2027 Kata Containers fork contributors
//
// SPDX-License-Identifier: Apache-2.0
//

//! Where the container engine connects to for port forwarding.
//!
//! The agent forwards ports of the pod on a vsock port of its own. The engine
//! connects to it without the runtime in between, and reads where from the
//! file "port-forward" of the sandbox's directory: the address of the agent
//! with the port, `vsock://<cid>:<port>` or `hvsock://<path>:<port>`. A sandbox
//! that forwards no ports has no such file.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use anyhow::{Context, Result};
use hypervisor::utils::get_sandbox_path;

const ENDPOINT_FILE: &str = "port-forward";

fn endpoint(agent_address: &str, port: u32) -> String {
    format!("{agent_address}:{port}")
}

/// Tells the engine where the agent of the sandbox forwards ports, if it does.
pub(crate) fn publish(sid: &str, agent_address: &str, port: u32) -> Result<()> {
    if port == 0 {
        return Ok(());
    }
    let dir = get_sandbox_path(sid);
    write_endpoint(Path::new(&dir), &endpoint(agent_address, port))
}

fn write_endpoint(dir: &Path, endpoint: &str) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("create {dir:?}"))?;
    // The engine reads the whole address or none: the file is put in place.
    let new = dir.join(format!(".{ENDPOINT_FILE}.new"));
    fs::write(&new, endpoint).with_context(|| format!("write {new:?}"))?;
    fs::set_permissions(&new, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("set the mode of {new:?}"))?;
    let file = dir.join(ENDPOINT_FILE);
    fs::rename(&new, &file).with_context(|| format!("put {file:?} in place"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_forward_endpoint_is_the_agents_address_with_the_port() {
        assert_eq!(endpoint("vsock://3", 1028), "vsock://3:1028");
        assert_eq!(
            endpoint("hvsock:///run/kata/sid/root/kata.hvsock", 1028),
            "hvsock:///run/kata/sid/root/kata.hvsock:1028"
        );
    }

    #[test]
    fn port_forward_endpoint_is_written_for_the_engine() {
        let dir = tempfile::tempdir().unwrap();
        let sandbox = dir.path().join("sid");
        write_endpoint(&sandbox, "vsock://3:1028").unwrap();
        write_endpoint(&sandbox, "vsock://4:1028").unwrap();

        let file = sandbox.join(ENDPOINT_FILE);
        assert_eq!(fs::read_to_string(&file).unwrap(), "vsock://4:1028");
        let mode = fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(fs::read_dir(&sandbox).unwrap().count(), 1);
    }
}
