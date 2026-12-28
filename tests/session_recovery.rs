#![cfg(target_os = "linux")]

use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::process::{Child, Command, Stdio};
use std::{env, fs, io};

use keyring_core::api::CredentialStoreApi;
use zbus_secret_service_keyring_store::Store;

struct Keyring(Child);

impl Drop for Keyring {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_keyring() -> io::Result<Keyring> {
    let mut daemon = Keyring(
        Command::new("gnome-keyring-daemon")
            .args(["--components=secrets", "--foreground", "--unlock"])
            .stdin(Stdio::piped())
            .spawn()?,
    );
    daemon.0.stdin.take().unwrap().write_all(b"foobar")?;
    let ready = Command::new("gdbus")
        .args([
            "wait",
            "--session",
            "--timeout=10",
            "org.freedesktop.secrets",
        ])
        .status()?;
    assert!(ready.success(), "GNOME Keyring did not start");
    Ok(daemon)
}

fn assert_service_unavailable() {
    let err = Store::new().expect_err("Secret Service should not be running yet");
    if let keyring_core::Error::PlatformFailure(cause) = &err
        && let Some(secret_service::Error::Zbus(zbus::Error::FDO(fdo))) = cause.downcast_ref()
        && matches!(fdo.as_ref(), zbus::fdo::Error::ServiceUnknown(_))
    {
        return;
    }
    panic!("expected ServiceUnknown, got {err:?}");
}

fn check_recovery() -> Result<(), Box<dyn std::error::Error>> {
    assert_service_unavailable();
    let first = start_keyring()?;
    let entry = Store::new()?.build("session-recovery", "user", None)?;
    entry.set_secret(b"test")?;
    assert_eq!(entry.get_secret()?, b"test");

    drop(first);
    let _second = start_keyring()?;
    assert_eq!(entry.get_secret()?, b"test");
    Ok(())
}

#[test]
#[ignore = "Requires dbus-run-session, gdbus and gnome-keyring-daemon"]
fn session_recovery() -> Result<(), Box<dyn std::error::Error>> {
    if let Some(home) = env::var_os("KEYRING_TEST_HOME") {
        assert_eq!(env::var_os("XDG_RUNTIME_DIR"), Some(home));
        return check_recovery();
    }

    // Re-run this test with a private bus, keyring and control socket.
    let exe = env::current_exe()?;
    let path = env::var_os("PATH").unwrap();
    let home = env::temp_dir().join(format!("keyring-{:x}", fastrand::u32(..)));
    fs::DirBuilder::new().mode(0o700).create(&home)?;
    let status = Command::new("dbus-run-session")
        .args(["--config-file=tests/session.conf", "--"])
        .arg(exe)
        .args(["--ignored", "--nocapture"])
        .stdout(Stdio::null())
        .env_clear()
        .env("PATH", path)
        .env("HOME", &home)
        .env("XDG_RUNTIME_DIR", &home)
        .env("KEYRING_TEST_HOME", &home)
        .status();
    fs::remove_dir_all(home)?;
    assert!(status?.success(), "session recovery test failed");
    Ok(())
}
