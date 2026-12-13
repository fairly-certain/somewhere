use super::*;

const KEY: &[u8] = &[0x11, 0, 0, 0, 0, 4];

fn takeover(
    exercise: impl FnOnce(&Bridge, &mut TcpStream, &mut TcpStream) -> io::Result<()>,
) -> io::Result<()> {
    let (b, listener) = android_bridge()?;
    let (mut observer, mut video) = connect_adb(&b, &listener, 0)?;
    state(&mut observer, "agent")?;
    let (mut human, mut control) = connect_adb(&b, &listener, 1)?;
    state(&mut observer, "human")?;
    state(&mut human, "human")?;
    b.controller("human")?;
    exercise(&b, &mut human, &mut control)?;
    // Neither client disconnected. The bridge must have revoked the grant.
    state(&mut observer, "agent")?;
    b.controller("agent")?;
    assert_eq!(control.read(&mut [0])?, 0, "unexpected scrcpy input");
    let calls = fs::read_to_string(b.home.path().join("calls"))?;
    assert_eq!(
        calls
            .matches("shell rm -f /data/local/tmp/sw-scrcpy-")
            .count(),
        1
    );
    drop(human);
    drop(observer);
    assert_eq!(video.read(&mut [0])?, 0);
    Ok(())
}

fn boot_checks(b: &Bridge) -> io::Result<usize> {
    Ok(fs::read_to_string(b.home.path().join("calls"))?
        .matches("shell getprop sys.boot_id")
        .count())
}

#[test]
fn dead_child_refuses_input_even_with_a_writable_socket() -> io::Result<()> {
    takeover(|b, human, _| {
        let path = b.home.path().join("control.pid");
        eventually(|| fs::read_to_string(&path).is_ok_and(|s| s.ends_with('\n')));
        let pid = fs::read_to_string(path)?;
        let pid = pid.trim();
        assert!(
            Command::new("kill")
                .args(["-KILL", pid])
                .status()?
                .success()
        );
        // Wait for exit, not just signal delivery. The bridge hasn't reaped it yet.
        eventually(|| {
            Command::new("ps")
                .args(["-p", pid, "-o", "stat="])
                .output()
                .is_ok_and(|out| out.stdout.starts_with(b"Z"))
        });
        let checks = boot_checks(b)?;
        human.write_all(KEY)?;
        assert_eq!(human.read(&mut [0])?, 0);
        assert_eq!(boot_checks(b)?, checks);
        Ok(())
    })
}

#[test]
fn live_reboot_refuses_next_key_before_state_refresh() -> io::Result<()> {
    takeover(|b, human, control| {
        human.write_all(KEY)?;
        control.read_exact(&mut [0; 14])?;
        let checks = boot_checks(b)?;
        fs::write(b.home.path().join("rebooted"), "")?;
        human.write_all(KEY)?;
        assert_eq!(human.read(&mut [0])?, 0);
        assert_eq!(boot_checks(b)?, checks + 1);
        Ok(())
    })
}

#[test]
fn offline_jar_cleanup_still_restores_the_fence() -> io::Result<()> {
    takeover(|b, human, _| {
        fs::write(b.home.path().join("offline"), "")?;
        human.write_all(&[0x13])
    })
}

#[test]
fn stalled_jar_cleanup_is_bounded_before_fence_restore() -> io::Result<()> {
    takeover(|b, human, _| {
        fs::write(b.home.path().join("stalled"), "")?;
        human.write_all(&[0x13])?;
        eventually(|| !b.dir.join("control-fence.json").exists());
        fs::remove_file(b.home.path().join("stalled"))
    })
}

#[test]
fn broken_control_write_rechecks_boot_and_releases() -> io::Result<()> {
    let (b, listener) = android_bridge()?;
    let (mut observer, mut video) = connect_adb(&b, &listener, 0)?;
    state(&mut observer, "agent")?;
    let (mut human, control) = connect_adb(&b, &listener, 1)?;
    state(&mut observer, "human")?;
    let checks = boot_checks(&b)?;
    // Close with unread input so TCP resets the connection. The child stays up.
    human.write_all(KEY)?;
    assert_eq!(control.peek(&mut [0])?, 1);
    drop(control);
    human.write_all(KEY)?;
    state(&mut observer, "agent")?;
    b.controller("agent")?;
    // Two preflight checks plus a fresh probe after the failed write.
    assert_eq!(boot_checks(&b)?, checks + 3);
    drop(observer);
    assert_eq!(video.read(&mut [0])?, 0);
    Ok(())
}
