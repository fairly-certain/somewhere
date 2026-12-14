use super::*;

impl Bridge {
    fn script(&self, name: &str, body: &str) -> io::Result<()> {
        let path = self.home.path().join(name);
        fs::write(&path, body)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
    }

    fn simulator() -> io::Result<Self> {
        // Omit --serial to exercise state-file discovery.
        let b = Bridge::launch(false, None, true, false)?;
        b.script(
            "xcrun",
            r#"#!/bin/sh
case "$*" in
    "simctl list devices -j")
        state=Booted
        if [ -f "$HOME/off" ]; then state=Shutdown; fi
        echo "{\"devices\":{\"iOS\":[{\"udid\":\"01234567-89AB-CDEF-0123-456789ABCDEF\",\"state\":\"$state\"}]}}" ;;
    "simctl io 01234567-89AB-CDEF-0123-456789ABCDEF screenshot --type=jpeg --mask=ignored "*)
        [ "$7" != "-" ] || exit 4
        printf '\377\330\377\300\000\007\010\007\200\004\070\377\331' >"$7" ;;
    *) exit 2 ;;
esac
"#,
        )?;
        b.script(
            "ffmpeg",
            r#"#!/usr/bin/perl
open my $f, ">>", "$ENV{HOME}/ffmpeg.log" or die;
print $f "$$ @ARGV\n";
close $f;
$| = 1;
while (read STDIN, my $jpeg, 13) {
    print "\0\0\1\x09\0\0\1\x67\0\0\1\x68\0\0\1\x65\0\0\1\x09\0\0\1\x41";
}
"#,
        )?;
        Ok(b)
    }
}

#[test]
fn ios_tools_are_pinned_to_the_boot_and_stop_with_the_last_viewer() -> io::Result<()> {
    let b = Bridge::simulator()?;
    let log = b.home.path().join("ffmpeg.log");
    b.connect(1, "boot1", 2)?;
    let off = b.home.path().join("off");
    fs::write(&off, "")?;
    b.connect(0, "boot1", 1)?;
    fs::remove_file(&off)?;
    let saved = b.dir.join("boot");
    fs::write(
        &saved,
        json!({"serial":UDID,"boot_id":"boot1","stamp":"previous"}).to_string(),
    )?;
    b.connect(0, "boot1", 1)?;
    fs::remove_file(saved)?;
    assert!(!log.exists());
    let mut observer = b.connect(0, "boot1", 0)?;
    assert_eq!(
        frame(&mut observer, 1)?,
        [0, 0, 0, 1, 0x67, 0, 0, 0, 1, 0x68]
    );
    assert_eq!(frame(&mut observer, 2)?, [0, 0, 0, 1, 0x65]);
    assert_eq!(frame(&mut observer, 3)?, [0, 0, 0, 1, 0x41]);
    let logged = fs::read_to_string(log)?;
    assert_eq!(logged.lines().count(), 1);
    assert!(logged.contains("libx264"));
    #[cfg(target_os = "linux")]
    let pid = logged.split_whitespace().next().unwrap();
    drop(observer);
    #[cfg(target_os = "linux")]
    eventually(|| !std::path::Path::new(&format!("/proc/{pid}")).exists());
    Ok(())
}

const LIST: &str = "session list --json";
const PRESS: &[u8] = &[0x10, 0, 255, 255, 0, 0];
const HOME: &[u8] = &[0x11, 0, 0, 0, 0, 3];

impl Bridge {
    fn with_driver() -> io::Result<Self> {
        let b = Self::simulator()?;
        b.script(
            "agent-device",
            r#"#!/bin/sh
cd "$HOME" || exit 1
[ -f .local/state/sw-ios/control-fence.json ] || echo unfenced >>actions
printf '%s\n' "$*" >>actions
[ ! -f "stop-after-$1" ] || : >off
case "$1" in
    session)
        if [ -f list ]; then
            IFS= read -r line <list
            printf '%s\n' "$line"
        else
            echo '{"success":true,"data":{"sessions":[]}}'
        fi
        [ ! -f fail-list ] ;;
    open)
        printf '%s\n' "$4" >opened
        if [ -f keep-session ]; then
            printf '{"data":{"sessions":[{"name":"%s","platform":"ios","device_udid":"%s"}]}}\n' "$4" "$8" >list
        fi
        [ ! -f fail-open ] ;;
    close) [ ! -f fail-close ] ;;
    --session)
        if [ -f fail-input ]; then exit 1; fi
        if [ "$7" = home ] && [ -f lose-session ] && [ ! -f lost ]; then
            : >lost
            exit 1
        fi ;;
    *) exit 2 ;;
esac
"#,
        )?;
        Ok(b)
    }

    fn actions(&self) -> io::Result<Vec<String>> {
        let text = fs::read_to_string(self.home.path().join("actions"))?;
        Ok(text.lines().map(str::to_owned).collect())
    }

    fn restored(&self) -> io::Result<()> {
        eventually(|| !self.dir.join("control-fence.json").exists());
        self.controller("agent")
    }
}

fn open_target(target: &str, name: &str) -> String {
    assert!(name.starts_with("sw-human-"));
    format!("open {target} --session {name} --platform ios --udid {UDID} --no-record")
}

fn open(name: &str) -> String {
    open_target("test.app", name)
}

fn action(name: &str, args: &str) -> String {
    format!("--session {name} --platform ios --udid {UDID} {args}")
}

fn takeover(b: &Bridge, release: bool) -> io::Result<()> {
    let mut observer = b.connect(0, "boot1", 0)?;
    state(&mut observer, "agent")?;
    let mut human = b.connect(1, "boot1", 0)?;
    state(&mut observer, "human")?;
    human.write_all(PRESS)?;
    human.write_all(&[0x10, 2, 255, 255, 0, 0])?;
    for key in [3, 111, 66, 67] {
        human.write_all(&[0x11, 0, 0, 0, 0, key])?;
    }
    human.write_all(&[0x12, 0, 3, b'-', b'h', b'i'])?;
    if release {
        human.write_all(&[0x13])?;
        state(&mut observer, "agent")?;
        refused(human, 0x10)?;
    } else {
        eventually(|| {
            b.actions()
                .is_ok_and(|log| log.last().is_some_and(|s| s.ends_with("type -- -hi")))
        });
        drop(human);
        state(&mut observer, "agent")?;
    }
    b.controller("agent")?;
    assert_eq!(
        fs::read_to_string(b.home.path().join("ffmpeg.log"))?
            .lines()
            .count(),
        1
    );
    Ok(())
}

fn inputs(name: &str) -> [String; 6] {
    [
        "press 1079 0",
        "home",
        "keyboard dismiss",
        "keyboard enter",
        "type \u{8}",
        "type -- -hi",
    ]
    .map(|args| action(name, args))
}

#[test]
fn owned_session_closes_on_release_and_disconnect() -> io::Result<()> {
    for release in [true, false] {
        let b = Bridge::with_driver()?;
        if !release {
            fs::write(b.home.path().join("fail-close"), "")?;
        }
        takeover(&b, release)?;
        let name = fs::read_to_string(b.home.path().join("opened"))?;
        let name = name.trim();
        let mut expected = vec![LIST.to_owned(), open(name)];
        expected.extend(inputs(name));
        expected.push(format!("close --session {name}"));
        assert_eq!(b.actions()?, expected);
    }
    Ok(())
}

#[test]
fn borrowed_session_survives_release_and_disconnect() -> io::Result<()> {
    for release in [true, false] {
        let b = Bridge::with_driver()?;
        let mut row = json!({"platform":"ios","device_udid":UDID,"id":UDID,"name":"agent"});
        let name = if release {
            row["address"] = json!("cwd:1234567890abcdef:ios");
            "cwd:1234567890abcdef:ios"
        } else {
            "agent"
        };
        let list = json!({"success":true,"data":{"sessions":[
            {"platform":"ios","name":"wrong","device_udid":"other"},
            {"platform":"android","name":"wrong","id":UDID},
            {"platform":"ios","name":"wrong","id":UDID,"device_udid":"other"},
            {"platform":"ios","name":"--shutdown","device_udid":UDID},
            row
        ]}});
        fs::write(b.home.path().join("list"), list.to_string())?;
        takeover(&b, release)?;
        let mut expected = vec![LIST.to_owned()];
        expected.extend(inputs(name));
        assert_eq!(b.actions()?, expected);
    }
    Ok(())
}

#[test]
fn observer_never_touches_driver() -> io::Result<()> {
    let b = Bridge::with_driver()?;
    let mut observer = b.connect(0, "boot1", 0)?;
    frame(&mut observer, 2)?;
    refused(observer, 0x10)?;
    b.controller("agent")?;
    assert!(!b.home.path().join("actions").exists());
    Ok(())
}

#[test]
fn reboot_after_grant_blocks_discovery_and_input() -> io::Result<()> {
    let b = Bridge::with_driver()?;
    let mut human = b.connect(1, "boot1", 0)?;
    fs::write(
        b.dir.join("boot"),
        json!({"serial":UDID,"boot_id":"boot1","stamp":"previous"}).to_string(),
    )?;
    human.write_all(PRESS)?;
    b.restored()?;
    assert!(!b.home.path().join("actions").exists());
    Ok(())
}

#[test]
fn lost_owned_session_is_replaced_once_and_new_session_is_reused() -> io::Result<()> {
    let b = Bridge::with_driver()?;
    fs::write(b.home.path().join("lose-session"), "")?;
    let mut human = b.connect(1, "boot1", 0)?;
    human.write_all(PRESS)?;
    human.write_all(HOME)?;
    human.write_all(PRESS)?;
    human.write_all(&[0x13])?;
    b.restored()?;
    let log = b.actions()?;
    let first = log[1].split_whitespace().nth(3).unwrap();
    let next = log[5].split_whitespace().nth(3).unwrap();
    assert_ne!(first, next);
    assert_eq!(
        log,
        [
            LIST.to_owned(),
            open(first),
            action(first, "press 1079 0"),
            action(first, "home"),
            LIST.to_owned(),
            open(next),
            action(next, "home"),
            action(next, "press 1079 0"),
            format!("close --session {next}")
        ]
    );
    Ok(())
}

#[test]
fn list_failure_falls_back_but_failed_open_is_never_closed() -> io::Result<()> {
    for listing in ["not json", "{}", ""] {
        let b = Bridge::with_driver()?;
        fs::write(b.home.path().join("list"), listing)?;
        if listing.is_empty() {
            fs::write(b.home.path().join("fail-list"), "")?;
        }
        fs::write(b.home.path().join("fail-open"), "")?;
        let mut human = b.connect(1, "boot1", 0)?;
        human.write_all(PRESS)?;
        b.restored()?;
        let name = fs::read_to_string(b.home.path().join("opened"))?;
        assert_eq!(b.actions()?, [LIST.to_owned(), open(name.trim())]);
    }
    Ok(())
}

#[test]
fn boot_is_rechecked_before_open_input_retry_and_close() -> io::Result<()> {
    for step in ["session", "open", "--session"] {
        let b = Bridge::with_driver()?;
        fs::write(b.home.path().join(format!("stop-after-{step}")), "")?;
        fs::write(b.home.path().join("fail-input"), "")?;
        let mut human = b.connect(1, "boot1", 0)?;
        human.write_all(PRESS)?;
        b.restored()?;
        let mut expected = vec![LIST.to_owned()];
        if step != "session" {
            let name = fs::read_to_string(b.home.path().join("opened"))?;
            expected.push(open(name.trim()));
            if step == "--session" {
                expected.push(action(name.trim(), "press 1079 0"));
            }
        }
        assert_eq!(b.actions()?, expected);
    }
    Ok(())
}

#[test]
fn failed_input_retries_at_most_once_and_only_if_session_is_gone() -> io::Result<()> {
    for still_active in [true, false] {
        let b = Bridge::with_driver()?;
        fs::write(b.home.path().join("fail-input"), "")?;
        if still_active {
            fs::write(b.home.path().join("keep-session"), "")?;
        }
        let mut human = b.connect(1, "boot1", 0)?;
        human.write_all(PRESS)?;
        b.restored()?;
        let actions = b.actions()?;
        let attempts = if still_active { 1 } else { 2 };
        assert_eq!(actions.iter().filter(|s| *s == LIST).count(), 2);
        assert_eq!(
            actions.iter().filter(|s| s.starts_with("open ")).count(),
            attempts
        );
        assert_eq!(
            actions
                .iter()
                .filter(|s| s.ends_with("press 1079 0"))
                .count(),
            attempts
        );
        let last = fs::read_to_string(b.home.path().join("opened"))?;
        assert_eq!(
            actions.last(),
            Some(&format!("close --session {}", last.trim()))
        );
    }
    Ok(())
}

#[test]
fn retina_display_scales_points_and_falls_back_to_springboard() -> io::Result<()> {
    let b = Bridge::with_driver()?;
    let mut rows: Value = serde_json::from_slice(&fs::read(&b.state)?)?;
    rows[0]["app_package"] = json!("");
    fs::write(&b.state, rows.to_string())?;
    let bundle = b.home.path().join("FakePhone.simdevicetype");
    fs::create_dir_all(bundle.join("Contents/Resources"))?;
    fs::write(bundle.join("Contents/Resources/capabilities.plist"), "")?;
    b.script(
        "xcrun",
        &format!(
            r#"#!/bin/sh
case "$*" in
    "simctl list devices -j")
        echo '{{"devices":{{"iOS":[{{"udid":"{UDID}","state":"Booted","deviceTypeIdentifier":"com.apple.CoreSimulator.SimDeviceType.Fake-3x"}}]}}}}' ;;
    "simctl list devicetypes -j")
        echo '{{"devicetypes":[{{"identifier":"com.apple.CoreSimulator.SimDeviceType.Fake-3x","bundlePath":"{}"}}]}}' ;;
    "simctl io {UDID} screenshot --type=jpeg --mask=ignored "*)
        printf '\377\330\377\300\000\007\010\013\064\005\050\377\331' >"$7" ;;
    *) exit 2 ;;
esac
"#,
            bundle.display()
        ),
    )?;
    b.script(
        "plutil",
        r#"#!/bin/sh
echo '{"main-screen-scale":3,"main-screen-width":1320,"main-screen-height":2868}'
"#,
    )?;
    let mut human = TcpStream::connect(fs::read_to_string(b.home.path().join("ready"))?)?;
    human.set_read_timeout(Some(Duration::from_secs(2)))?;
    human.write_all(b"SWEM\x01\x01\x00\x05boot1")?;
    let mut reply = [0; 12];
    human.read_exact(&mut reply)?;
    assert_eq!(reply, *b"SWEM\x01\x00\x01\x01\x05\x28\x0b\x34");
    human.write_all(&[0x10, 0, 255, 255, 255, 255])?;
    human.write_all(&[0x13])?;
    eventually(|| !b.dir.join("control-fence.json").exists());
    let name = fs::read_to_string(b.home.path().join("opened"))?;
    let name = name.trim();
    assert_eq!(
        b.actions()?,
        [
            LIST.to_owned(),
            open_target("com.apple.springboard", name),
            action(name, "press 439 955"),
            format!("close --session {name}"),
        ]
    );
    Ok(())
}
