//! Guest accounts read from `/etc/passwd` and `/etc/group` with the rules of
//! Go's pure `os/user` package, which the Go agent uses because it is built
//! without cgo. No name service switch is consulted.

use std::io::{BufRead, BufReader, Read};

#[derive(Debug, PartialEq)]
pub(crate) struct Account {
    pub(crate) username: String,
    pub(crate) uid: String,
    pub(crate) gid: String,
    pub(crate) home: String,
}

/// `strconv.Atoi`: an optional sign and decimal digits within 64 bits.
fn atoi(text: &str) -> Option<i64> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.strip_prefix('+').unwrap_or(text).parse().ok()
}

/// The lines `readColonFile` passes on: trimmed, neither blank nor comments.
fn lines(reader: impl Read) -> impl Iterator<Item = String> {
    BufReader::new(reader)
        .split(b'\n')
        .map_while(Result::ok)
        .map(|line| String::from_utf8_lossy(&line).trim().to_owned())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

pub(crate) fn lookup(name: &str, passwd: impl Read) -> Option<Account> {
    let needle = format!("{name}:");
    lines(passwd).find_map(|line| {
        if !line.contains(&needle) || line.matches(':').count() < 6 {
            return None;
        }
        let parts: Vec<&str> = line.splitn(7, ':').collect();
        if parts.len() < 6
            || parts[0] != name
            || parts[0].is_empty()
            || parts[0].starts_with(['+', '-'])
            || atoi(parts[2]).is_none()
            || atoi(parts[3]).is_none()
        {
            return None;
        }
        Some(Account {
            username: parts[0].to_owned(),
            uid: parts[2].to_owned(),
            gid: parts[3].to_owned(),
            home: parts[5].to_owned(),
        })
    })
}

/// `listGroupsFromReader`: the primary group first, then every group that
/// lists the user as a member, except the primary group again.
pub(crate) fn group_ids(account: &Account, group: impl Read) -> Result<Vec<String>, String> {
    let primary = atoi(&account.gid).ok_or_else(|| {
        format!(
            "user: list groups for {}: invalid gid {:?}",
            account.username, account.gid
        )
    })?;
    let mut groups = vec![account.gid.clone()];
    let name = account.username.as_str();
    for line in lines(group) {
        if line.starts_with(['+', '-']) {
            continue;
        }
        let Some(list_at) = line.rfind(':') else {
            continue;
        };
        if list_at == line.len() - 1 || line[..list_at].matches(':').count() != 2 {
            continue;
        }
        let list = &line[list_at + 1..];
        if !list.split(',').any(|member| member == name) {
            continue;
        }
        let parts: Vec<&str> = line[..list_at].split(':').collect();
        if parts.len() != 3 || parts[0].is_empty() {
            continue;
        }
        match atoi(parts[2]) {
            Some(gid) if gid != primary => groups.push(parts[2].to_owned()),
            _ => {}
        }
    }
    Ok(groups)
}

/// `strconv.ParseUint(value, 10, 32)`, with its error text.
pub(crate) fn parse_id(value: &str) -> Result<u32, String> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "strconv.ParseUint: parsing {value:?}: invalid syntax"
        ));
    }
    value
        .parse::<u32>()
        .map_err(|_| format!("strconv.ParseUint: parsing {value:?}: value out of range"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "# comment\n  root:x:0:0:root:/root:/bin/bash\n+nis:x:5:5::/:/bin/sh\n\
        kevin:x:1005:1006:Kevin,,:/home/dev:/usr/bin/zsh\nshort:x:1:1:/home\n";
    const GROUP: &str = "wheel:x:10:john,kevin\nkevin:x:1006:kevin\ntcpdump:x:72:\n\
        +plus:x:80:kevin\nodd:x:x:kevin\ndev:x:20:kevinx,kevin\n";

    #[test]
    fn accounts_follow_the_pure_go_parser() {
        let kevin = lookup("kevin", PASSWD.as_bytes()).unwrap();
        assert_eq!(
            kevin,
            Account {
                username: "kevin".into(),
                uid: "1005".into(),
                gid: "1006".into(),
                home: "/home/dev".into()
            }
        );
        assert_eq!(lookup("root", PASSWD.as_bytes()).unwrap().home, "/root");
        assert!(lookup("+nis", PASSWD.as_bytes()).is_none());
        assert!(lookup("short", PASSWD.as_bytes()).is_none());
        assert!(lookup("kev", PASSWD.as_bytes()).is_none());
        assert_eq!(
            group_ids(&kevin, GROUP.as_bytes()).unwrap(),
            ["1006", "10", "20"]
        );
    }

    #[test]
    fn identifiers_parse_as_strconv_does() {
        assert_eq!(parse_id("1000"), Ok(1000));
        assert!(parse_id("+5").unwrap_err().contains("invalid syntax"));
        assert!(parse_id("4294967296").unwrap_err().contains("out of range"));
        assert_eq!(atoi("+5"), Some(5));
        assert_eq!(atoi("-5"), Some(-5));
        assert_eq!(atoi("5x"), None);
    }
}
