use sigmaos_finger::*;

#[test]
fn parses_passwd() {
    let data = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice A,Room 1,555-1234:/home/alice:/bin/zsh\n";
    let p = parse_passwd(data);
    assert_eq!(p.len(), 2);
    assert_eq!(p[1].name, "alice");
    let (n, o, ph) = p[1].gecos_fields();
    assert_eq!(
        (n.as_str(), o.as_str(), ph.as_str()),
        ("Alice A", "Room 1", "555-1234")
    );
}

#[test]
fn finds_user_case_insensitive() {
    let p = parse_passwd("Alice:x:1000:1000::/home/a:/bin/sh\n");
    assert!(find_user(&p, "alice").is_some());
    assert!(find_user(&p, "ALICE").is_some());
    assert!(find_user(&p, "bob").is_none());
}

#[test]
fn parses_utmp_record() {
    let mut rec = vec![0u8; 384];
    rec[0..2].copy_from_slice(&7i16.to_ne_bytes()); // USER_PROCESS
    rec[8..14].copy_from_slice(b"pts/0\0");
    rec[44..50].copy_from_slice(b"alice\0");
    rec[76..82].copy_from_slice(b"host1\0");
    rec[340..344].copy_from_slice(&1_700_000_000i32.to_ne_bytes());
    let s = parse_utmp(&rec);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].user, "alice");
    assert_eq!(s[0].line, "pts/0");
    assert_eq!(s[0].host, "host1");
    assert_eq!(s[0].login_time, 1_700_000_000);
}

#[test]
fn utmp_ignores_non_user_process() {
    let rec = vec![0u8; 384]; // type 0 = EMPTY
    assert!(parse_utmp(&rec).is_empty());
}

#[test]
fn short_line_formats() {
    let u = parse_passwd("alice:x:1000:1000:Alice A:/home/a:/bin/sh\n").remove(0);
    let sess = vec![UtcpSession {
        user: "alice".into(),
        line: "pts/0".into(),
        host: "h".into(),
        login_time: 1_700_000_000,
    }];
    let refs: Vec<_> = sess.iter().collect();
    let line = short_line(&u, &refs);
    assert!(line.contains("alice"));
    assert!(line.contains("pts/0"));
    assert!(line.contains("(h)"));
}

#[test]
fn long_output_contains_fields() {
    let u = parse_passwd("alice:x:1000:1000:Alice A,Room 1,555:/home/a:/bin/sh\n").remove(0);
    let out = long_output(&u, &[], Some("My plan"), Some("My project"));
    assert!(out.contains("Login: alice"));
    assert!(out.contains("Never logged in."));
    assert!(out.contains("Office: Room 1"));
    assert!(out.contains("Phone: 555"));
    assert!(out.contains("Project: My project"));
    assert!(out.contains("Plan:\nMy plan"));
}

#[test]
fn format_login_time_reasonable() {
    // 2023-11-14T22:13:20Z
    let s = format_login_time(1_700_000_000);
    assert_eq!(s, "11 14 22:13");
}
