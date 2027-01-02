#![forbid(unsafe_code)]

//! sigmaos-finger — finger(1)-compatible CLI.

use sigmaos_finger::{find_user, load_passwd, load_utmp, long_output, sessions_for, short_line};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "finger [OPTIONS] [USER ...]
Display information about users.

Options:
  -s            short output format (default when printing a list)
  -l            long output format
  -m            match only on username (exact)
  -p            don't show .plan contents in long output
  -h, --help    show this help
  -V, --version show version
";

fn main() -> ExitCode {
    let mut args: Vec<String> = env::args().skip(1).collect();
    let mut long = false;
    let mut exact = false;
    let mut no_plan = false;
    args.retain(|a| match a.as_str() {
        "-l" => {
            long = true;
            false
        }
        "-s" => false,
        "-m" => {
            exact = true;
            false
        }
        "-p" => {
            no_plan = true;
            false
        }
        "-h" | "--help" => {
            print!("{USAGE}");
            std::process::exit(0);
        }
        "-V" | "--version" => {
            println!("finger 0.1.0 (SigmaOS)");
            std::process::exit(0);
        }
        _ => true,
    });
    if args.iter().any(|a| a.starts_with('-')) {
        eprintln!("finger: unknown option");
        return ExitCode::from(1);
    }
    let passwd = match load_passwd(PathBuf::from("/etc/passwd").as_path()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("finger: {e}");
            return ExitCode::from(1);
        }
    };
    let utmp = load_utmp(std::path::Path::new("/var/run/utmp")).unwrap_or_default();

    if args.is_empty() {
        // List all users with login sessions, or all human users.
        let mut any = false;
        for u in &passwd {
            if u.uid == 0 || u.name.starts_with("systemd-") || u.name == "nobody" {
                continue;
            }
            let sessions: Vec<_> = sessions_for(&utmp, &u.name);
            if sessions.is_empty() && u.shell.ends_with("nologin") {
                continue;
            }
            println!("{}", short_line(u, &sessions));
            any = true;
        }
        if !any {
            println!("No one logged on.");
        }
        return ExitCode::SUCCESS;
    }

    let mut rc = ExitCode::SUCCESS;
    for name in &args {
        let user = if exact {
            passwd.iter().find(|u| &u.name == name)
        } else {
            find_user(&passwd, name)
        };
        match user {
            None => {
                eprintln!("finger: {name}: no such user.");
                rc = ExitCode::from(1);
            }
            Some(u) => {
                let sessions: Vec<_> = sessions_for(&utmp, &u.name);
                if long {
                    let home = PathBuf::from(&u.home);
                    let project = std::fs::read_to_string(home.join(".project")).ok();
                    let plan = if no_plan {
                        None
                    } else {
                        std::fs::read_to_string(home.join(".plan")).ok()
                    };
                    print!(
                        "{}",
                        long_output(u, &sessions, plan.as_deref(), project.as_deref())
                    );
                } else {
                    println!("{}", short_line(u, &sessions));
                }
            }
        }
    }
    rc
}
