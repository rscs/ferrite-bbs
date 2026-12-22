//! The cutover guide's steps as the CLI supports them (review 15): a relay
//! account that can't land on the operator's own, and `check-config` saying
//! how each partner is reached. Fake calls throughout.

use std::path::Path;
use std::process::{Command, Output};

fn cli(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ferrite-bbs")).args(args).current_dir(dir).output().unwrap()
}

fn text(o: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// F115: a call with an SSID names no account of its own, so `user` refuses
/// it rather than quietly creating, or changing, the base call's account. An
/// existing account is reported with its roles.
#[test]
fn a_relay_login_is_its_own_account() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let db = ["--db", "station.db"];
    let run = |args: &[&str]| cli(d, &[args, &db[..]].concat());

    assert!(run(&["user", "add", "Q1ABC", "--roles", "user,sysop"]).status.success());
    for args in [
        &["user", "add", "Q1ABC-1", "--roles", "bbs"][..],
        &["user", "roles", "Q1ABC-1", "bbs"],
        &["user", "passwd", "Q1ABC-1"],
    ] {
        let out = run(args);
        let (_, err) = text(&out);
        assert!(!out.status.success(), "{args:?}");
        assert!(err.contains("logins don't keep an SSID, so this is the account Q1ABC"), "{err}");
    }
    let store = ferrite_store::Store::open(&d.join("station.db")).unwrap();
    let operator = store.user_by_login("Q1ABC").unwrap().unwrap();
    assert_eq!(operator.roles, "user,sysop", "the operator's account is untouched");
    drop(store);

    // The relay logs in as the partner it carries mail for.
    let out = run(&["user", "add", "Q2XYZ", "--roles", "bbs"]);
    assert!(out.status.success(), "{:?}", text(&out));
    let out = run(&["user", "add", "Q2XYZ", "--roles", "bbs"]);
    let (_, err) = text(&out);
    assert!(!out.status.success());
    assert!(err.contains("Q2XYZ already exists (roles bbs)"), "{err}");
}

/// F116, F117: `check-config` names each partner's transport, accepts JNOS's
/// `telnet host port`, and warns about a telnet partner without a login, a
/// secrets file that isn't enabled, and a NET/ROM route without `[netrom]`.
#[test]
fn check_config_says_how_each_partner_is_reached() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let write = |extra: &str, routes: &str| {
        std::fs::write(
            d.join("station.toml"),
            format!("[station]\ncallsign = 'Q1ABC'\n[paths]\ndata_dir = '.'\n{extra}"),
        )
        .unwrap();
        std::fs::write(d.join("routes.toml"), routes).unwrap();
        let out = cli(d, &["--config", "station.toml", "check-config"]);
        assert!(out.status.success(), "{:?}", text(&out));
        text(&out)
    };
    let telnet = "[[partner]]\ncall = 'Q2XYZ'\nconnect = 'telnet 192.0.2.5 2323'\nrelay = true\n\
                  [[partner]]\ncall = 'Q3DEF'\n";
    std::fs::write(d.join("secrets.toml"), "[forward.Q2XYZ]\nlogin = 'Q2XYZ'\npassword = 'x'\n")
        .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(d.join("secrets.toml"), std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }

    // The secrets file is there but not named: no login, and a warning.
    let (out, err) = write("", telnet);
    assert!(out.contains("partner   Q2XYZ: can't call out, relay (own JNOS)"), "{out}");
    assert!(err.contains("has no [forward.Q2XYZ] login"), "{err}");
    assert!(err.contains("secrets_file isn't set"), "{err}");
    assert!(out.contains("partner   Q3DEF: no connect line: waits to be called"), "{out}");

    // Named: JNOS's "host port" is understood.
    let (out, err) = write("secrets_file = 'secrets.toml'\n", telnet);
    assert!(out.contains("partner   Q2XYZ: telnet to 192.0.2.5:2323, relay (own JNOS)"), "{out}");
    assert!(!err.contains("warning"), "{err}");

    // Stage B: NET/ROM needs the node.
    let netrom = "[[partner]]\ncall = 'Q2XYZ'\nconnect = 'netrom Q2XYZ-7'\n";
    let (out, err) = write("secrets_file = 'secrets.toml'\n", netrom);
    assert!(out.contains("partner   Q2XYZ: can't call out"), "{out}");
    assert!(err.contains("needs [netrom]"), "{err}");
    let (out, err) = write(
        "secrets_file = 'secrets.toml'\n[netrom]\ncall = 'Q1ABC-7'\nalias = 'QNODE'\n",
        netrom,
    );
    assert!(out.contains("partner   Q2XYZ: NET/ROM to Q2XYZ-7"), "{out}");
    assert!(!err.contains("warning"), "{err}");
    // The Stage A relay flag left on.
    let (_, err) = write(
        "secrets_file = 'secrets.toml'\n[netrom]\ncall = 'Q1ABC-7'\nalias = 'QNODE'\n",
        &format!("{netrom}relay = true\n"),
    );
    assert!(err.contains("relay = true is for the Stage A JNOS relay"), "{err}");

    // Not a form the scheduler knows.
    let (_, err) = write("", "[[partner]]\ncall = 'Q2XYZ'\nconnect = 'telnet a b c'\n");
    assert!(err.contains("isn't understood"), "{err}");
}
