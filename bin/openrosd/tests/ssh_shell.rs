//! The SSH login shells must not let scp start a program, nor give SFTP write access to
//! accounts without it.
#![cfg(target_os = "linux")]

use std::process::Command;

#[test]
fn docker_ssh_shell_refuses_legacy_scp() {
    let shell = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contrib/docker/openrosd-ssh-shell"
    );
    for command in ["scp -S /bin/true a@b:c d", "/usr/bin/scp -t /tmp"] {
        let out = Command::new("sh")
            .args([shell, "-c", command])
            .output()
            .expect("run login shell");
        assert!(!out.status.success(), "{command} was accepted");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("legacy scp is disabled"),
            "{command}"
        );
    }
}

#[test]
fn ssh_shells_serve_sftp_read_only_unless_the_daemon_allows_writing() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let read = |p: &str| std::fs::read_to_string(format!("{root}/{p}")).unwrap();
    let image = read("image/build.sh");
    let start = "cat > \"$ROOTFS_DIR/bin/openrosd-ssh-shell\" <<'EOF'\n";
    let image = image.split(start).nth(1).expect("login shell in build.sh");
    let shells = [
        read("contrib/docker/openrosd-ssh-shell"),
        image.split("\nEOF\n").next().unwrap().to_string(),
    ];

    for shell in &shells {
        // `true` and `false` stand for the daemon's answer, `echo` for the SFTP server.
        for (answer, read_only) in [("true", false), ("false", true)] {
            let script = shell
                .replace("/bin/openrosd may-write", answer)
                .replace("exec /usr/lib/sftp-server", "exec echo");
            let out = Command::new("sh")
                .args(["-c", &script, "shell", "-c", "/usr/lib/sftp-server"])
                .output()
                .expect("run login shell");
            let args = String::from_utf8_lossy(&out.stdout);
            let expected = if read_only {
                "-R -d /rw/files\n"
            } else {
                "-d /rw/files\n"
            };
            assert_eq!(args, expected, "daemon answered {answer}");
        }
    }
}
