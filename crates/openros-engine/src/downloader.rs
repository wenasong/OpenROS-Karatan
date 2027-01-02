//! Runs curl as an unprivileged account for data fetched from the network.
//!
//! curl never needs write access to the destination: the daemon opens the file and hands it to
//! curl as stdout, so the file stays owned by the daemon.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// Numeric uid and gid of the downloader. Above the SSH account uids (1000 and up, counted per
/// account) and below the container user namespace (100000 and up).
const DOWNLOAD_ID: u32 = 64_999;

#[cfg(unix)]
fn running_as_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    // Assume root when unknown, so that a failed drop fails the download instead of skipping it.
    fs::metadata("/proc/self").map_or(true, |m| m.uid() == 0)
}

/// A command for `program` that gives up root before exec. If the drop fails, spawning fails.
pub(crate) fn command(program: &str) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    #[cfg(unix)]
    if running_as_root() {
        use std::os::unix::process::CommandExt;
        // The standard library also clears the supplementary groups.
        cmd.uid(DOWNLOAD_ID).gid(DOWNLOAD_ID);
    }
    cmd
}

fn curl() -> Command {
    let mut cmd = command(if Path::new("/usr/bin/curl").exists() {
        "/usr/bin/curl"
    } else {
        "curl"
    });
    // Must come first: no `curlrc` is read.
    cmd.arg("-q");
    cmd
}

/// Run `cmd` with `input` on stdin and collect what it prints.
fn output_with_input(cmd: &mut Command, input: &[u8]) -> io::Result<Output> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // A child that gives up early closes the pipe; its status says why.
        let _ = stdin.write_all(input);
    }
    child.wait_with_output()
}

/// A file only the downloader (and root) can read, removed when dropped.
struct PrivateFile(PathBuf);

impl PrivateFile {
    fn new(content: &[u8]) -> io::Result<Self> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path =
            std::env::temp_dir().join(format!("openros-private.{}.{nonce}", std::process::id()));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        let guard = Self(path);
        file.write_all(content)?;
        #[cfg(unix)]
        if running_as_root() {
            std::os::unix::fs::fchown(&file, Some(DOWNLOAD_ID), Some(DOWNLOAD_ID))?;
        }
        Ok(guard)
    }
}

impl Drop for PrivateFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// A `curl -K` line. The value is quoted so that it cannot add options.
fn config_line(option: &str, value: &str) -> String {
    let mut quoted = String::new();
    for c in value.chars() {
        match c {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            _ => quoted.push(c),
        }
    }
    format!("{option} = \"{quoted}\"\n")
}

/// One message to hand to an SMTP server.
pub struct Mail<'a> {
    pub server: &'a str,
    pub port: &'a str,
    /// TLS from the first byte (`smtps`).
    pub implicit_tls: bool,
    /// Require STARTTLS before anything else, credentials included.
    pub starttls: bool,
    pub verify_certificate: bool,
    pub from: &'a str,
    pub recipients: &'a [&'a str],
    /// Empty for no authentication.
    pub user: &'a str,
    pub password: &'a str,
    /// Headers and body.
    pub message: &'a [u8],
}

/// Send `mail` with an unprivileged curl. The credentials go through stdin, so they are
/// neither in the process list nor on disk.
pub fn send_mail(mail: &Mail) -> Result<(), String> {
    let scheme = if mail.implicit_tls { "smtps" } else { "smtp" };
    let message =
        PrivateFile::new(mail.message).map_err(|e| format!("cannot prepare the message: {e}"))?;
    let mut cmd = curl();
    cmd.args(["-sS", "--connect-timeout", "15", "--max-time", "30"]);
    cmd.arg("--proto").arg(format!("={scheme}"));
    if mail.starttls {
        cmd.arg("--ssl-reqd");
    }
    if !mail.verify_certificate {
        cmd.arg("-k");
    }
    cmd.arg("--url")
        .arg(format!("{scheme}://{}:{}", mail.server, mail.port));
    cmd.arg("--mail-from").arg(mail.from);
    for recipient in mail.recipients {
        cmd.arg("--mail-rcpt").arg(recipient);
    }
    cmd.arg("--upload-file").arg(&message.0);
    let mut config = String::new();
    if !mail.user.is_empty() {
        cmd.args(["-K", "-"]);
        config = config_line("user", &format!("{}:{}", mail.user, mail.password));
    }
    let out = output_with_input(&mut cmd, config.as_bytes())
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// GET `url`, or POST `json` to it, over HTTPS only.
pub fn fetch_https(url: &str, json: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let mut cmd = curl();
    cmd.args(["-fsSL", "--proto", "=https", "--proto-redir", "=https"]);
    cmd.args(["--max-time", "25", "-A", "OpenROS-Rust-Security/1.0"]);
    if json.is_some() {
        cmd.args([
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
        ]);
    }
    cmd.arg("--").arg(url);
    let out = output_with_input(&mut cmd, json.unwrap_or_default())
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Create an empty private (`0600`) file inside `std::env::temp_dir()` that the
/// unprivileged downloader can reopen and write even when the final destination
/// lives in a `0700` root-only directory (such as `/rw/upgrade`).
pub(crate) fn create_writable_temp(prefix: &str) -> io::Result<PathBuf> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let path = std::env::temp_dir().join(format!("{prefix}.{}.{nonce}", std::process::id()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[allow(unused_variables)]
    let file = options.open(&path)?;
    #[cfg(unix)]
    if running_as_root() {
        std::os::unix::fs::fchown(&file, Some(DOWNLOAD_ID), Some(DOWNLOAD_ID))?;
    }
    Ok(path)
}

/// Run `cmd` with stdout going into a new file that replaces `dst` only on success.
pub(crate) fn save_stdout(cmd: &mut Command, dst: &Path) -> io::Result<Output> {
    let name = dst
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "destination has no name"))?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let part = dst.with_file_name(format!(
        ".{}.{}.{nonce}.part",
        name.to_string_lossy(),
        std::process::id()
    ));
    let result = File::create_new(&part).and_then(|file| {
        let out = cmd.stdin(Stdio::null()).stdout(file).output()?;
        if out.status.success() {
            fs::rename(&part, dst)?;
        }
        Ok(out)
    });
    let _ = fs::remove_file(&part);
    result
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn downloader_runs_unprivileged_and_the_daemon_keeps_the_file() {
        let dir = std::env::temp_dir().join(format!("openros-dl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let dst = dir.join("out");

        let mut cmd = command("sh");
        cmd.args(["-c", "id -u; id -G"]);
        assert!(save_stdout(&mut cmd, &dst).unwrap().status.success());
        let seen = fs::read_to_string(&dst).unwrap();
        if running_as_root() {
            assert_eq!(seen, format!("{DOWNLOAD_ID}\n{DOWNLOAD_ID}\n"));
        }
        assert_eq!(
            fs::metadata(&dst).unwrap().uid(),
            fs::metadata(&dir).unwrap().uid()
        );

        // A failed download keeps the old file and leaves nothing behind.
        let mut failing = command("sh");
        failing.args(["-c", "echo partial; exit 22"]);
        assert!(!save_stdout(&mut failing, &dst).unwrap().status.success());
        assert_eq!(fs::read_to_string(&dst).unwrap(), seen);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        // The unprivileged downloader must be able to reopen and write a temp
        // header file even when the target directory is 0700 root-only.
        let hdr = create_writable_temp("openros-dl-hdr-test").unwrap();
        assert_eq!(fs::metadata(&hdr).unwrap().mode() & 0o777, 0o600);
        let st = command("sh")
            .args([
                "-c",
                "printf 'Content-Length: 42\\n' > \"$1\"",
                "_",
                &hdr.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(
            st.success(),
            "unprivileged downloader must write temp header file"
        );
        assert_eq!(fs::read_to_string(&hdr).unwrap(), "Content-Length: 42\n");
        let _ = fs::remove_file(&hdr);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn private_files_and_curl_config_values_stay_contained() {
        let path = {
            let file = PrivateFile::new(b"body").unwrap();
            assert_eq!(fs::metadata(&file.0).unwrap().mode() & 0o777, 0o600);
            file.0.clone()
        };
        assert!(!path.exists());
        assert_eq!(
            config_line("user", "a:b\"c\\d\noutput = x"),
            "user = \"a:b\\\"c\\\\d\\noutput = x\"\n"
        );
    }
}
