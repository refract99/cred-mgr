use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const BODY: &str = "#!/bin/sh\n[ \"$1\" = --user ] && [ \"$3\" = --name=cmgr-holder-wrap ] || exit 3\ncase \"$2\" in encrypt) exec base64 ;; decrypt) exec base64 -d ;; esac\nexit 2\n";

pub fn fake_creds(dir: &Path) -> PathBuf {
    let path = dir.join("fake-creds");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(&path)
        .expect("fake creds");
    file.write_all(BODY.as_bytes()).expect("write fake creds");
    file.sync_all().expect("sync fake creds");
    drop(file);
    // A fork in a parallel test can hold the write descriptor until its exec.
    for _ in 0..200 {
        let probe = Command::new(&path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match probe {
            Err(e) if e.raw_os_error() == Some(26) => std::thread::sleep(Duration::from_millis(10)),
            _ => break,
        }
    }
    path
}
