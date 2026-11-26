//! `reload`: run the holder's reload and health-check commands.
use std::time::Duration;

use cred_mgr_protocol::api::StepResult;
use tokio::process::Command;

pub const STEP_TIMEOUT: Duration = Duration::from_secs(60);

fn failed(message: &str) -> StepResult {
    StepResult::Failed {
        message: message.to_string(),
    }
}

pub async fn run_step(cmd: Option<&str>, timeout: Duration) -> StepResult {
    let Some(cmd) = cmd else {
        return StepResult::Skipped;
    };
    let child = Command::new("/bin/sh")
        .arg("-c")
        .arg(cmd)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(_) => return failed("could not start"),
    };
    match tokio::time::timeout(timeout, child.wait()).await {
        Err(_) => failed("timed out"),
        Ok(Err(_)) => failed("could not start"),
        Ok(Ok(status)) => match status.code() {
            Some(0) => StepResult::Ok,
            Some(n) => StepResult::Failed {
                message: format!("exit status {n}"),
            },
            None => failed("killed by signal"),
        },
    }
}

pub async fn run_reload(cmd: Option<&str>) -> StepResult {
    run_step(cmd, STEP_TIMEOUT).await
}

pub async fn run_health_check(cmd: Option<&str>) -> StepResult {
    run_step(cmd, STEP_TIMEOUT).await
}
