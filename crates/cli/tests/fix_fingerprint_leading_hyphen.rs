use clap::Parser;
use cred_mgr_cli::cmd::holders::{HoldersCommand, PrincipalsCommand};
use cred_mgr_cli::commands::{Cli, Command};

const ID: &str = "hld_01ARZ3NDEKTSV4RRFFQ69G5FAV";

fn confirm_fingerprint(args: &[&str]) -> Result<String, clap::Error> {
    let cli = Cli::try_parse_from(args)?;
    match cli.command {
        Command::Holders(holders) => match holders.command {
            HoldersCommand::Principals {
                command: PrincipalsCommand::Confirm { fingerprint, .. },
            } => Ok(fingerprint),
            other => panic!("unexpected subcommand: {other:?}"),
        },
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn fingerprint_with_leading_hyphen_parses() {
    let fingerprint =
        confirm_fingerprint(&["cred-mgr", "holders", "principals", "confirm", ID, "-7abcDEF_x"]).unwrap();
    assert_eq!(fingerprint, "-7abcDEF_x");
}

#[test]
fn fingerprint_with_leading_double_hyphen_parses() {
    let fingerprint =
        confirm_fingerprint(&["cred-mgr", "holders", "principals", "confirm", ID, "--x"]).unwrap();
    assert_eq!(fingerprint, "--x");
}

#[test]
fn missing_fingerprint_is_still_an_error() {
    let result = confirm_fingerprint(&["cred-mgr", "holders", "principals", "confirm", ID, "--"]);
    assert!(result.is_err());
}
