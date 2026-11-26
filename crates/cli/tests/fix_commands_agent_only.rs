use clap::error::ErrorKind;
use clap::{CommandFactory, Parser};
use cred_mgr_cli::commands::{Cli, Command};

const ADD: [&str; 12] = [
    "cred-mgr",
    "holders",
    "add",
    "api",
    "--host",
    "h1",
    "--kind",
    "service",
    "--env-path",
    "/srv/api/.env",
    "--mode",
    "render",
];

fn add_with(extra: &[&str]) -> Result<Cli, clap::Error> {
    let args: Vec<&str> = ADD.iter().chain(extra).copied().collect();
    Cli::try_parse_from(args)
}

#[test]
fn set_commands_is_gone() {
    let err =
        Cli::try_parse_from(["cred-mgr", "holders", "set-commands", "api", "--reload", "true"]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidSubcommand);
}

#[test]
fn add_rejects_reload() {
    let err = add_with(&["--reload", "x"]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnknownArgument);
}

#[test]
fn add_rejects_health() {
    let err = add_with(&["--health", "x"]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnknownArgument);
}

#[test]
fn add_without_commands_parses() {
    let cli = add_with(&[]).unwrap();
    assert!(matches!(cli.command, Command::Holders(_)));
}

#[test]
fn command_tree_has_no_command_options() {
    let root = <Cli as CommandFactory>::command();
    let holders = root.find_subcommand("holders").unwrap();
    assert!(holders.find_subcommand("set-commands").is_none());
    let add = holders.find_subcommand("add").unwrap();
    assert!(add.get_arguments().all(|a| a.get_long() != Some("reload")));
    assert!(add.get_arguments().all(|a| a.get_long() != Some("health")));
}
