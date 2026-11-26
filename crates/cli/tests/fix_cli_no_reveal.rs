use clap::error::ErrorKind;
use clap::{Command as ClapCommand, CommandFactory, Parser};
use cred_mgr_cli::commands::{Cli, Command};

fn any_reveal_or_show(command: &ClapCommand) -> bool {
    command.get_name() == "reveal"
        || command.get_arguments().any(|arg| arg.get_long() == Some("show"))
        || command.get_subcommands().any(any_reveal_or_show)
}

#[test]
fn reveal_subcommand_is_rejected() {
    let err = Cli::try_parse_from(["cred-mgr", "credentials", "reveal", "db"]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidSubcommand);
}

#[test]
fn reveal_with_show_is_rejected() {
    let result = Cli::try_parse_from(["cred-mgr", "credentials", "reveal", "db", "--show"]);
    assert!(result.is_err());
}

#[test]
fn credentials_has_exactly_the_remaining_subcommands() {
    let root = <Cli as CommandFactory>::command();
    let credentials = root.find_subcommand("credentials").unwrap();
    let mut names: Vec<&str> = credentials.get_subcommands().map(|c| c.get_name()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["disable", "enable", "list", "put", "rollback", "rotate", "status"]
    );
    assert!(!names.contains(&"reveal"));
}

#[test]
fn no_command_in_the_tree_reveals_or_takes_show() {
    let root = <Cli as CommandFactory>::command();
    assert!(!any_reveal_or_show(&root));
}

#[test]
fn status_still_parses() {
    let cli = Cli::try_parse_from(["cred-mgr", "credentials", "status", "db"]).unwrap();
    assert!(matches!(cli.command, Command::Credentials(_)));
}

#[test]
fn list_still_parses() {
    let cli = Cli::try_parse_from(["cred-mgr", "credentials", "list"]).unwrap();
    assert!(matches!(cli.command, Command::Credentials(_)));
}
