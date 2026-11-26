//! `commands`: the `cred-mgr` command tree, enrolment and dispatch.
use std::io::{BufRead, IsTerminal, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use cred_mgr_crypto::file_signer::{FileSigner, FileSignerError, create_key_file};
use cred_mgr_crypto::sign::{KeyAlg, Signer};
use cred_mgr_protocol::api::{EnrollRequest, EnrollResponse};
use zeroize::Zeroizing;

use crate::client::{AdminClient, CliError, api_error, build_http_client, read_response};
use crate::cmd::credentials::{CredentialsArgs, run_credentials};
use crate::cmd::holders::{HoldersArgs, run_holders};
use crate::cmd::system::{SystemArgs, run_system};
use crate::config::{CliConfig, KeyConfig};
use crate::piv_signer::{PivSigner, YubikeyBackend};

#[derive(clap::Parser, Debug)]
#[command(name = "cred-mgr", version = cred_mgr_protocol::build_info::version_text())]
pub struct Cli {
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(clap::Subcommand, Debug)]
pub enum Command {
    Enroll(EnrollArgs),
    Credentials(CredentialsArgs),
    Holders(HoldersArgs),
    System(SystemArgs),
}

#[derive(clap::Args, Debug)]
pub struct EnrollArgs {
    #[arg(long)]
    pub url: String,
    #[arg(long)]
    pub ca: Option<PathBuf>,
    #[arg(long)]
    pub code: String,
    #[arg(long)]
    pub key_file: Option<PathBuf>,
    #[arg(long)]
    pub piv: bool,
    #[arg(long)]
    pub host: String,
}

fn read_trust(path: &Path) -> Result<String, CliError> {
    std::fs::read_to_string(path).map_err(|_| CliError::Config("cannot read ca_pem".into()))
}

pub async fn enroll_with_signer(
    url: &str,
    trust_pem: Option<&str>,
    code: &str,
    signer: &dyn Signer,
    host: &str,
) -> Result<EnrollResponse, CliError> {
    let http = build_http_client(url, trust_pem)?;
    let public_jwk = serde_json::to_value(signer.public_jwk()).map_err(|_| CliError::Decode)?;
    let request = EnrollRequest {
        code: code.to_string(),
        public_jwk,
        host: host.to_string(),
        name: String::new(),
    };
    let endpoint = format!("{}/v1/enroll", url.trim_end_matches('/'));
    let response = http
        .post(endpoint)
        .json(&request)
        .send()
        .await
        .map_err(|e| CliError::Http(e.to_string()))?;
    let (status, bytes) = read_response(response).await?;
    if !status.is_success() {
        return Err(api_error(status.as_u16(), &bytes));
    }
    serde_json::from_slice(&bytes).map_err(|_| CliError::Decode)
}

pub async fn run_enroll(args: EnrollArgs, config_path: &Path, out: &mut dyn Write) -> Result<(), CliError> {
    if config_path.exists() {
        return Err(CliError::Config("config exists".into()));
    }
    if !url::Url::parse(&args.url).is_ok_and(|u| u.scheme() == "https") {
        return Err(CliError::Config("enroll needs an https --url".into()));
    }
    if args.ca.is_none() && url::Url::parse(&args.url).is_ok_and(|u| u.scheme() == "https") {
        return Err(CliError::Config("enroll over https needs --ca".into()));
    }
    let (signer, key_table): (Box<dyn Signer>, toml::Table) = match (&args.key_file, args.piv) {
        (Some(path), false) => {
            let first = Zeroizing::new(rpassword::prompt_password("New key passphrase: ")?);
            let second = Zeroizing::new(rpassword::prompt_password("Repeat passphrase: ")?);
            if first != second {
                return Err(CliError::Input("passphrases differ".into()));
            }
            let signer = create_key_file(path, KeyAlg::EdDsa, Some(first.as_bytes()))
                .map_err(|e| CliError::Key(e.to_string()))?;
            let mut table = toml::Table::new();
            table.insert("kind".into(), "file".into());
            table.insert("path".into(), path.to_string_lossy().into_owned().into());
            (Box::new(signer), table)
        }
        (None, true) => {
            let pin = Zeroizing::new(rpassword::prompt_password("YubiKey PIN: ")?);
            let backend = YubikeyBackend::open(&pin).map_err(|e| CliError::Key(e.to_string()))?;
            let signer = PivSigner::new(backend).map_err(|e| CliError::Key(e.to_string()))?;
            let mut table = toml::Table::new();
            table.insert("kind".into(), "piv".into());
            (Box::new(signer), table)
        }
        _ => return Err(CliError::Input("choose --key-file or --piv".into())),
    };
    let trust = args.ca.as_deref().map(read_trust).transpose()?;
    let response = enroll_with_signer(&args.url, trust.as_deref(), &args.code, &*signer, &args.host).await?;

    let mut table = toml::Table::new();
    table.insert("admin_url".into(), args.url.clone().into());
    table.insert("principal".into(), response.principal_id.as_str().into());
    if let Some(ca) = &args.ca {
        table.insert("ca_pem".into(), ca.to_string_lossy().into_owned().into());
    }
    table.insert("key".into(), toml::Value::Table(key_table));
    let text = toml::to_string(&table).map_err(|e| CliError::Config(e.to_string()))?;
    if let Some(parent) = config_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(config_path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;

    let id = response.principal_id.as_str();
    writeln!(out, "principal {id}")?;
    writeln!(out, "fingerprint {}", response.fingerprint)?;
    writeln!(
        out,
        "confirm on the vault host: cred-mgr-vault confirm --id {id} --fingerprint {}",
        response.fingerprint
    )?;
    Ok(())
}

pub async fn run_command(
    cmd: Command,
    client: &mut AdminClient,
    out: &mut dyn Write,
    input: &mut dyn BufRead,
) -> Result<(), CliError> {
    match cmd {
        Command::Enroll(_) => Err(CliError::Input("enroll runs before config".into())),
        Command::Credentials(args) => run_credentials(client, args, out, input).await,
        Command::Holders(args) => run_holders(client, args, out, input).await,
        Command::System(args) => run_system(client, args, out, input).await,
    }
}

pub fn read_secret(input: &mut dyn BufRead) -> Result<Zeroizing<String>, CliError> {
    let mut line = Zeroizing::new(String::new());
    input.read_line(&mut line)?;
    if line.ends_with('\n') {
        line.pop();
    }
    if line.ends_with('\r') {
        line.pop();
    }
    if line.is_empty() {
        return Err(CliError::Input("empty value".into()));
    }
    Ok(line)
}

pub fn load_signer(key: &KeyConfig) -> Result<Box<dyn Signer>, CliError> {
    match key {
        KeyConfig::File { path } => match FileSigner::open(path, None) {
            Ok(signer) => Ok(Box::new(signer)),
            Err(FileSignerError::Passphrase) => {
                let pass = Zeroizing::new(rpassword::prompt_password("cred-mgr key passphrase: ")?);
                let signer = FileSigner::open(path, Some(pass.as_bytes()))
                    .map_err(|e| CliError::Key(e.to_string()))?;
                Ok(Box::new(signer))
            }
            Err(e) => Err(CliError::Key(e.to_string())),
        },
        KeyConfig::Piv => {
            let pin = Zeroizing::new(rpassword::prompt_password("YubiKey PIN: ")?);
            let backend = YubikeyBackend::open(&pin).map_err(|e| CliError::Key(e.to_string()))?;
            let signer = PivSigner::new(backend).map_err(|e| CliError::Key(e.to_string()))?;
            Ok(Box::new(signer))
        }
    }
}

struct NoEchoStdin {
    buf: Zeroizing<Vec<u8>>,
    pos: usize,
}

impl Read for NoEchoStdin {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let available = self.fill_buf()?;
        let n = available.len().min(out.len());
        out[..n].copy_from_slice(&available[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for NoEchoStdin {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        if self.pos >= self.buf.len() {
            let line = Zeroizing::new(rpassword::read_password()? + "\n");
            self.buf = Zeroizing::new(line.as_bytes().to_vec());
            self.pos = 0;
        }
        Ok(&self.buf[self.pos..])
    }

    fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.buf.len());
    }
}

pub async fn dispatch(cmd: Command, cfg: &CliConfig) -> Result<(), CliError> {
    let trust = cfg.ca_pem.as_deref().map(read_trust).transpose()?;
    let signer = load_signer(&cfg.key)?;
    let mut client =
        AdminClient::with_base_url(&cfg.admin_url, signer, cfg.principal.clone(), trust.as_deref())?;
    let mut out = std::io::stdout().lock();
    if std::io::stdin().is_terminal() {
        let mut input = NoEchoStdin {
            buf: Zeroizing::new(Vec::new()),
            pos: 0,
        };
        run_command(cmd, &mut client, &mut out, &mut input).await
    } else {
        let mut input = std::io::stdin().lock();
        run_command(cmd, &mut client, &mut out, &mut input).await
    }
}
