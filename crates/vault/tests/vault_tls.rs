use std::sync::Arc;
use std::time::Duration;

use cred_mgr_vault::tls::{TlsError, VaultCa, client_config, client_trust_pem, init_ca, server_config};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const CN: &str = "cred-mgr test CA";

async fn handshake(
    server: rustls::ServerConfig,
    client: rustls::ClientConfig,
    name: &str,
) -> Result<Vec<u8>, std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(Arc::new(server));
    tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        let mut buf = [0u8; 4];
        if tls.read_exact(&mut buf).await.is_ok() {
            let _ = tls.write_all(&buf).await;
            let _ = tls.flush().await;
        }
    });
    let server_name = ServerName::try_from(name.to_string())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let connector = TlsConnector::from(Arc::new(client));
    tokio::time::timeout(Duration::from_secs(2), async move {
        let tcp = TcpStream::connect(addr).await?;
        let mut tls = connector.connect(server_name, tcp).await?;
        tls.write_all(b"ping").await?;
        tls.flush().await?;
        let mut buf = vec![0u8; 4];
        tls.read_exact(&mut buf).await?;
        Ok(buf)
    })
    .await
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::TimedOut, e))?
}

fn sans(s: &str) -> Vec<String> {
    vec![s.to_string()]
}

#[tokio::test]
async fn trusted_ca_handshakes_on_ip_san() {
    let ca = init_ca(CN).unwrap();
    let server = server_config(&ca, &sans("127.0.0.1")).unwrap();
    let client = client_config(&client_trust_pem(&ca)).unwrap();
    let got = handshake(server, client, "127.0.0.1").await;
    assert_eq!(got.unwrap(), b"ping".to_vec());
}

#[tokio::test]
async fn other_ca_is_rejected() {
    let ca = init_ca(CN).unwrap();
    let other = init_ca("other CA").unwrap();
    let server = server_config(&ca, &sans("127.0.0.1")).unwrap();
    let client = client_config(&client_trust_pem(&other)).unwrap();
    assert!(handshake(server, client, "127.0.0.1").await.is_err());
}

#[tokio::test]
async fn wrong_server_name_is_rejected() {
    let ca = init_ca(CN).unwrap();
    let server = server_config(&ca, &sans("vault.local")).unwrap();
    let client = client_config(&client_trust_pem(&ca)).unwrap();
    assert!(handshake(server, client, "other.local").await.is_err());
}

#[tokio::test]
async fn matching_server_name_handshakes() {
    let ca = init_ca(CN).unwrap();
    let server = server_config(&ca, &sans("vault.local")).unwrap();
    let client = client_config(&client_trust_pem(&ca)).unwrap();
    let got = handshake(server, client, "vault.local").await;
    assert_eq!(got.unwrap(), b"ping".to_vec());
}

#[tokio::test]
async fn restored_ca_serves_to_original_trust() {
    let ca = init_ca(CN).unwrap();
    let (pem, key) = ca.to_parts();
    let restored = VaultCa::from_parts(CN, &pem, &key).unwrap();
    assert_eq!(restored.common_name(), CN);
    let server = server_config(&restored, &sans("127.0.0.1")).unwrap();
    let client = client_config(&client_trust_pem(&ca)).unwrap();
    let got = handshake(server, client, "127.0.0.1").await;
    assert_eq!(got.unwrap(), b"ping".to_vec());
}

#[tokio::test]
async fn debug_redacts_key() {
    let ca = init_ca(CN).unwrap();
    let (_, key) = ca.to_parts();
    let shown = format!("{:?}", ca);
    assert!(shown.contains("[REDACTED]"));
    assert!(!shown.contains(&format!("{:?}", key.as_slice())));
    assert!(!shown.contains("BEGIN"));
}

#[tokio::test]
async fn trust_pem_is_a_certificate() {
    let ca = init_ca(CN).unwrap();
    assert!(client_trust_pem(&ca).starts_with("-----BEGIN CERTIFICATE-----"));
}

#[tokio::test]
async fn empty_sans_is_rejected() {
    let ca = init_ca(CN).unwrap();
    assert!(matches!(server_config(&ca, &[]), Err(TlsError::NoSans)));
}

#[tokio::test]
async fn garbage_trust_pem_is_rejected() {
    assert!(matches!(client_config("not a pem"), Err(TlsError::Pem)));
}

#[tokio::test]
async fn mismatched_key_is_rejected() {
    let a = init_ca(CN).unwrap();
    let b = init_ca(CN).unwrap();
    let (pem_a, _) = a.to_parts();
    let (_, key_b) = b.to_parts();
    assert!(matches!(
        VaultCa::from_parts(CN, &pem_a, &key_b),
        Err(TlsError::KeyMismatch)
    ));
}

#[tokio::test]
async fn invalid_key_is_rejected() {
    let ca = init_ca(CN).unwrap();
    let (pem, _) = ca.to_parts();
    assert!(matches!(
        VaultCa::from_parts(CN, &pem, b"fixture-not-a-key"),
        Err(TlsError::Key)
    ));
}

#[tokio::test]
async fn garbage_cert_pem_is_rejected() {
    let ca = init_ca(CN).unwrap();
    let (_, key) = ca.to_parts();
    assert!(matches!(
        VaultCa::from_parts(CN, "garbage", &key),
        Err(TlsError::Pem)
    ));
}
