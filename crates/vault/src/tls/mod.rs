//! `tls`: private CA, server leaf certificates and pinned client config.
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, NameConstraints,
};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::ring::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("certificate generation failed: {0}")]
    Cert(String),
    #[error("invalid CA key")]
    Key,
    #[error("CA key does not match certificate")]
    KeyMismatch,
    #[error("invalid PEM certificate")]
    Pem,
    #[error("no subject alternative names")]
    NoSans,
    #[error("TLS configuration failed: {0}")]
    Rustls(#[from] rustls::Error),
    #[error(
        "TLS name {0} is outside the vault CA's name constraints: run `cred-mgr-vault reissue-ca` to add it"
    )]
    OutsideConstraints(String),
}

fn cert_err(e: rcgen::Error) -> TlsError {
    TlsError::Cert(e.to_string())
}

pub struct VaultCa {
    common_name: String,
    cert_pem: String,
    key_der: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for VaultCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "VaultCa {{ common_name: {:?}, key: [REDACTED] }}",
            self.common_name
        )
    }
}

fn ca_params(common_name: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params
}

pub fn name_constraints_for(names: &[String]) -> Result<NameConstraints, TlsError> {
    if names.is_empty() {
        return Err(TlsError::NoSans);
    }
    let mut permitted: Vec<GeneralSubtree> = Vec::new();
    let mut has_dns = false;
    let mut has_ip = false;
    for (i, name) in names.iter().enumerate() {
        if names[..i].contains(name) {
            continue;
        }
        match name.parse::<IpAddr>() {
            Ok(ip) => {
                has_ip = true;
                let prefix = if ip.is_ipv4() { 32 } else { 128 };
                permitted.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
                    ip, prefix,
                )));
            }
            Err(_) => {
                has_dns = true;
                permitted.push(GeneralSubtree::DnsName(name.clone()));
            }
        }
    }
    let mut excluded = Vec::new();
    if !has_dns {
        excluded.push(GeneralSubtree::DnsName(String::new()));
    }
    if !has_ip {
        excluded.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
            IpAddr::from([0u8; 4]),
            0,
        )));
        excluded.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
            IpAddr::from([0u8; 16]),
            0,
        )));
    }
    Ok(NameConstraints {
        permitted_subtrees: permitted,
        excluded_subtrees: excluded,
    })
}

fn self_signed_ca(
    common_name: &str,
    key_pair: &KeyPair,
    constraints: Option<NameConstraints>,
) -> Result<VaultCa, TlsError> {
    let mut params = ca_params(common_name);
    if let Some(constraints) = constraints {
        params.name_constraints = Some(constraints);
    }
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::hours(1);
    params.not_after = now + Duration::days(3650);
    let cert = params.self_signed(key_pair).map_err(cert_err)?;
    Ok(VaultCa {
        common_name: common_name.to_string(),
        cert_pem: cert.pem(),
        key_der: Zeroizing::new(key_pair.serialize_der()),
    })
}

pub fn init_ca(common_name: &str) -> Result<VaultCa, TlsError> {
    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(cert_err)?;
    self_signed_ca(common_name, &key_pair, None)
}

pub fn init_ca_for(common_name: &str, names: &[String]) -> Result<VaultCa, TlsError> {
    let constraints = name_constraints_for(names)?;
    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(cert_err)?;
    self_signed_ca(common_name, &key_pair, Some(constraints))
}

impl VaultCa {
    pub fn to_parts(&self) -> (String, Zeroizing<Vec<u8>>) {
        (self.cert_pem.clone(), Zeroizing::new(self.key_der.to_vec()))
    }

    pub fn reissue(&self, names: &[String]) -> Result<VaultCa, TlsError> {
        let constraints = name_constraints_for(names)?;
        let key_pair = KeyPair::try_from(self.key_der.as_slice()).map_err(|_| TlsError::Key)?;
        self_signed_ca(&self.common_name, &key_pair, Some(constraints))
    }

    pub fn common_name(&self) -> &str {
        &self.common_name
    }

    pub fn from_parts(common_name: &str, cert_pem: &str, key_der: &[u8]) -> Result<VaultCa, TlsError> {
        let key_pair = KeyPair::try_from(key_der).map_err(|_| TlsError::Key)?;
        let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|_| TlsError::Pem)?;
        let public = key_pair.public_key_raw();
        if public.is_empty() || !cert_der.windows(public.len()).any(|w| w == public) {
            return Err(TlsError::KeyMismatch);
        }
        Ok(VaultCa {
            common_name: common_name.to_string(),
            cert_pem: cert_pem.to_string(),
            key_der: Zeroizing::new(key_der.to_vec()),
        })
    }
}

fn issue_leaf(ca: &VaultCa, sans: &[String]) -> Result<(CertificateDer<'static>, KeyPair), TlsError> {
    let first = sans.first().ok_or(TlsError::NoSans)?;
    let ca_key = KeyPair::try_from(ca.key_der.as_slice()).map_err(|_| TlsError::Key)?;
    let issuer = Issuer::new(ca_params(&ca.common_name), ca_key);

    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(cert_err)?;
    let mut params = CertificateParams::new(sans.to_vec()).map_err(cert_err)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, first.as_str());
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::hours(1);
    params.not_after = now + Duration::days(365);
    let leaf = params.signed_by(&leaf_key, &issuer).map_err(cert_err)?;
    Ok((leaf.der().clone(), leaf_key))
}

pub fn server_config(ca: &VaultCa, sans: &[String]) -> Result<rustls::ServerConfig, TlsError> {
    let (leaf, leaf_key) = issue_leaf(ca, sans)?;
    let ca_der = CertificateDer::from_pem_slice(ca.cert_pem.as_bytes()).map_err(|_| TlsError::Pem)?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![leaf, ca_der], key)?;
    Ok(config)
}

pub fn check_names(ca: &VaultCa, names: &[String]) -> Result<(), TlsError> {
    let ca_der = CertificateDer::from_pem_slice(ca.cert_pem.as_bytes()).map_err(|_| TlsError::Pem)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_der).map_err(|_| TlsError::Pem)?;
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(default_provider()))
        .build()
        .map_err(|_| TlsError::Pem)?;
    for name in names {
        let outside = || TlsError::OutsideConstraints(name.clone());
        let server_name = ServerName::try_from(name.as_str()).map_err(|_| outside())?;
        let (leaf, _) = issue_leaf(ca, std::slice::from_ref(name))?;
        verifier
            .verify_server_cert(&leaf, &[], &server_name, &[], UnixTime::now())
            .map_err(|_| outside())?;
    }
    Ok(())
}

pub fn client_trust_pem(ca: &VaultCa) -> String {
    ca.cert_pem.clone()
}

pub fn client_config(trust_pem: &str) -> Result<rustls::ClientConfig, TlsError> {
    let mut roots = rustls::RootCertStore::empty();
    let mut count = 0usize;
    for cert in CertificateDer::pem_slice_iter(trust_pem.as_bytes()) {
        let cert = cert.map_err(|_| TlsError::Pem)?;
        roots.add(cert).map_err(|_| TlsError::Pem)?;
        count += 1;
    }
    if count == 0 {
        return Err(TlsError::Pem);
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}
