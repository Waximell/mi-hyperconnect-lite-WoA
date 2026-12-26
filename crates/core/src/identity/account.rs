//! Cross-platform Xiaomi Lyra identity, pure-Rust P-256 device certificates, and multi-account store.
use super::http::{account_post_stage, build_no_redirect_client, required};
use crate::{
    Result,
    common::{
        ensure_private_dir_sync, epoch_secs, load_secret, save_private, save_secret,
        write_private_file_sync,
    },
};
use anyhow::{Context, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use der::{
    Any, Decode, DecodePem, Encode, EncodePem, Tag, Tagged,
    asn1::{BitString, Utf8StringRef},
    oid::ObjectIdentifier,
    pem::LineEnding,
};
use ecdsa::signature::{Signer, Verifier};
use p256::{
    ecdsa::{DerSignature, SigningKey, VerifyingKey},
    elliptic_curve::Generate,
};
use pkcs8::{DecodePrivateKey, EncodePrivateKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, DecodePublicKey, EncodePublicKey, SubjectPublicKeyInfoOwned};
use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use x509_cert::{
    Certificate,
    attr::AttributeTypeAndValue,
    name::{Name, RdnSequence, RelativeDistinguishedName},
    request::{CertReq, CertReqInfo, Version as CsrVersion},
};

const OID_CN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const OID_ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

fn device_subject(uid: &str, device_id: &str, device_type: u32) -> String {
    let device = URL_SAFE_NO_PAD.encode(Sha256::digest(device_id.as_bytes()));
    let account = URL_SAFE_NO_PAD.encode(Sha256::digest(format!("{device}{uid}").as_bytes()));
    format!("lyra.{account}.{device}.{device_type}")
}

fn is_valid_install_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    (16..=128).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_graphic())
}

fn create_or_read_install_id(root: &Path, id_file: &Path) -> Result<String> {
    ensure_private_dir_sync(root).context("failed to prepare account root for install-id")?;
    let fresh = uuid::Uuid::new_v4().simple().to_string();
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(id_file)
    {
        Ok(mut file) => {
            use std::io::Write;
            file.write_all(fresh.as_bytes())
                .context("failed to write install-id")?;
            let _ = file.sync_all();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(id_file, std::fs::Permissions::from_mode(0o600));
            }
            Ok(fresh)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = std::fs::read_to_string(id_file)
                .context("failed to re-read existing install-id after race")?;
            ensure!(
                is_valid_install_id(&existing),
                "existing install-id is corrupt after concurrent creation"
            );
            Ok(existing.trim().to_owned())
        }
        Err(err) => Err(err).context("failed to create install-id"),
    }
}

/// Derive a stable per-`(install, uid, profile)` device ID so logging out and
/// signing back into the same Xiaomi account on the same PC does not register a
/// duplicate PC entry on the phone (#21), while keeping different accounts
/// unlinkable and deleting all credentials/keys on logout.
fn stable_device_id(
    root: &Path,
    prefix: &str,
    uid: &str,
    profile: DeviceProfile,
) -> Result<String> {
    let id_file = root.join("install-id");
    let install_id = match std::fs::read_to_string(&id_file) {
        Ok(s) if is_valid_install_id(&s) => s.trim().to_owned(),
        Ok(_) => {
            let ts = epoch_secs();
            let mut backup = root.join(format!("install-id.corrupt.{ts}"));
            let mut suffix = 1u32;
            while backup.exists() && suffix <= 100 {
                backup = root.join(format!("install-id.corrupt.{ts}.{suffix}"));
                suffix += 1;
            }
            if backup.exists() {
                backup = root.join(format!("install-id.corrupt.{ts}.{}", uuid::Uuid::new_v4()));
            }
            tracing::warn!(
                "corrupt install-id at {}; backing up to {} and regenerating",
                id_file.display(),
                backup.display()
            );
            std::fs::rename(&id_file, &backup).context("failed to back up corrupt install-id")?;
            create_or_read_install_id(root, &id_file)?
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            create_or_read_install_id(root, &id_file)?
        }
        Err(err) => {
            return Err(err).context("failed to read install-id");
        }
    };
    let mut hasher = Sha256::new();
    hasher.update(install_id.as_bytes());
    hasher.update(b":");
    hasher.update(uid.trim().as_bytes());
    hasher.update(b":");
    hasher.update(profile.slug().as_bytes());
    let digest = hex::encode(hasher.finalize());
    Ok(format!("{prefix}-{}", &digest[..32]))
}

fn validate_dates(cert: &Certificate) -> Result<()> {
    let now = SystemTime::now();
    let nb = cert
        .tbs_certificate()
        .validity()
        .not_before
        .to_system_time();
    let na = cert.tbs_certificate().validity().not_after.to_system_time();
    ensure!(
        now >= nb && now <= na,
        "account certificate is expired or not yet valid"
    );
    Ok(())
}

pub(crate) fn extract_common_name(cert: &Certificate) -> Result<String> {
    let mut found: Option<String> = None;
    for rdn in cert.tbs_certificate().subject().iter_rdn() {
        for atv in rdn.iter() {
            if atv.oid == OID_CN {
                ensure!(found.is_none(), "certificate has multiple CN attributes");
                let tag = atv.value.tag();
                let value = if matches!(
                    tag,
                    Tag::Utf8String | Tag::PrintableString | Tag::Ia5String | Tag::TeletexString
                ) {
                    std::str::from_utf8(atv.value.value())?.to_owned()
                } else {
                    String::from_utf8_lossy(atv.value.value()).into_owned()
                };
                found = Some(value);
            }
        }
    }
    found.context("certificate missing CN")
}

pub(crate) fn extract_verifying_key(cert: &Certificate) -> Result<VerifyingKey> {
    let spki_der = cert.tbs_certificate().subject_public_key_info().to_der()?;
    VerifyingKey::from_public_key_der(&spki_der)
        .map_err(|e| anyhow::anyhow!("invalid peer P-256 public key in cert: {e}"))
}

pub(crate) fn verify_cert_signature(cert: &Certificate, issuer_key: &VerifyingKey) -> Result<()> {
    let tbs_der = cert.tbs_certificate().to_der()?;
    let sig_bytes = cert
        .signature()
        .as_bytes()
        .context("certificate signature not byte-aligned")?;
    let sig = DerSignature::from_bytes(sig_bytes)
        .map_err(|e| anyhow::anyhow!("invalid DER ECDSA signature in cert: {e}"))?;
    issuer_key
        .verify(&tbs_der, &sig)
        .map_err(|e| anyhow::anyhow!("certificate signature verification failed: {e}"))?;
    Ok(())
}

pub(crate) fn build_csr_pem(cn: &str, signing_key: &SigningKey) -> Result<String> {
    // Xiaomi's native CN exceeds X.520's 64-character PrintableString limit, so use UTF8String.
    let cn_val = Any::from(Utf8StringRef::new(cn)?);
    let atv = AttributeTypeAndValue {
        oid: OID_CN,
        value: cn_val,
    };
    let rdn = RelativeDistinguishedName::try_from(vec![atv])?;
    let mut rdn_seq = RdnSequence::default();
    rdn_seq.push(rdn);
    let subject = Name::from_der(&rdn_seq.to_der()?)?;

    let verifying_key = signing_key.verifying_key();
    let spki_doc = verifying_key
        .to_public_key_der()
        .map_err(|e| anyhow::anyhow!("encode SPKI failed: {e}"))?;
    let spki = SubjectPublicKeyInfoOwned::from_der(spki_doc.as_bytes())?;

    let info = CertReqInfo {
        version: CsrVersion::V1,
        subject,
        public_key: spki,
        attributes: Default::default(),
    };
    let info_der = info.to_der()?;
    let sig: DerSignature = signing_key.sign(&info_der);
    let csr = CertReq {
        info,
        algorithm: AlgorithmIdentifierOwned {
            oid: OID_ECDSA_WITH_SHA256,
            parameters: None,
        },
        signature: BitString::from_bytes(&sig.to_bytes())?,
    };
    Ok(csr.to_pem(LineEnding::LF)?)
}

/// Supported local PC identity profiles (`PC(4)` and `OTHER_PC(21)` coexist equally).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceProfile {
    #[default]
    Pc,
    OtherPc,
}

impl DeviceProfile {
    pub fn device_type(self) -> u32 {
        match self {
            Self::Pc => Account::PC_DEVICE_TYPE,
            Self::OtherPc => Account::OTHER_PC_DEVICE_TYPE,
        }
    }

    pub fn from_device_type(device_type: u32) -> Option<Self> {
        match device_type {
            Account::PC_DEVICE_TYPE => Some(Self::Pc),
            Account::OTHER_PC_DEVICE_TYPE => Some(Self::OtherPc),
            _ => None,
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::Pc => "pc",
            Self::OtherPc => "other-pc",
        }
    }

    pub fn parse_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pc" | "4" => Some(Self::Pc),
            "other_pc" | "other-pc" | "21" => Some(Self::OtherPc),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Pc => "PC (4)",
            Self::OtherPc => "OTHER_PC (21)",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceRegion {
    #[default]
    Cn,
    Sg,
    De,
    Ru,
    I2,
    Us,
}

impl ServiceRegion {
    pub fn slug(self) -> &'static str {
        match self {
            Self::Cn => "cn",
            Self::Sg => "sg",
            Self::De => "de",
            Self::Ru => "ru",
            Self::I2 => "i2",
            Self::Us => "us",
        }
    }

    pub fn parse_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "cn" => Some(Self::Cn),
            "sg" | "global" => Some(Self::Sg),
            "de" | "eu" => Some(Self::De),
            "ru" => Some(Self::Ru),
            "i2" | "in" => Some(Self::I2),
            "us" => Some(Self::Us),
            _ => None,
        }
    }

    pub fn idm_origin(self) -> &'static str {
        match self {
            Self::Cn => "https://idm.api.io.mi.com",
            Self::Sg => "https://sg-idm.api.io.mi.com",
            Self::De => "https://de-idm.api.io.mi.com",
            Self::Ru => "https://ru-idm.api.io.mi.com",
            Self::I2 => "https://i2-idm.api.io.mi.com",
            Self::Us => "https://us-idm.api.io.mi.com",
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Credentials {
    pub sid: String,
    pub user_id: String,
    pub c_user_id: String,
    pub security: String,
    pub service_token: String,
    #[serde(default)]
    pub region: ServiceRegion,
}

impl Credentials {
    pub async fn load(directory: impl AsRef<Path>) -> Result<Self> {
        let bytes = load_secret(&directory.as_ref().join("credentials.json"))
            .await
            .context("read account credentials")?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn cookie(&self) -> String {
        format!(
            "serviceToken={}; cUserId={}",
            self.service_token, self.c_user_id
        )
    }
}

/// True when any cause in `err`'s chain is a [`std::io::Error`].
///
/// This separates a transient filesystem failure (antivirus lock, permission
/// or sharing violation, interrupted read) from corrupt key material: the
/// former must propagate so the caller can retry, the latter may be
/// quarantined and regenerated. DPAPI decryption failures are plain
/// `anyhow!` messages built in `common::dpapi::transform` and never wrap an
/// `io::Error`, so they are not mistaken for transient I/O here; the only
/// `io::Error` source in the load path is the `std::fs::read` inside
/// `read_secret_file_sync`.
fn error_chain_contains_io(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.downcast_ref::<std::io::Error>().is_some())
}

/// Loads the stored device private key, generating and saving a fresh one
/// when none exists or the stored material is undecryptable/unparseable
/// (the broken key and its cert3 are quarantined as `.broken.<epoch>`).
///
/// A transient I/O error while probing or reading an existing key is
/// returned untouched — never treated as "no key" and never quarantined —
/// because the key may be intact and rotating it would destroy the device
/// identity with no automatic recovery.
async fn load_or_regenerate_device_key(directory: &Path) -> Result<SigningKey> {
    let key_path = directory.join("device-key.pem");
    // `try_exists`, not `exists`: a probe that fails with a permission/I/O
    // error must surface instead of silently reading as "absent" and
    // overwriting a possibly intact key with a fresh one.
    let key_present = key_path
        .try_exists()
        .with_context(|| format!("probe existing device key {}", key_path.display()))?;
    let existing_key = if key_present {
        match load_secret(&key_path)
            .await
            .and_then(|bytes| {
                String::from_utf8(bytes).context("stored private key is not valid UTF-8")
            })
            .and_then(|pem| {
                SigningKey::from_pkcs8_pem(&pem)
                    .map_err(|e| anyhow::anyhow!("invalid stored private key: {e}"))
            }) {
            Ok(pkey) => Some(pkey),
            Err(err) if error_chain_contains_io(&err) => {
                return Err(err)
                    .with_context(|| format!("read existing device key {}", key_path.display()));
            }
            Err(err) => {
                tracing::warn!(
                    "existing device key {} could not be loaded ({err:#}); quarantining and regenerating",
                    key_path.display()
                );
                let suffix = epoch_secs();
                let _ = tokio::fs::rename(
                    &key_path,
                    directory.join(format!("device-key.pem.broken.{suffix}")),
                )
                .await;
                let cert3_path = directory.join("cert3.pem");
                if cert3_path.exists() {
                    let _ = tokio::fs::rename(
                        &cert3_path,
                        directory.join(format!("cert3.pem.broken.{suffix}")),
                    )
                    .await;
                }
                None
            }
        }
    } else {
        None
    };
    if let Some(pkey) = existing_key {
        return Ok(pkey);
    }
    let pkey = SigningKey::generate();
    let pem = pkey
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| anyhow::anyhow!("encode private key PEM failed: {e}"))?;
    save_secret(&key_path, pem.as_bytes()).await?;
    Ok(pkey)
}

#[derive(Clone)]
pub struct Account {
    pub directory: PathBuf,
    pub uid: String,
    pub device_id: String,
    pub device_type: u32,
    pub region: ServiceRegion,
    pub pkey: SigningKey,
    pub cert2: Certificate,
    pub cert3: Certificate,
}

impl Account {
    pub const PC_DEVICE_TYPE: u32 = 4;
    pub const OTHER_PC_DEVICE_TYPE: u32 = 21;

    pub fn profile(&self) -> DeviceProfile {
        DeviceProfile::from_device_type(self.device_type).unwrap_or(DeviceProfile::Pc)
    }

    pub fn account_key(&self) -> String {
        format!("{}-{}", self.uid, self.profile().slug())
    }

    pub async fn load_profile(
        directory: impl AsRef<Path>,
        expected: DeviceProfile,
    ) -> Result<Self> {
        let account = Self::load(directory).await?;
        ensure!(
            account.profile() == expected,
            "profile in directory is {}, expected {}",
            account.profile().label(),
            expected.label()
        );
        Ok(account)
    }

    pub async fn load(directory: impl AsRef<Path>) -> Result<Self> {
        let directory = directory.as_ref().to_path_buf();
        let credentials = Credentials::load(&directory).await?;
        ensure!(
            credentials.sid == "miconnect",
            "device certificate requires a miconnect account directory"
        );
        let device: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(directory.join("device.json")).await?)?;
        let device_id = required(&device, "device_id")?.to_string();
        let device_type = device["device_type"]
            .as_u64()
            .context("missing device_type")? as u32;
        ensure!(
            matches!(
                device_type,
                Self::PC_DEVICE_TYPE | Self::OTHER_PC_DEVICE_TYPE
            ),
            "local profile must be PC (4) or OTHER_PC (21)"
        );
        let key_pem = String::from_utf8(load_secret(&directory.join("device-key.pem")).await?)
            .context("device private key is not valid UTF-8")?;
        let pkey = SigningKey::from_pkcs8_pem(&key_pem)
            .map_err(|e| anyhow::anyhow!("failed to parse PKCS#8 device private key: {e}"))?;
        let cert2 = Certificate::from_pem(&tokio::fs::read(directory.join("cert2.pem")).await?)?;
        let cert3 = Certificate::from_pem(&tokio::fs::read(directory.join("cert3.pem")).await?)?;
        let account = Self {
            directory,
            uid: credentials.user_id,
            device_id,
            device_type,
            region: credentials.region,
            pkey,
            cert2,
            cert3,
        };
        account.validate()?;
        Ok(account)
    }

    pub fn short_id(&self) -> String {
        hex::encode_upper(Sha256::digest(self.device_id.as_bytes()))[..8].to_string()
    }

    pub fn full_id(&self) -> String {
        hex::encode_upper(Sha256::digest(self.device_id.as_bytes()))
    }

    pub fn account_id(&self) -> String {
        hex::encode_upper(Sha256::digest(self.uid.as_bytes()))
    }

    pub(crate) fn validate_peer_certificate(
        &self,
        cert: &Certificate,
        peer_type: u32,
        expected_short: Option<&str>,
    ) -> Result<String> {
        validate_dates(cert)?;
        let account_public = extract_verifying_key(&self.cert2)?;
        verify_cert_signature(cert, &account_public)
            .context("invalid peer certificate account signature")?;
        let cn = extract_common_name(cert)?;
        let parts: Vec<_> = cn.split('.').collect();
        ensure!(
            (parts.len() == 4 || parts.len() == 5)
                && parts[0] == "lyra"
                && parts[3].parse::<u32>()? == peer_type,
            "peer certificate device type mismatch"
        );
        ensure!(
            parts[1]
                == URL_SAFE_NO_PAD.encode(Sha256::digest(
                    format!("{}{}", parts[2], self.uid).as_bytes()
                )),
            "peer does not belong to the same Xiaomi account"
        );
        ensure!(
            parts.len() != 5 || parts[4].parse::<u32>()? & 1 == 0,
            "peer requested unsupported IoT certificate branch"
        );
        let short = hex::encode_upper(URL_SAFE_NO_PAD.decode(parts[2])?);
        ensure!(short.len() >= 8, "certificate device hash is too short");
        let short = short[..8].to_owned();
        if let Some(expected) = expected_short {
            ensure!(
                expected == short,
                "peer certificate does not match Physical identity"
            );
        }
        Ok(short)
    }

    fn peer_certificate_path(&self, peer_short: &str, peer_type: u32) -> Result<PathBuf> {
        ensure!(
            peer_short.len() == 8 && peer_short.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid cached phone certificate identity"
        );
        Ok(self
            .directory
            .join("peer-certificates")
            .join(format!("{peer_short}-{peer_type}.pem")))
    }

    pub(crate) fn cache_peer_certificate(
        &self,
        cert: &Certificate,
        peer_short: &str,
        peer_type: u32,
    ) -> Result<()> {
        let path = self.peer_certificate_path(peer_short, peer_type)?;
        let pem = cert.to_pem(LineEnding::LF)?;
        write_private_file_sync(&path, pem.as_bytes())
            .context("save verified phone certificate cache")
    }

    pub(crate) fn load_peer_public_key(
        &self,
        peer_short: &str,
        peer_type: u32,
    ) -> Result<Option<VerifyingKey>> {
        let path = self.peer_certificate_path(peer_short, peer_type)?;
        let pem = match std::fs::read(path) {
            Ok(pem) => pem,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("read phone certificate cache"),
        };
        let cert = Certificate::from_pem(&pem).context("parse phone certificate cache")?;
        self.validate_peer_certificate(&cert, peer_type, Some(peer_short))
            .context("cached phone certificate verification failed")?;
        Ok(Some(extract_verifying_key(&cert)?))
    }

    fn validate(&self) -> Result<()> {
        validate_dates(&self.cert2)?;
        validate_dates(&self.cert3)?;
        ensure!(
            self.cert3.tbs_certificate().issuer() == self.cert2.tbs_certificate().subject(),
            "device certificate issuer does not match account certificate subject"
        );
        let name = extract_common_name(&self.cert3)?;
        ensure!(
            name == device_subject(&self.uid, &self.device_id, self.device_type),
            "device certificate does not match local identity"
        );
        let cert_pub = extract_verifying_key(&self.cert3)?;
        ensure!(
            &cert_pub == self.pkey.verifying_key(),
            "device certificate does not match local private key"
        );
        let account_public = extract_verifying_key(&self.cert2)?;
        verify_cert_signature(&self.cert3, &account_public)
            .context("invalid device certificate account signature")?;
        Ok(())
    }

    pub async fn register_profile(
        directory: impl AsRef<Path>,
        profile: DeviceProfile,
    ) -> Result<Self> {
        let dir = directory.as_ref();
        let install_root = dir.parent().unwrap_or(dir);
        Self::register_profile_with_install_root(dir, install_root, profile).await
    }

    async fn register_profile_with_install_root(
        directory: impl AsRef<Path>,
        install_root: impl AsRef<Path>,
        profile: DeviceProfile,
    ) -> Result<Self> {
        let directory = directory.as_ref();
        let install_root = install_root.as_ref();
        let credentials = Credentials::load(directory).await?;
        ensure!(
            credentials.sid == "miconnect",
            "device registration requires miconnect credentials"
        );
        let device_path = directory.join("device.json");
        if device_path.exists() {
            let existing: serde_json::Value =
                serde_json::from_slice(&tokio::fs::read(&device_path).await?)?;
            let existing_type = existing["device_type"]
                .as_u64()
                .context("missing device_type")? as u32;
            ensure!(
                existing_type == profile.device_type(),
                "directory is already registered as device type {existing_type}"
            );
        }
        let client = build_no_redirect_client(Duration::from_secs(25))?;
        let cert2_resp = account_post_stage(
            &client,
            &credentials,
            "lv2Cert",
            "/appgateway/miot/miconnect_server/MiconnectService/common/lv2Cert",
            b"{}",
        )
        .await?;
        let cert2_pem = required(&cert2_resp, "cert")?;
        let parsed_cert2 = Certificate::from_pem(cert2_pem.as_bytes())
            .context("invalid lv2Cert PEM returned by Xiaomi server")?;
        validate_dates(&parsed_cert2)?;
        if !device_path.exists() {
            let prefix = if cfg!(windows) { "win" } else { "linux" };
            let device_id = stable_device_id(install_root, prefix, &credentials.user_id, profile)?;
            let value = serde_json::json!({
                "device_id": device_id,
                "device_type": profile.device_type(),
                "created_epoch": epoch_secs()
            });
            save_private(&device_path, &serde_json::to_vec_pretty(&value)?).await?;
        }
        let device: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&device_path).await?)?;
        let device_id = required(&device, "device_id")?;
        let device_type = device["device_type"]
            .as_u64()
            .context("missing device_type")? as u32;
        ensure!(
            matches!(
                device_type,
                Self::PC_DEVICE_TYPE | Self::OTHER_PC_DEVICE_TYPE
            ),
            "local profile must be PC (4) or OTHER_PC (21)"
        );
        let pkey = load_or_regenerate_device_key(directory).await?;
        let csr = build_csr_pem(
            &device_subject(&credentials.user_id, device_id, device_type),
            &pkey,
        )?;
        save_private(&directory.join("device.csr.pem"), csr.as_bytes()).await?;
        let payload = serde_json::json!({
            "did": URL_SAFE_NO_PAD.encode(Sha256::digest(device_id.as_bytes())),
            "deviceType": device_type,
            "csr": csr
        });
        let mut json = serde_json::to_vec(&payload)?;
        json.push(b'\n');
        let cert3_resp = account_post_stage(
            &client,
            &credentials,
            "getCert",
            "/appgateway/miot/miconnect_server/MiconnectService/common/lyra/getCert",
            &json,
        )
        .await?;
        let cert3_pem = required(&cert3_resp, "cert")?;
        let parsed_cert3 = Certificate::from_pem(cert3_pem.as_bytes())
            .context("invalid device cert PEM returned by Xiaomi server")?;
        // Validate cert2 + cert3 chain in memory before writing either PEM to disk.
        let candidate = Self {
            directory: directory.to_path_buf(),
            uid: credentials.user_id,
            device_id: device_id.to_owned(),
            device_type,
            region: credentials.region,
            pkey,
            cert2: parsed_cert2,
            cert3: parsed_cert3,
        };
        candidate.validate()?;
        save_private(&directory.join("cert2.pem"), cert2_pem.as_bytes()).await?;
        save_private(&directory.join("cert3.pem"), cert3_pem.as_bytes()).await?;
        Ok(candidate)
    }

    /// URL-safe base64 SHA-256 of `device_id`, matching the `did` sent to `getCert`
    /// and the `dm/lyra/*` cloud device management endpoints.
    pub fn lyra_did(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(self.device_id.as_bytes()))
    }

    async fn load_miconnect_credentials(&self) -> Result<Credentials> {
        let credentials = Credentials::load(&self.directory).await?;
        ensure!(
            credentials.sid == "miconnect",
            "cloud device API requires miconnect credentials"
        );
        Ok(credentials)
    }

    const DM_LYRA_BIZ_CODE: i32 = 1;

    /// Queries Xiaomi's `dm/lyra/pullDeviceInfo` cloud device list for the current account.
    pub async fn pull_cloud_devices(&self) -> Result<serde_json::Value> {
        self.pull_cloud_devices_with_biz_code(Self::DM_LYRA_BIZ_CODE, 0)
            .await
    }

    async fn pull_cloud_devices_with_biz_code(
        &self,
        biz_code: i32,
        pull_type: i32,
    ) -> Result<serde_json::Value> {
        let credentials = self.load_miconnect_credentials().await?;
        let client = build_no_redirect_client(Duration::from_secs(12))?;
        let payload = serde_json::json!({
            "bizCode": biz_code,
            "did": self.lyra_did(),
            "maxNum": 50,
            "pullType": pull_type,
        });
        let mut json = serde_json::to_vec(&payload)?;
        json.push(b'\n');
        account_post_stage(
            &client,
            &credentials,
            "pullDeviceInfo",
            "/appgateway/miot/miconnect_server/MiconnectService/dm/lyra/pullDeviceInfo",
            &json,
        )
        .await
    }

    /// Unbinds/removes this PC device from Xiaomi's cloud device table (`dm/lyra/deleteDevice`)
    /// so phones stop showing stale icons after logout.
    pub async fn delete_cloud_device(&self) -> Result<serde_json::Value> {
        let credentials = self.load_miconnect_credentials().await?;
        let client = build_no_redirect_client(Duration::from_secs(8))?;
        let payload = serde_json::json!({
            "bizCode": Self::DM_LYRA_BIZ_CODE,
            "deviceType": self.device_type,
            "did": self.lyra_did(),
            "originDid": self.device_id,
        });
        let mut json = serde_json::to_vec(&payload)?;
        json.push(b'\n');
        account_post_stage(
            &client,
            &credentials,
            "deleteDevice",
            "/appgateway/miot/miconnect_server/MiconnectService/dm/lyra/deleteDevice",
            &json,
        )
        .await
    }

    /// Encodes the `ext.net_service` protobuf payload matching Xiaomi `dmsdk` /
    /// `TrustedDeviceInfoFrame` wire fields so `dm/lyra/updateDevice` updates the
    /// custom display name shown in HyperOS phone share sheets (`3号方案`).
    pub fn build_cloud_device_info_json(&self, device_name: &str) -> Result<String> {
        encode_cloud_device_info_json(
            &self.device_id,
            self.device_type,
            self.region,
            &self.full_id(),
            &self.short_id(),
            device_name,
        )
    }

    /// Uploads the custom PC device name to Xiaomi's cloud `dm/lyra/updateDevice`
    /// endpoint with `pushPolicy = 1` so phones refresh the share-sheet label.
    pub async fn sync_cloud_device_name(&self, device_name: &str) -> Result<serde_json::Value> {
        let device_info_json = self.build_cloud_device_info_json(device_name)?;
        self.update_cloud_device(&device_info_json, 1).await
    }

    /// Uploads updated cloud device metadata (`dm/lyra/updateDevice`) for this PC.
    pub async fn update_cloud_device(
        &self,
        device_info_json: &str,
        push_policy: i32,
    ) -> Result<serde_json::Value> {
        let credentials = self.load_miconnect_credentials().await?;
        let client = build_no_redirect_client(Duration::from_secs(10))?;
        let did = self.lyra_did();
        let payload = serde_json::json!({
            "bizCode": Self::DM_LYRA_BIZ_CODE,
            "deviceType": self.device_type,
            "did": did,
            "originDid": self.device_id,
            "deviceInfo": device_info_json,
            "pushPolicy": push_policy,
            "msgPushType": 0,
            "uniDid": did,
        });
        let mut json = serde_json::to_vec(&payload)?;
        json.push(b'\n');
        account_post_stage(
            &client,
            &credentials,
            "updateDevice",
            "/appgateway/miot/miconnect_server/MiconnectService/dm/lyra/updateDevice",
            &json,
        )
        .await
    }
}

fn encode_cloud_device_info_json(
    device_id: &str,
    device_type: u32,
    region: ServiceRegion,
    full_id: &str,
    short_id: &str,
    device_name: &str,
) -> Result<String> {
    let name = device_name.trim();
    let effective_name = if name.is_empty() { "Windows PC" } else { name };
    let mut pb = Vec::with_capacity(256);
    fn push_varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let mut byte = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if v == 0 {
                break;
            }
        }
    }
    fn push_varint_field(out: &mut Vec<u8>, field: u32, val: u64) {
        push_varint(out, u64::from(field) << 3);
        push_varint(out, val);
    }
    fn push_str_field(out: &mut Vec<u8>, field: u32, s: &str) {
        push_varint(out, ((field as u64) << 3) | 2);
        push_varint(out, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }

    let region_code = match region {
        ServiceRegion::Cn => "cn",
        ServiceRegion::Sg => "sg",
        ServiceRegion::De => "de",
        ServiceRegion::Ru => "ru",
        ServiceRegion::I2 => "in",
        ServiceRegion::Us => "us",
    };
    let os_code: u64 = if cfg!(windows) { 3 } else { 4 };
    let os_version = if cfg!(windows) { "Windows" } else { "Linux" };

    push_str_field(&mut pb, 1, effective_name); // name
    push_varint_field(&mut pb, 2, u64::from(device_type)); // device_type
    push_str_field(&mut pb, 3, full_id); // full_id
    if let Some(bt_mac) = crate::transport::ble::local_bluetooth_mac() {
        push_str_field(&mut pb, 5, &bt_mac); // bt_mac (used by HyperOS share sheet & BLE GATT)
    }
    push_varint_field(&mut pb, 10, os_code); // os (3 = Windows)
    push_str_field(&mut pb, 11, effective_name); // model_name
    push_str_field(&mut pb, 12, "6.0.510.10.1120194"); // lyra_version
    push_varint_field(&mut pb, 16, 1);
    push_varint_field(&mut pb, 18, 0x3FFF); // supported_medium
    push_str_field(&mut pb, 19, region_code); // build_region
    push_str_field(&mut pb, 20, effective_name); // market_name
    push_str_field(&mut pb, 23, short_id); // short_id
    push_str_field(&mut pb, 32, device_id); // uni_did
    push_str_field(&mut pb, 34, os_version); // os_version
    push_str_field(&mut pb, 37, effective_name); // real_device_name / custom_device_name

    let did = URL_SAFE_NO_PAD.encode(Sha256::digest(device_id.as_bytes()));
    let net_service_b64 = base64::engine::general_purpose::STANDARD.encode(&pb);
    let payload = serde_json::json!({
        "did": did,
        "ext": {
            "net_service": net_service_b64,
        },
        "type": device_type,
    });
    let mut s = serde_json::to_string(&payload)?;
    s.push('\n');
    Ok(s)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRecord {
    pub id: String,
    pub user_id: String,
    pub profile: DeviceProfile,
    #[serde(default)]
    pub region: ServiceRegion,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub avatar_path: Option<PathBuf>,
}

impl AccountRecord {
    pub fn display_name(&self) -> String {
        if self.label.trim().is_empty() {
            format!("UID {}", self.user_id)
        } else {
            self.label.clone()
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct AccountIndex {
    active_id: Option<String>,
    accounts: Vec<AccountRecord>,
}

#[derive(Clone, Debug)]
pub struct AccountStore {
    root: PathBuf,
}

impl AccountStore {
    pub fn default_store() -> Self {
        Self::new(crate::paths::accounts_dir())
    }

    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn account_dir(&self, id: &str) -> Result<PathBuf> {
        validate_account_id(id)?;
        Ok(self.root.join(id))
    }

    fn index_path(&self) -> PathBuf {
        self.root.join("index.json")
    }

    fn load_index(&self) -> Result<AccountIndex> {
        crate::common::verify_private_dir_if_exists(&self.root)?;
        let path = self.index_path();
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(AccountIndex::default());
            }
            Err(err) => return Err(err).context("failed to read multi-account index"),
        };
        serde_json::from_slice(&bytes).context("failed to parse multi-account index.json")
    }

    fn save_index(&self, index: &AccountIndex) -> Result<()> {
        let json = serde_json::to_vec_pretty(index)?;
        write_private_file_sync(&self.index_path(), &json)
            .context("failed to save multi-account index")
    }

    pub fn list(&self) -> Result<Vec<AccountRecord>> {
        Ok(self.load_index()?.accounts)
    }

    pub fn active_id(&self) -> Result<Option<String>> {
        let index = self.load_index()?;
        // No fallback to `accounts.first()`: an explicit `None` means the
        // user logged out, and silently reviving a remaining historical
        // account would undo that (B-1). A stale id pointing at a removed
        // record likewise resolves to `None`, not to some other account.
        Ok(index
            .active_id
            .filter(|id| index.accounts.iter().any(|rec| &rec.id == id)))
    }

    pub fn get(&self, id: &str) -> Result<Option<AccountRecord>> {
        Ok(self.load_index()?.accounts.into_iter().find(|r| r.id == id))
    }

    pub fn active_record(&self) -> Result<Option<AccountRecord>> {
        let Some(id) = self.active_id()? else {
            return Ok(None);
        };
        self.get(&id)
    }

    pub fn set_active(&self, id: &str) -> Result<AccountRecord> {
        let mut index = self.load_index()?;
        let record = index
            .accounts
            .iter()
            .find(|r| r.id == id)
            .cloned()
            .with_context(|| format!("account record not found: {id}"))?;
        index.active_id = Some(record.id.clone());
        self.save_index(&index)?;
        Ok(record)
    }

    pub fn update_profile(
        &self,
        id: &str,
        label: String,
        avatar_path: Option<PathBuf>,
    ) -> Result<()> {
        let mut index = self.load_index()?;
        if let Some(rec) = index.accounts.iter_mut().find(|r| r.id == id) {
            if !label.trim().is_empty() {
                rec.label = label.trim().to_owned();
            }
            if avatar_path.is_some() {
                rec.avatar_path = avatar_path;
            }
            self.save_index(&index)?;
        }
        Ok(())
    }

    pub fn new_staging_dir(&self) -> Result<PathBuf> {
        let dir = self
            .root
            .join(".staging")
            .join(uuid::Uuid::new_v4().simple().to_string());
        ensure_private_dir_sync(&dir)?;
        Ok(dir)
    }

    pub fn new_staging_guard(&self) -> Result<StagingDirGuard> {
        self.new_staging_dir().map(StagingDirGuard::new)
    }

    pub async fn commit_credentials(
        &self,
        staging_dir: &Path,
        credentials: &Credentials,
        profile: DeviceProfile,
    ) -> Result<AccountRecord> {
        self.commit_credentials_if(staging_dir, credentials, profile, || true)
            .await?
            .context("credential commit unexpectedly cancelled")
    }

    pub async fn commit_credentials_if<F>(
        &self,
        staging_dir: &Path,
        credentials: &Credentials,
        profile: DeviceProfile,
        allow_commit: F,
    ) -> Result<Option<AccountRecord>>
    where
        F: Fn() -> bool,
    {
        if !allow_commit() {
            let _ = tokio::fs::remove_dir_all(staging_dir).await;
            return Ok(None);
        }
        ensure!(
            !credentials.user_id.trim().is_empty(),
            "account credentials missing user_id"
        );
        let id = format!("{}-{}", credentials.user_id.trim(), profile.slug());
        let target_dir = self.account_dir(&id)?;
        ensure_private_dir_sync(&target_dir)?;
        save_secret(
            &target_dir.join("credentials.json"),
            &serde_json::to_vec_pretty(credentials)?,
        )
        .await?;
        let _ = tokio::fs::remove_dir_all(staging_dir).await;
        if !allow_commit() {
            return Ok(None);
        }

        let mut index = self.load_index()?;
        let record = AccountRecord {
            id: id.clone(),
            user_id: credentials.user_id.trim().to_owned(),
            profile,
            region: credentials.region,
            label: String::new(),
            avatar_path: None,
        };
        if let Some(existing) = index.accounts.iter_mut().find(|r| r.id == id) {
            existing.user_id = record.user_id.clone();
            existing.profile = profile;
            existing.region = credentials.region;
        } else {
            index.accounts.push(record.clone());
        }
        index.active_id = Some(id);
        self.save_index(&index)?;
        Ok(Some(record))
    }

    pub async fn complete_login(
        &self,
        staging_dir: &Path,
        credentials: &Credentials,
        profile: DeviceProfile,
    ) -> Result<(AccountRecord, Account)> {
        self.complete_login_if(staging_dir, credentials, profile, || true)
            .await?
            .context("login completion unexpectedly cancelled")
    }

    pub async fn complete_login_if<F>(
        &self,
        staging_dir: &Path,
        credentials: &Credentials,
        profile: DeviceProfile,
        allow_commit: F,
    ) -> Result<Option<(AccountRecord, Account)>>
    where
        F: Fn() -> bool,
    {
        if !allow_commit() {
            let _ = tokio::fs::remove_dir_all(staging_dir).await;
            return Ok(None);
        }
        ensure!(
            !credentials.user_id.trim().is_empty(),
            "account credentials missing user_id"
        );
        let id = format!("{}-{}", credentials.user_id.trim(), profile.slug());
        let target_dir = self.account_dir(&id)?;
        // Stage credentials and complete online device registration inside
        // `staging_dir` first (reading `install-id` from `self.root`), so an
        // existing account in `target_dir` is never overwritten on network
        // failure or cancellation.
        ensure_private_dir_sync(staging_dir)?;
        save_secret(
            &staging_dir.join("credentials.json"),
            &serde_json::to_vec_pretty(credentials)?,
        )
        .await?;
        let mut account =
            match Account::register_profile_with_install_root(staging_dir, &self.root, profile)
                .await
            {
                Ok(account) => account,
                Err(err) => {
                    let _ = tokio::fs::remove_dir_all(staging_dir).await;
                    return Err(err);
                }
            };
        // Re-check epoch after network registration before touching `target_dir` or `index.json`.
        if !allow_commit() {
            let _ = tokio::fs::remove_dir_all(staging_dir).await;
            return Ok(None);
        }
        // Atomically swap `staging_dir` into `target_dir` and keep `backup_dir`
        // until `index.json` is committed, rolling back on any failure (M-19).
        let backup_dir = if target_dir.exists() {
            let backup = self
                .root
                .join(format!(".{id}.bak.{}", uuid::Uuid::new_v4().simple()));
            std::fs::rename(&target_dir, &backup)
                .context("failed to back up existing account directory")?;
            if let Err(err) = std::fs::rename(staging_dir, &target_dir) {
                let _ = std::fs::rename(&backup, &target_dir);
                let _ = tokio::fs::remove_dir_all(staging_dir).await;
                return Err(err).context("failed to commit staged account directory");
            }
            Some(backup)
        } else {
            std::fs::rename(staging_dir, &target_dir)
                .context("failed to commit staged account directory")?;
            None
        };
        let rollback_swap = |backup: &Option<PathBuf>| {
            if let Err(err) = std::fs::remove_dir_all(&target_dir)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(
                    "failed to remove partial account directory {} during rollback: {err}",
                    target_dir.display()
                );
            }
            if let Some(bak) = backup
                && let Err(err) = std::fs::rename(bak, &target_dir)
            {
                tracing::error!(
                    "failed to restore backup account directory {} -> {}: {err}",
                    bak.display(),
                    target_dir.display()
                );
            }
        };
        // Update in-memory directory after renaming `staging_dir` -> `target_dir`
        // so peer certificate caching writes to the permanent account directory (K3-N1).
        commit_account_directory(&mut account, &target_dir);
        let mut index = match self.load_index() {
            Ok(idx) => idx,
            Err(err) => {
                rollback_swap(&backup_dir);
                return Err(err);
            }
        };
        let record = AccountRecord {
            id: id.clone(),
            user_id: credentials.user_id.trim().to_owned(),
            profile,
            region: credentials.region,
            label: String::new(),
            avatar_path: None,
        };
        if let Some(existing) = index.accounts.iter_mut().find(|r| r.id == id) {
            existing.user_id = record.user_id.clone();
            existing.profile = profile;
            existing.region = credentials.region;
        } else {
            index.accounts.push(record.clone());
        }
        index.active_id = Some(id);
        if let Err(err) = self.save_index(&index) {
            rollback_swap(&backup_dir);
            return Err(err);
        }
        if let Some(backup) = backup_dir {
            let _ = std::fs::remove_dir_all(&backup);
        }
        Ok(Some((record, account)))
    }

    /// Like `complete_login_if`, but holds `commit_lock` across the final
    /// `allow_commit` check, directory swap, `index.json` commit, and
    /// `on_committed` handoff so cancellation/refresh/logout can never race
    /// with disk commitment or trigger destructive post-hoc `remove(id)` (H-02, R-01).
    pub async fn complete_login_guarded<S, F, C>(
        &self,
        staging_dir: &Path,
        credentials: &Credentials,
        profile: DeviceProfile,
        commit_lock: &std::sync::Mutex<S>,
        allow_commit: F,
        on_committed: C,
    ) -> Result<Option<(AccountRecord, Account)>>
    where
        F: FnOnce(&S) -> bool,
        C: FnOnce(&mut S, &AccountRecord, &Account),
    {
        ensure!(
            !credentials.user_id.trim().is_empty(),
            "account credentials missing user_id"
        );
        let id = format!("{}-{}", credentials.user_id.trim(), profile.slug());
        let target_dir = self.account_dir(&id)?;
        ensure_private_dir_sync(staging_dir)?;
        save_secret(
            &staging_dir.join("credentials.json"),
            &serde_json::to_vec_pretty(credentials)?,
        )
        .await?;
        let mut account =
            match Account::register_profile_with_install_root(staging_dir, &self.root, profile)
                .await
            {
                Ok(account) => account,
                Err(err) => {
                    let _ = tokio::fs::remove_dir_all(staging_dir).await;
                    return Err(err);
                }
            };
        let commit_res: Result<Option<(AccountRecord, Account, Option<PathBuf>)>> = {
            let mut guard = commit_lock.lock().unwrap_or_else(|e| e.into_inner());
            if !allow_commit(&guard) {
                Ok(None)
            } else {
                let backup_dir = if target_dir.exists() {
                    let backup = self
                        .root
                        .join(format!(".{id}.bak.{}", uuid::Uuid::new_v4().simple()));
                    std::fs::rename(&target_dir, &backup)
                        .context("failed to back up existing account directory")?;
                    if let Err(err) = std::fs::rename(staging_dir, &target_dir) {
                        let _ = std::fs::rename(&backup, &target_dir);
                        Err(err).context("failed to commit staged account directory")
                    } else {
                        Ok(Some(backup))
                    }
                } else {
                    std::fs::rename(staging_dir, &target_dir)
                        .context("failed to commit staged account directory")
                        .map(|()| None)
                };
                match backup_dir {
                    Err(err) => Err(err),
                    Ok(backup_dir) => {
                        let rollback_swap = |backup: &Option<PathBuf>| {
                            if let Err(err) = std::fs::remove_dir_all(&target_dir)
                                && err.kind() != std::io::ErrorKind::NotFound
                            {
                                tracing::warn!(
                                    "failed to remove partial account directory {} during rollback: {err}",
                                    target_dir.display()
                                );
                            }
                            if let Some(bak) = backup
                                && let Err(err) = std::fs::rename(bak, &target_dir)
                            {
                                tracing::error!(
                                    "failed to restore backup account directory {} -> {}: {err}",
                                    bak.display(),
                                    target_dir.display()
                                );
                            }
                        };
                        commit_account_directory(&mut account, &target_dir);
                        match self.load_index() {
                            Err(err) => {
                                rollback_swap(&backup_dir);
                                Err(err)
                            }
                            Ok(mut index) => {
                                let record = AccountRecord {
                                    id: id.clone(),
                                    user_id: credentials.user_id.trim().to_owned(),
                                    profile,
                                    region: credentials.region,
                                    label: String::new(),
                                    avatar_path: None,
                                };
                                if let Some(existing) =
                                    index.accounts.iter_mut().find(|r| r.id == id)
                                {
                                    existing.user_id = record.user_id.clone();
                                    existing.profile = profile;
                                    existing.region = credentials.region;
                                } else {
                                    index.accounts.push(record.clone());
                                }
                                index.active_id = Some(id);
                                if let Err(err) = self.save_index(&index) {
                                    rollback_swap(&backup_dir);
                                    Err(err)
                                } else {
                                    on_committed(&mut guard, &record, &account);
                                    Ok(Some((record, account, backup_dir)))
                                }
                            }
                        }
                    }
                }
            }
        };
        match commit_res {
            Ok(Some((record, account, backup_dir))) => {
                if let Some(backup) = backup_dir {
                    let _ = std::fs::remove_dir_all(&backup);
                }
                Ok(Some((record, account)))
            }
            Ok(None) => {
                let _ = tokio::fs::remove_dir_all(staging_dir).await;
                Ok(None)
            }
            Err(err) => {
                let _ = tokio::fs::remove_dir_all(staging_dir).await;
                Err(err)
            }
        }
    }

    pub async fn load_active(&self) -> Result<Option<(AccountRecord, Account)>> {
        let Some(record) = self.active_record()? else {
            return Ok(None);
        };
        let dir = self.account_dir(&record.id)?;
        let account = Account::load_profile(&dir, record.profile).await?;
        Ok(Some((record, account)))
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        let dir = self.account_dir(id)?;
        let mut index = self.load_index()?;
        let before = index.accounts.len();
        ensure!(
            index.accounts.iter().any(|r| r.id == id),
            "account record not found: {id}"
        );
        // Remove credential directory BEFORE updating `index.json` so a failed
        // directory deletion leaves the record retryable (M-20).
        if dir.exists() {
            std::fs::remove_dir_all(&dir).context("failed to remove account directory")?;
        }
        index.accounts.retain(|r| r.id != id);
        ensure!(
            index.accounts.len() < before,
            "account record not found: {id}"
        );
        if index.active_id.as_deref() == Some(id) {
            // Logging out must not silently switch to another stored
            // account; stay logged out until the user signs in again.
            // Only this account's directory is removed above — the shared
            // `install-id` (stable device ID, #21) is left untouched.
            index.active_id = None;
        }
        self.save_index(&index)?;
        Ok(())
    }
}

fn commit_account_directory(account: &mut Account, target_dir: &Path) {
    account.directory = target_dir.to_path_buf();
}

/// RAII guard removing a temporary login staging directory on drop unless disarmed.
pub struct StagingDirGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingDirGuard {
    pub fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(target_os = "windows"))]
    {
        meta.file_type().is_symlink()
    }
}

fn cleanup_stale_staging_dirs_in(staging_root: &Path, min_age: Duration) -> usize {
    let Ok(root_meta) = std::fs::symlink_metadata(staging_root) else {
        return 0;
    };
    if is_symlink_or_reparse(&root_meta) || !root_meta.is_dir() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(staging_root) else {
        return 0;
    };
    let now = std::time::SystemTime::now();
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if uuid::Uuid::parse_str(name_str).is_err() {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            continue;
        }
        // Protect in-flight QR login staging directories (and future mtimes on
        // clock rollback) from concurrent startup cleanup (M-23).
        if !min_age.is_zero() {
            let Ok(modified) = meta.modified() else {
                continue;
            };
            if !now.duration_since(modified).is_ok_and(|age| age >= min_age) {
                continue;
            }
        }
        if std::fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Recover any `.<id>.bak.<uuid>` backup left behind by a crash during
/// `complete_login_if`'s directory swap, or clean stale backups once `<id>`
/// exists and the backup is older than `min_age` (M-19).
fn recover_interrupted_swaps_in(accounts_root: &Path, min_age: Duration) -> usize {
    let Ok(root_meta) = std::fs::symlink_metadata(accounts_root) else {
        return 0;
    };
    if is_symlink_or_reparse(&root_meta) || !root_meta.is_dir() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(accounts_root) else {
        return 0;
    };
    let now = std::time::SystemTime::now();
    let mut handled = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(rest) = name_str.strip_prefix('.') else {
            continue;
        };
        let Some((id, suffix)) = rest.split_once(".bak.") else {
            continue;
        };
        if validate_account_id(id).is_err() || uuid::Uuid::parse_str(suffix).is_err() {
            continue;
        }
        let bak_path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&bak_path) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            continue;
        }
        let target_dir = accounts_root.join(id);
        if !target_dir.exists() {
            if let Err(err) = std::fs::rename(&bak_path, &target_dir) {
                tracing::warn!(
                    "failed to recover interrupted account swap {} -> {}: {err}",
                    bak_path.display(),
                    target_dir.display()
                );
            } else {
                tracing::info!(
                    "recovered interrupted account swap {} -> {}",
                    bak_path.display(),
                    target_dir.display()
                );
                handled += 1;
            }
        } else if let Ok(modified) = meta.modified()
            && now.duration_since(modified).is_ok_and(|age| age >= min_age)
            && std::fs::remove_dir_all(&bak_path).is_ok()
        {
            handled += 1;
        }
    }
    handled
}

/// Recover any interrupted `.<id>.bak.<uuid>` account swaps immediately
/// (called synchronously before `AccountStore::load_active()` at startup, M-19).
pub fn recover_interrupted_swaps() -> usize {
    let root = crate::paths::accounts_dir();
    recover_interrupted_swaps_in(&root, Duration::from_secs(3600))
}

/// Removes orphaned login staging directories under `<accounts_dir>/.staging`
/// and recovers any interrupted `.<id>.bak.<uuid>` account swaps (M-19, M-23).
pub fn cleanup_stale_staging_dirs() -> usize {
    let root = crate::paths::accounts_dir();
    let min_age = Duration::from_secs(3600);
    let recovered = recover_interrupted_swaps_in(&root, min_age);
    recovered + cleanup_stale_staging_dirs_in(&root.join(".staging"), min_age)
}

fn validate_account_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id != "."
            && id != ".."
            && !id.starts_with('.')
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
        "invalid account id: {id}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csr_allows_long_utf8_cn() {
        let key = SigningKey::generate();
        let cn = device_subject("1234567890", "win-0123456789abcdef", 4);
        assert!(cn.len() > 64);
        let pem = build_csr_pem(&cn, &key).expect("CSR generation must succeed");
        assert!(pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
    }

    #[test]
    fn device_profile_and_region_roundtrip() {
        assert_eq!(ServiceRegion::default(), ServiceRegion::Cn);
        assert_eq!(ServiceRegion::parse_slug("eu"), Some(ServiceRegion::De));
        assert_eq!(DeviceProfile::Pc.device_type(), 4);
        assert_eq!(DeviceProfile::OtherPc.device_type(), 21);
    }

    #[test]
    fn staging_dir_guard_cleans_up_unless_disarmed_and_sweeps_orphans() {
        let root = std::env::temp_dir().join(format!("mhc-staging-{}", uuid::Uuid::new_v4()));
        let store = AccountStore::new(&root);

        let dropped_path = {
            let guard = store.new_staging_guard().unwrap();
            let p = guard.path().to_path_buf();
            std::fs::write(p.join("credentials.json"), b"temp").unwrap();
            assert!(p.exists());
            p
        };
        assert!(!dropped_path.exists());

        let kept_path = {
            let mut guard = store.new_staging_guard().unwrap();
            let p = guard.path().to_path_buf();
            std::fs::write(p.join("qr.png"), b"png").unwrap();
            guard.disarm();
            p
        };
        assert!(kept_path.exists());
        assert_eq!(
            cleanup_stale_staging_dirs_in(&root.join(".staging"), Duration::ZERO),
            1
        );
        assert!(!kept_path.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    fn broken_entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".broken."))
            .collect();
        names.sort();
        names
    }

    #[test]
    fn io_error_classification_distinguishes_dpapi_and_parse_failures() {
        let io_err = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "locked by another process",
        ))
        .context("read existing device key");
        assert!(error_chain_contains_io(&io_err));

        // DPAPI failures are plain anyhow messages (see
        // `common::dpapi::transform`); they must stay on the
        // quarantine-and-regenerate path, not the transient-I/O path.
        let dpapi_err = anyhow::anyhow!("DPAPI decryption failed (win32 error 0x80090005)");
        assert!(!error_chain_contains_io(&dpapi_err));

        let utf8_err = String::from_utf8(vec![0xff, 0xfe])
            .context("stored private key is not valid UTF-8")
            .unwrap_err();
        assert!(!error_chain_contains_io(&utf8_err));
    }

    #[tokio::test]
    async fn corrupt_device_key_is_quarantined_and_regenerated() {
        let dir = std::env::temp_dir().join(format!("mhc-broken-key-{}", uuid::Uuid::new_v4()));
        // Private dir (0700 on Unix): a plain create_dir_all under a loose
        // umask is group/world-writable and save_secret refuses to use it.
        ensure_private_dir_sync(&dir).unwrap();
        std::fs::write(dir.join("device-key.pem"), b"\xff\xfenot a pem").unwrap();
        std::fs::write(dir.join("cert3.pem"), b"stale cert").unwrap();

        let pkey = load_or_regenerate_device_key(&dir).await.unwrap();

        let broken = broken_entries(&dir);
        assert_eq!(broken.len(), 2, "key and cert3 quarantined: {broken:?}");
        assert!(
            broken
                .iter()
                .any(|name| name.starts_with("device-key.pem.broken."))
        );
        assert!(
            broken
                .iter()
                .any(|name| name.starts_with("cert3.pem.broken."))
        );

        // The regenerated key is on disk, loadable, and stable across loads.
        let pem =
            String::from_utf8(load_secret(&dir.join("device-key.pem")).await.unwrap()).unwrap();
        let stored = SigningKey::from_pkcs8_pem(&pem).unwrap();
        assert!(stored.verifying_key() == pkey.verifying_key());
        let reloaded = load_or_regenerate_device_key(&dir).await.unwrap();
        assert!(reloaded.verifying_key() == pkey.verifying_key());
        assert_eq!(broken_entries(&dir).len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn io_error_loading_device_key_propagates_without_quarantine_or_overwrite() {
        let dir = std::env::temp_dir().join(format!("mhc-io-key-{}", uuid::Uuid::new_v4()));
        // A directory where the key file should be makes the read fail with
        // a real io::Error (EISDIR on Linux, PermissionDenied on Windows),
        // standing in for a transient lock/permission failure.
        ensure_private_dir_sync(&dir).unwrap();
        let key_path = dir.join("device-key.pem");
        std::fs::create_dir(&key_path).unwrap();
        std::fs::write(key_path.join("marker"), b"untouched").unwrap();
        std::fs::write(dir.join("cert3.pem"), b"existing cert").unwrap();

        let err = load_or_regenerate_device_key(&dir)
            .await
            .expect_err("I/O failure must propagate instead of regenerating");
        assert!(error_chain_contains_io(&err), "unexpected error: {err:#}");

        assert!(key_path.is_dir(), "original path must not be renamed away");
        assert_eq!(
            std::fs::read(key_path.join("marker")).unwrap(),
            b"untouched"
        );
        assert_eq!(
            std::fs::read(dir.join("cert3.pem")).unwrap(),
            b"existing cert"
        );
        assert!(broken_entries(&dir).is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stable_device_id_reuses_same_id_per_account_and_separates_accounts() {
        let root = std::env::temp_dir().join(format!("mhc-stable-did-{}", uuid::Uuid::new_v4()));
        ensure_private_dir_sync(&root).unwrap();
        let a1 = stable_device_id(&root, "win", "10001", DeviceProfile::Pc).unwrap();
        let a2 = stable_device_id(&root, "win", "10001", DeviceProfile::Pc).unwrap();
        let b1 = stable_device_id(&root, "win", "20002", DeviceProfile::Pc).unwrap();
        let a_other = stable_device_id(&root, "win", "10001", DeviceProfile::OtherPc).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(a1, a2);
        assert_ne!(a1, b1);
        assert_ne!(a1, a_other);
        assert!(a1.starts_with("win-") && a1.len() == 36);
    }

    #[test]
    fn stable_device_id_backs_up_corrupt_file_and_regenerates() {
        let root = std::env::temp_dir().join(format!("mhc-corrupt-did-{}", uuid::Uuid::new_v4()));
        ensure_private_dir_sync(&root).unwrap();
        std::fs::write(root.join("install-id"), b"short").unwrap();

        let did = stable_device_id(&root, "win", "10001", DeviceProfile::Pc).unwrap();
        assert!(did.starts_with("win-") && did.len() == 36);
        let backups: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("install-id.corrupt."))
            .collect();
        assert_eq!(backups.len(), 1, "expected corrupt backup: {backups:?}");
        assert_eq!(std::fs::read(root.join(&backups[0])).unwrap(), b"short");
        // Subsequent calls reuse the regenerated install-id.
        let did2 = stable_device_id(&root, "win", "10001", DeviceProfile::Pc).unwrap();
        assert_eq!(did, did2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn stable_device_id_propagates_io_error_without_overwriting() {
        let root = std::env::temp_dir().join(format!("mhc-io-did-{}", uuid::Uuid::new_v4()));
        ensure_private_dir_sync(&root).unwrap();
        // A directory at `install-id` triggers a real I/O error on read.
        let id_path = root.join("install-id");
        std::fs::create_dir(&id_path).unwrap();
        std::fs::write(id_path.join("marker"), b"keep").unwrap();

        let err = stable_device_id(&root, "win", "10001", DeviceProfile::Pc)
            .expect_err("I/O error must propagate instead of fabricating a temporary ID");
        assert!(error_chain_contains_io(&err), "unexpected error: {err:#}");
        assert!(id_path.is_dir());
        assert_eq!(std::fs::read(id_path.join("marker")).unwrap(), b"keep");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn complete_login_if_preserves_existing_account_when_registration_fails() {
        let root = std::env::temp_dir().join(format!("mhc-relogin-fail-{}", uuid::Uuid::new_v4()));
        ensure_private_dir_sync(&root).unwrap();
        let store = AccountStore::new(&root);
        let existing_dir = root.join("10001-pc");
        ensure_private_dir_sync(&existing_dir).unwrap();
        let original_creds = b"{\"user_id\":\"10001\",\"marker\":\"original\"}";
        save_secret(&existing_dir.join("credentials.json"), original_creds)
            .await
            .unwrap();

        let staging = store.new_staging_guard().unwrap();
        // Invalid `sid` causes `register_profile_with_install_root` to fail immediately
        // before any network call, verifying `target_dir` stays untouched.
        let bad_creds = Credentials {
            user_id: "10001".into(),
            sid: "not-miconnect".into(),
            security: "sec".into(),
            service_token: "tok".into(),
            c_user_id: String::new(),
            region: ServiceRegion::Cn,
        };
        let res = store
            .complete_login_if(staging.path(), &bad_creds, DeviceProfile::Pc, || true)
            .await;
        assert!(res.is_err());
        let still_on_disk = load_secret(&existing_dir.join("credentials.json"))
            .await
            .unwrap();
        assert_eq!(still_on_disk, original_creds);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn removing_active_account_stays_logged_out_and_keeps_install_id() {
        let root = std::env::temp_dir().join(format!("mhc-remove-active-{}", uuid::Uuid::new_v4()));
        ensure_private_dir_sync(&root).unwrap();
        let store = AccountStore::new(&root);
        let record = |id: &str, user_id: &str| AccountRecord {
            id: id.to_owned(),
            user_id: user_id.to_owned(),
            profile: DeviceProfile::Pc,
            region: ServiceRegion::Cn,
            label: String::new(),
            avatar_path: None,
        };
        // A historical account remains stored while `current-pc` is active:
        // removing the active one must not revive the historical one.
        store
            .save_index(&AccountIndex {
                active_id: Some("current-pc".to_owned()),
                accounts: vec![record("old-pc", "10001"), record("current-pc", "20002")],
            })
            .unwrap();
        for id in ["old-pc", "current-pc"] {
            ensure_private_dir_sync(&root.join(id)).unwrap();
            std::fs::write(root.join(id).join("credentials.json"), b"{}").unwrap();
        }
        let install_id = "0123456789abcdef0123456789abcdef";
        std::fs::write(root.join("install-id"), install_id).unwrap();
        assert_eq!(
            store.active_record().unwrap().map(|rec| rec.id),
            Some("current-pc".to_owned())
        );

        store.remove("current-pc").unwrap();

        assert_eq!(store.active_id().unwrap(), None);
        assert!(store.active_record().unwrap().is_none());
        assert_eq!(
            store
                .list()
                .unwrap()
                .into_iter()
                .map(|rec| rec.id)
                .collect::<Vec<_>>(),
            vec!["old-pc".to_owned()],
            "the historical account record itself is not deleted"
        );
        assert!(!root.join("current-pc").exists());
        assert!(root.join("old-pc").exists());
        assert_eq!(
            std::fs::read_to_string(root.join("install-id")).unwrap(),
            install_id,
            "install-id must survive logout for the stable device ID (#21)"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cloud_device_info_json_encodes_custom_name_in_net_service_protobuf() {
        let device_id = "win-device-001";
        let expected_did = URL_SAFE_NO_PAD.encode(Sha256::digest(device_id.as_bytes()));
        let json_str = encode_cloud_device_info_json(
            device_id,
            Account::PC_DEVICE_TYPE,
            ServiceRegion::Cn,
            "1CC438CE2A67A39A5940E7A987A6B89D35753E26211FE890B26ECD1EF2D0B3AE",
            "1CC438CE",
            "我的Windows电脑",
        )
        .unwrap();
        let val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(val["did"].as_str(), Some(expected_did.as_str()));
        assert_eq!(val["type"].as_u64(), Some(4));
        let b64 = val["ext"]["net_service"].as_str().unwrap();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let needle = "我的Windows电脑".as_bytes();
        let occurrences = raw.windows(needle.len()).filter(|w| *w == needle).count();
        assert!(
            occurrences >= 3,
            "expected custom name in name, model_name, market_name, and real_device_name"
        );
    }

    #[tokio::test]
    #[ignore = "live Xiaomi cloud read-only probe using local signed-in account"]
    async fn live_probe_dm_lyra_pull_device_info() {
        let store = AccountStore::default_store();
        let Some((rec, acc)) = store.load_active().await.expect("load_active") else {
            panic!("no active local account signed in");
        };
        println!(
            "Probing pullDeviceInfo for profile={:?} device_type={} lyra_did={}",
            rec.profile,
            acc.device_type,
            acc.lyra_did()
        );
        for (biz_code, pull_type) in [(0, 0), (1, 0), (1, 1), (2, 0)] {
            let resp = acc
                .pull_cloud_devices_with_biz_code(biz_code, pull_type)
                .await;
            println!("bizCode={biz_code} pullType={pull_type} => {resp:#?}");
            if resp.is_ok() {
                break;
            }
        }
    }
}
