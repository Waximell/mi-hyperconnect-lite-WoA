//! MiShare file transfer over LAN and Wi-Fi Direct.

mod express;
mod receive;

use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, watch};
use uuid::Uuid;

use crate::{
    Result,
    common::safe_name,
    protocol::messages::mishare::{WireFileInfo, request_envelope},
    session::Session,
};

pub use receive::cleanup_stale_partial_files;

pub type OfferConfirmFn = std::sync::Arc<
    dyn Fn(&[FileInfo]) -> tokio::sync::oneshot::Receiver<bool> + Send + Sync + 'static,
>;

/// Explicit acceptance policy for inbound MiShare transfers.
/// `Confirm` always asks the user before staging or accepting; `AutoAccept` must be opted into explicitly.
#[derive(Clone)]
pub enum ReceivePolicy {
    Confirm(OfferConfirmFn),
    AutoAccept,
}

const TRANSFER_SERVICE: &str = crate::protocol::service::MISHARE_TRANSFER;
const PC_TRANSFER_SERVICE: &str = crate::protocol::service::PC_MISHARE_TRANSFER;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileInfo {
    pub name: String,
    pub size: u64,
    pub id: String,
    pub hash: String,
    pub mime_type: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferredFile {
    pub info: FileInfo,
    pub path: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferSummary {
    pub files: Vec<TransferredFile>,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum TransferEvent {
    Preparing,
    /// The receiver is online and waiting for a phone to send a file task.
    WaitingForIncoming,
    /// An outgoing offer has been sent and the phone must accept it.
    WaitingForPhone,
    Offer(Vec<FileInfo>),
    Progress {
        filename: String,
        transferred: u64,
        total: u64,
        file_index: usize,
        file_count: usize,
    },
    FileComplete(TransferredFile),
    Complete(TransferSummary),
    Cancelled,
    Failed(String),
}

#[derive(Clone)]
pub struct TransferTask {
    events: broadcast::Sender<TransferEvent>,
    state: watch::Receiver<TransferEvent>,
    cancel: watch::Sender<bool>,
}

impl TransferTask {
    pub fn subscribe(&self) -> broadcast::Receiver<TransferEvent> {
        self.events.subscribe()
    }
    pub fn state(&self) -> TransferEvent {
        self.state.borrow().clone()
    }
    pub fn cancel(&self) {
        self.cancel.send_replace(true);
    }
    pub async fn wait(&self) -> Result<TransferSummary> {
        let mut state = self.state.clone();
        loop {
            match state.borrow().clone() {
                TransferEvent::Complete(summary) => return Ok(summary),
                TransferEvent::Cancelled => bail!("file transfer cancelled"),
                TransferEvent::Failed(error) => bail!("{error}"),
                _ => {}
            }
            state.changed().await.context("file transfer task exited")?;
        }
    }
}

#[derive(Clone)]
pub struct MiShare {
    session: Session,
    device_name: String,
}

impl MiShare {
    pub fn new(session: Session, device_name: impl Into<String>) -> Self {
        Self {
            session,
            device_name: device_name.into(),
        }
    }

    pub fn send_files(&self, paths: Vec<PathBuf>) -> TransferTask {
        let this = self.clone();
        Self::spawn(move |context| async move {
            ensure!(
                matches!(
                    this.session.link_kind(),
                    Some(crate::LinkKind::Lan | crate::LinkKind::Direct)
                ),
                "MiShare requires a LAN or Wi-Fi Direct link"
            );
            this.send_express(paths, &context).await
        })
    }

    /// Listen for and accept one file task from the connected phone.
    ///
    /// Fail-closed by default: requires an explicit [`ReceivePolicy`] via
    /// [`Self::receive_files_with_policy`] so no caller silently auto-accepts files.
    pub fn receive_files_with_mode(&self, destination: PathBuf, flat: bool) -> TransferTask {
        self.receive_files_with_confirm(destination, flat, None)
    }

    /// Listen for and accept one file task with an explicit [`ReceivePolicy`].
    pub fn receive_files_with_policy(
        &self,
        destination: PathBuf,
        flat: bool,
        policy: ReceivePolicy,
    ) -> TransferTask {
        let this = self.clone();
        Self::spawn(move |context| async move {
            this.receive(destination, flat, policy, &context).await
        })
    }

    /// Listen for and accept one file task, requiring `confirm` to approve incoming offers.
    /// Passing `None` fails closed instead of silently auto-accepting.
    pub fn receive_files_with_confirm(
        &self,
        destination: PathBuf,
        flat: bool,
        confirm: Option<OfferConfirmFn>,
    ) -> TransferTask {
        let this = self.clone();
        Self::spawn(move |context| async move {
            let Some(confirm_fn) = confirm else {
                bail!(
                    "incoming transfer declined: confirmation callback is required (use ReceivePolicy::AutoAccept to opt in)"
                );
            };
            this.receive(
                destination,
                flat,
                ReceivePolicy::Confirm(confirm_fn),
                &context,
            )
            .await
        })
    }

    fn spawn<F, Fut>(operation: F) -> TransferTask
    where
        F: FnOnce(TaskContext) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<TransferSummary>> + Send + 'static,
    {
        let (events, _) = broadcast::channel(128);
        let (state_tx, state) = watch::channel(TransferEvent::Preparing);
        let (cancel, cancel_rx) = watch::channel(false);
        let context = TaskContext {
            events: events.clone(),
            state: state_tx,
            cancel: cancel_rx,
        };
        tokio::spawn(async move {
            let result = operation(context.clone()).await;
            let event = match result {
                Ok(summary) => TransferEvent::Complete(summary),
                Err(_) if *context.cancel.borrow() => TransferEvent::Cancelled,
                Err(error) => TransferEvent::Failed(format!("{error:#}")),
            };
            context.emit(event);
        });
        TransferTask {
            events,
            state,
            cancel,
        }
    }
}

#[derive(Clone)]
struct TaskContext {
    events: broadcast::Sender<TransferEvent>,
    state: watch::Sender<TransferEvent>,
    cancel: watch::Receiver<bool>,
}

impl TaskContext {
    fn emit(&self, event: TransferEvent) {
        match &event {
            TransferEvent::WaitingForIncoming => {
                tracing::info!("[mishare receive] receiver online; waiting for incoming file task");
            }
            TransferEvent::Offer(files) => {
                tracing::info!(
                    "[mishare] file offer: files={} bytes={}",
                    files.len(),
                    files.iter().map(|file| file.size).sum::<u64>()
                );
            }
            TransferEvent::FileComplete(file) => {
                tracing::info!("[mishare] file complete: bytes={}", file.info.size);
            }
            TransferEvent::Complete(summary) => {
                tracing::info!(
                    "[mishare] task completed: files={} bytes={}",
                    summary.files.len(),
                    summary.bytes
                );
            }
            TransferEvent::Cancelled => tracing::info!("[mishare] task cancelled"),
            TransferEvent::Failed(error) => tracing::info!("[mishare] task failed: {error}"),
            _ => {}
        }
        self.state.send_replace(event.clone());
        let _ = self.events.send(event);
    }
    fn check_cancel(&self) -> Result<()> {
        ensure!(!*self.cancel.borrow(), "file transfer task cancelled");
        Ok(())
    }
    async fn cancelled(&self) {
        let mut cancel = self.cancel.clone();
        if *cancel.borrow() {
            return;
        }
        let _ = cancel.changed().await;
    }
}

async fn file_info(path: &Path, context: &TaskContext) -> Result<FileInfo> {
    let path_buf = path.to_path_buf();
    let cancel = context.cancel.clone();
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let metadata = std::fs::metadata(&path_buf)
            .with_context(|| format!("failed to stat file {}", path_buf.display()))?;
        ensure!(
            metadata.is_file(),
            "expected a regular file: {}",
            path_buf.display()
        );
        let mut source = std::fs::File::open(&path_buf)?;
        let mut hash = Sha256::new();
        let mut buffer = vec![0; 4 * 1024 * 1024];
        loop {
            ensure!(!*cancel.borrow(), "file transfer task cancelled");
            let count = source.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            hash.update(&buffer[..count]);
        }
        let name = path_buf
            .file_name()
            .context("filename is empty")?
            .to_string_lossy()
            .into_owned();
        let mime_type = mime_guess::from_path(&path_buf)
            .first_or_octet_stream()
            .essence_str()
            .to_owned();
        Ok(FileInfo {
            name,
            size: metadata.len(),
            id: Uuid::new_v4().to_string(),
            hash: hex::encode(hash.finalize()),
            mime_type,
        })
    })
    .await?
}

impl From<WireFileInfo> for FileInfo {
    fn from(wire: WireFileInfo) -> Self {
        Self {
            size: wire.size(),
            name: wire.name.unwrap_or_default(),
            id: wire.id.unwrap_or_default(),
            hash: wire.hash.unwrap_or_default(),
            mime_type: wire.mime_type.unwrap_or_default(),
        }
    }
}

impl From<&FileInfo> for WireFileInfo {
    fn from(info: &FileInfo) -> Self {
        Self {
            name: Some(info.name.clone()),
            size: Some(info.size),
            id: Some(info.id.clone()),
            hash: Some(info.hash.clone()),
            mime_type: Some(info.mime_type.clone()),
        }
    }
}

fn task_directory(destination: &Path) -> Result<PathBuf> {
    Ok(destination.join(format!(
        "HyperClix-{}-{}",
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
        &Uuid::new_v4().to_string()[..8]
    )))
}

struct Outgoing {
    request_id: i32,
    files: Vec<(FileInfo, PathBuf)>,
    offer_bytes: Vec<u8>,
}

async fn prepare_outgoing(
    files: Vec<PathBuf>,
    device_name: &str,
    context: &TaskContext,
) -> Result<Outgoing> {
    ensure!(!files.is_empty(), "no files selected to send");
    let request_id = (rand::random::<u32>() & 0x7fff_ffff).max(1) as i32;
    let job_id = Uuid::new_v4().to_string();
    let mut infos = Vec::with_capacity(files.len());
    let mut wire_files = Vec::with_capacity(files.len());
    for path in files {
        context.check_cancel()?;
        let info = file_info(&path, context).await?;
        wire_files.push(WireFileInfo::from(&info));
        infos.push((info, path));
    }
    let offer_bytes = request_envelope(request_id, device_name.to_owned(), job_id, wire_files);
    Ok(Outgoing {
        request_id,
        files: infos,
        offer_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::safe_name;

    #[test]
    fn sanitizes_traversal_dotfiles_and_control_characters() {
        assert_eq!(safe_name("../../.bashrc"), "bashrc");
        assert_eq!(safe_name(r"..\..\.profile"), "profile");
        assert_eq!(safe_name(r"C:\Users\alice\dir\report.pdf"), "report.pdf");
        assert_eq!(safe_name("/etc/passwd"), "passwd");
        assert_eq!(safe_name(".ssh"), "ssh");
        assert_eq!(safe_name("...hidden.txt"), "hidden.txt");
        assert_eq!(safe_name(". .bashrc"), "bashrc");
        assert_eq!(safe_name("."), "file");
        assert_eq!(safe_name(".."), "file");
        assert_eq!(safe_name("   ...   "), "file");
        assert_eq!(safe_name(""), "file");
        assert_eq!(safe_name("dir/"), "file");
        assert_eq!(safe_name(r"dir\"), "file");
        assert_eq!(safe_name("a\0b\nc\r\td.txt"), "abcd.txt");
        assert_eq!(safe_name("photo 01.png"), "photo 01.png");
        assert_eq!(safe_name("  photo 01.png  "), "photo 01.png");
    }

    #[test]
    fn sanitizes_windows_ads_illegal_chars_reserved_names_and_length() {
        // NTFS ADS and drive-relative colon injection.
        assert_eq!(safe_name("a.txt:payload"), "a.txt_payload");
        assert_eq!(safe_name("a.txt::$DATA"), "a.txt__$DATA");
        assert_eq!(safe_name("C:evil.txt"), "C_evil.txt");

        // Windows illegal characters.
        assert_eq!(safe_name(r#"a<b>c"d|e?f*g.txt"#), "a_b_c_d_e_f_g.txt");

        // Trailing dots and whitespace.
        assert_eq!(safe_name("report..."), "report");
        assert_eq!(safe_name("report . . "), "report");
        assert_eq!(safe_name("photo.jpg."), "photo.jpg");

        // Windows reserved device names (case-insensitive, with/without extension).
        assert_eq!(safe_name("CON"), "_CON");
        assert_eq!(safe_name("nul.txt"), "_nul.txt");
        assert_eq!(safe_name("CoM1.log"), "_CoM1.log");
        assert_eq!(safe_name("lpt9"), "_lpt9");
        assert_eq!(safe_name("AUX.tar.gz"), "_AUX.tar.gz");
        assert_eq!(safe_name("NUL .txt"), "_NUL .txt");
        assert_eq!(safe_name("console.txt"), "console.txt");

        // Overlong ASCII preserving extension.
        let long_ascii = format!("{}.pdf", "a".repeat(280));
        let cleaned_ascii = safe_name(&long_ascii);
        assert!(cleaned_ascii.len() <= 200);
        assert!(cleaned_ascii.ends_with(".pdf"));

        // Overlong CJK + emoji UTF-8 / UTF-16 truncation on char boundaries.
        let long_unicode = format!("{}.png", "测试😀".repeat(80));
        let cleaned_unicode = safe_name(&long_unicode);
        assert!(cleaned_unicode.len() <= 200);
        assert!(cleaned_unicode.encode_utf16().count() <= 200);
        assert!(cleaned_unicode.ends_with(".png"));
    }

    fn build_signed_test_cert(
        subject_cn: &str,
        issuer_cn: &str,
        subject_pub: &p256::ecdsa::VerifyingKey,
        issuer_key: &p256::ecdsa::SigningKey,
        serial: u8,
    ) -> x509_cert::Certificate {
        use der::{Decode, Encode, asn1::BitString, oid::ObjectIdentifier};
        use ecdsa::signature::Signer;
        use spki::{AlgorithmIdentifierOwned, EncodePublicKey, SubjectPublicKeyInfoOwned};
        use std::str::FromStr;
        use x509_cert::{Certificate, name::Name, serial_number::SerialNumber, time::Validity};

        fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            let len = content.len();
            if len < 0x80 {
                out.push(len as u8);
            } else if len <= 0xFF {
                out.push(0x81);
                out.push(len as u8);
            } else {
                out.push(0x82);
                out.push((len >> 8) as u8);
                out.push((len & 0xFF) as u8);
            }
            out.extend_from_slice(content);
            out
        }

        let oid_sig = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
        let sig_alg = AlgorithmIdentifierOwned {
            oid: oid_sig,
            parameters: None,
        };
        let sig_alg_der = sig_alg.to_der().unwrap();
        let serial_der = SerialNumber::<x509_cert::certificate::Rfc5280>::new(&[serial])
            .unwrap()
            .to_der()
            .unwrap();
        let issuer_der = Name::from_str(&format!("CN={issuer_cn}"))
            .unwrap()
            .to_der()
            .unwrap();
        let validity_der = Validity::<x509_cert::certificate::Rfc5280>::from_now(
            std::time::Duration::from_secs(3600),
        )
        .unwrap()
        .to_der()
        .unwrap();
        let subject_der = Name::from_str(&format!("CN={subject_cn}"))
            .unwrap()
            .to_der()
            .unwrap();
        let spki_der = SubjectPublicKeyInfoOwned::try_from(
            subject_pub.to_public_key_der().unwrap().as_bytes(),
        )
        .unwrap()
        .to_der()
        .unwrap();

        let mut tbs_body = Vec::new();
        // [0] EXPLICIT Version v3 (INTEGER 2)
        tbs_body.extend_from_slice(&[0xA0, 0x03, 0x02, 0x01, 0x02]);
        tbs_body.extend_from_slice(&serial_der);
        tbs_body.extend_from_slice(&sig_alg_der);
        tbs_body.extend_from_slice(&issuer_der);
        tbs_body.extend_from_slice(&validity_der);
        tbs_body.extend_from_slice(&subject_der);
        tbs_body.extend_from_slice(&spki_der);
        let tbs_der = der_tlv(0x30, &tbs_body);

        let sig: p256::ecdsa::DerSignature = issuer_key.sign(&tbs_der);
        let sig_bits = BitString::from_bytes(sig.to_bytes().as_ref())
            .unwrap()
            .to_der()
            .unwrap();

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs_der);
        cert_body.extend_from_slice(&sig_alg_der);
        cert_body.extend_from_slice(&sig_bits);
        let cert_der = der_tlv(0x30, &cert_body);
        Certificate::from_der(&cert_der).unwrap()
    }

    fn make_same_account_pc_pair(root: &std::path::Path) -> (crate::Account, crate::Account) {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use p256::{ecdsa::SigningKey, elliptic_curve::Generate};
        use sha2::{Digest, Sha256};
        let uid = "1234567890";
        let ca_key = SigningKey::generate();
        let ca_cn = format!("lyra-account-{uid}");
        let cert2 = build_signed_test_cert(&ca_cn, &ca_cn, ca_key.verifying_key(), &ca_key, 1);

        let make_pc = |slug: &str, dev_id: &str, serial: u8| -> crate::Account {
            let dir = root.join(slug);
            std::fs::create_dir_all(&dir).unwrap();
            let pkey = SigningKey::generate();
            let dev_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(dev_id.as_bytes()));
            let acc_hash =
                URL_SAFE_NO_PAD.encode(Sha256::digest(format!("{dev_hash}{uid}").as_bytes()));
            let cn = format!(
                "lyra.{acc_hash}.{dev_hash}.{}",
                crate::Account::PC_DEVICE_TYPE
            );
            let cert3 = build_signed_test_cert(&cn, &ca_cn, pkey.verifying_key(), &ca_key, serial);
            crate::Account {
                directory: dir,
                uid: uid.into(),
                device_id: dev_id.into(),
                device_type: crate::Account::PC_DEVICE_TYPE,
                region: crate::ServiceRegion::Cn,
                pkey,
                cert2: cert2.clone(),
                cert3,
            }
        };
        (
            make_pc("pc-a", "pc-a-device-id-001", 2),
            make_pc("pc-b", "pc-b-device-id-002", 3),
        )
    }

    #[tokio::test]
    async fn pc_to_pc_loopback_transfers_file_end_to_end() {
        let tmp = std::env::temp_dir().join(format!("mhc-pc2pc-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let (acc_a, acc_b) = make_same_account_pc_pair(&tmp);

        let mut listener =
            crate::transport::lan::LanListener::bind(std::net::Ipv4Addr::LOCALHOST, 0)
                .await
                .unwrap();
        let listen_port = listener.local_port();

        let acc_b_srv = acc_b.clone();
        let accept_task = tokio::spawn(async move {
            let incoming = listener.accept().await.expect("incoming PC link");
            let opts = crate::ConnectOptions {
                device_name: "PC-B".into(),
                prefer_p2p_upgrade: false,
                ..Default::default()
            };
            let (sess, ready) = crate::Session::accept_lan(
                &acc_b_srv,
                incoming.local_ip,
                incoming.peer,
                "PC-A".into(),
                crate::Account::PC_DEVICE_TYPE,
                incoming.link,
                opts,
            )
            .unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(10), ready)
                .await
                .expect("accept ready timeout")
                .expect("accept ready channel")
                .expect("accept ready ok");
            (sess, listener)
        });

        let endpoint_b = crate::discovery::DeviceEndpoint {
            local_ip: std::net::Ipv4Addr::LOCALHOST,
            ip: std::net::Ipv4Addr::LOCALHOST,
            port: listen_port,
            name: "PC-B".into(),
            device_type: crate::Account::PC_DEVICE_TYPE,
            instance: format!("mihc-{}", acc_b.short_id()),
        };
        let opts_a = crate::ConnectOptions {
            device_name: "PC-A".into(),
            prefer_p2p_upgrade: false,
            timeout: std::time::Duration::from_secs(10),
            ..Default::default()
        };
        let sess_a = crate::Session::connect(&acc_a, &endpoint_b, opts_a)
            .await
            .expect("PC-A connect to PC-B");
        let (sess_b, _listener) = accept_task.await.expect("PC-B accept task");

        // Prepare a test file on PC-A and receive directory on PC-B.
        let src_file = tmp.join("hello-pc2pc.bin");
        let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src_file, &payload).unwrap();
        let recv_dir = tmp.join("received");
        std::fs::create_dir_all(&recv_dir).unwrap();

        let mishare_b = super::MiShare::new(sess_b.clone(), "PC-B");
        let recv_task = mishare_b.receive_files_with_policy(
            recv_dir.clone(),
            true,
            super::ReceivePolicy::AutoAccept,
        );
        let recv_join = tokio::spawn(async move { recv_task.wait().await });

        // Give receiver a moment to register inbound channel waiter.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let mishare_a = super::MiShare::new(sess_a.clone(), "PC-A");
        let send_task = mishare_a.send_files(vec![src_file]);
        let send_res = tokio::time::timeout(std::time::Duration::from_secs(20), send_task.wait())
            .await
            .expect("send timed out");
        let recv_res = tokio::time::timeout(std::time::Duration::from_secs(20), recv_join)
            .await
            .expect("recv timed out")
            .expect("recv join");

        send_res.expect("PC-A send_files succeeded");
        let received = recv_res.expect("PC-B receive_files succeeded");
        assert_eq!(received.files.len(), 1);
        assert_eq!(std::fs::read(&received.files[0].path).unwrap(), payload);

        // Reverse direction: PC-B (acceptor) -> PC-A (initiator) over the SAME session!
        let src_file_b = tmp.join("reply-from-pcb.bin");
        let payload_b: Vec<u8> = (0..48 * 1024).map(|i| ((i * 7 + 13) % 251) as u8).collect();
        std::fs::write(&src_file_b, &payload_b).unwrap();
        let recv_dir_a = tmp.join("received-a");
        std::fs::create_dir_all(&recv_dir_a).unwrap();

        let recv_task_a = mishare_a.receive_files_with_policy(
            recv_dir_a.clone(),
            true,
            super::ReceivePolicy::AutoAccept,
        );
        let recv_join_a = tokio::spawn(async move { recv_task_a.wait().await });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let send_task_b = mishare_b.send_files(vec![src_file_b]);
        let send_res_b =
            tokio::time::timeout(std::time::Duration::from_secs(20), send_task_b.wait())
                .await
                .expect("reverse send timed out");
        let recv_res_a = tokio::time::timeout(std::time::Duration::from_secs(20), recv_join_a)
            .await
            .expect("reverse recv timed out")
            .expect("reverse recv join");

        send_res_b.expect("PC-B -> PC-A send_files succeeded");
        let received_a = recv_res_a.expect("PC-A receive_files succeeded");
        assert_eq!(received_a.files.len(), 1);
        assert_eq!(std::fs::read(&received_a.files[0].path).unwrap(), payload_b);

        let _ = sess_a.close().await;
        let _ = sess_b.close().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
