use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use enclavia_protocol::attestation::ValidatedAttestation;
use enclavia_protocol::chain::{ChainLink, ChainLinkKind};
use enclavia_protocol::{
    CHAIN_LINK_ACK, ClientMessage, ControlCommand, FrameTooLarge, RekeyParams, ServerMessage,
    StreamHalf, perform_cbor_handshake_as_responder,
};
use enclavia_protocol::signing::{
    ControlSignatureError, SignedDomain, decode_canonical, verify_control_signature,
};
use p256::ecdsa::VerifyingKey;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore, SemaphorePermit, mpsc};
use tracing::{error, info, instrument, trace, warn};

mod attestation;
mod config;
mod sync_revoke;

use tokio_vsock::VsockListener;
use tokio_vsock::VsockStream;

const VSOCK_PORT: u32 = 5000;

/// Control-channel vsock port. Same Noise responder as the public port,
/// but only `GetControlNonce` / `Control` (plus `RequestAttestation`)
/// are accepted here, and the public port rejects them in turn. The
/// router only ever bridges port 5000, so this port is reachable
/// exclusively from the host side (the backend's control dispatch).
/// Isolating the control surface means an anonymous internet client can
/// no longer churn the single-use control nonce (each `Control` attempt
/// rotates it before the signature check, so public reachability allowed
/// a trivial unauthenticated DoS of confirm/revoke) and never reaches
/// the control parser/verifier at all. 5001-5006 are taken by storage,
/// meta, kms, secrets, chain, and egress; 5007 is the first free slot.
const CONTROL_VSOCK_PORT: u32 = 5007;

const VSOCK_CID: u32 = u32::MAX; // VMADDR_CID_ANY — accept connections on any CID

/// Which listener a connection arrived on. Decides which message
/// variants `handle_client` accepts: the public channel proxies data and
/// serves attestations; the control channel additionally accepts signed
/// control commands but refuses to proxy anything to the container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChannelKind {
    /// Router-bridged port 5000: anyone who can reach the enclave's
    /// public hostname terminates a Noise session here.
    Public,
    /// Host-only port 5007: only the backend (via the vsock proxy
    /// socket) can reach it.
    Control,
}

/// Port the host-side `chain-host` daemon listens on (#47).
const CHAIN_HOST_PORT: u32 = 5005;

/// How long we wait for the chain-host ACK byte after sending a link.
const CHAIN_HOST_ACK_TIMEOUT: Duration = Duration::from_secs(30);

const DEFAULT_CONTAINER_ADDR: &str = "127.0.0.1:8080";

/// Maximum allowed size for a single Data payload (4 MiB).
const MAX_PAYLOAD_SIZE: usize = 4 * 1024 * 1024;

/// Maximum number of in-flight requests per connection.
const MAX_IN_FLIGHT: usize = 64;

/// Maximum number of concurrent control-channel connections. The
/// backend dials one connection per control dispatch; 4 leaves room for
/// a retry racing a half-closed predecessor. Deliberately separate from
/// the public admission semaphore (see `main`).
const MAX_CONTROL_CLIENTS: usize = 4;

/// Maximum number of concurrent public client connections.
///
/// Sizing at `32 * cores` clamped to `[64, 512]` (fallback 128) avoids trivial
/// connection-slot exhaustion on 2-vCPU Nitro enclaves while keeping per-client
/// memory bounded.
fn max_concurrent_clients() -> usize {
    std::thread::available_parallelism()
        .map(|n| (n.get().saturating_mul(32)).clamp(64, 512))
        .unwrap_or(128)
}

/// Maximum time to wait for a client message when no stream is open.
const CLIENT_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Maximum time to wait for a client frame while one or more streams (or
/// in-flight requests) are active and BOTH directions are silent. Reset on
/// both inbound client messages and outbound server writes so long-lived
/// server-push streams (SSE/WebSocket) stay open while zombie idle
/// connections still expire.
const STREAM_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Maximum time a single outbound write or bounded channel enqueue may stall
/// before the connection is torn down. Prevents a client that stops reading
/// from wedging the writer task and holding an admission permit indefinitely.
const WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Maximum time teardown waits for `writer_task` to drain after closing
/// `response_tx` before aborting it.
const WRITER_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Backoff after a transient `accept()` error so a persistent error (e.g.
/// EMFILE) does not spin a CPU core at 100%.
const ACCEPT_ERROR_BACKOFF: std::time::Duration = std::time::Duration::from_millis(50);

/// How long an accepted connection may take to finish the Noise handshake.
/// The admission permit is taken before `accept()`, so without this a client
/// that connects and never handshakes holds its permit forever.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Per-boot single-use nonce for signed control commands. Initialized to a
/// random 32 bytes at startup; rotated each time a `Control` message is
/// processed (success OR failure) to prevent replay.
type ControlNonce = Arc<Mutex<[u8; 32]>>;

fn fresh_nonce() -> [u8; 32] {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

/// The request or stream id a reply belongs to, if any.
fn reply_id(msg: &ServerMessage) -> Option<u64> {
    match msg {
        ServerMessage::Data { id, .. }
        | ServerMessage::Error { id, .. }
        | ServerMessage::StreamData { id, .. }
        | ServerMessage::StreamClose { id } => Some(*id),
        ServerMessage::Attestation { .. }
        | ServerMessage::ControlNonce { .. }
        | ServerMessage::ControlResult { .. } => None,
    }
}

/// A payload-free one-line summary of a [`ClientMessage`], safe to log at any
/// level: variant name plus ids/lengths, never body bytes (those are the
/// decrypted customer traffic, and the tracing output lands on the
/// host-readable enclave console).
fn client_message_summary(msg: &ClientMessage) -> String {
    match msg {
        ClientMessage::RequestAttestation => "RequestAttestation".to_string(),
        ClientMessage::Data { id, payload } => {
            format!("Data id={id} payload_len={}", payload.len())
        }
        ClientMessage::Control { payload, signature } => format!(
            "Control payload_len={} signature_len={}",
            payload.len(),
            signature.len()
        ),
        ClientMessage::GetControlNonce => "GetControlNonce".to_string(),
        ClientMessage::OpenStream { id, payload } => {
            format!("OpenStream id={id} payload_len={}", payload.len())
        }
        ClientMessage::StreamData { id, payload } => {
            format!("StreamData id={id} payload_len={}", payload.len())
        }
        ClientMessage::StreamClose { id, half } => format!("StreamClose id={id} half={half:?}"),
    }
}

/// Connect to the host-side `chain-host` daemon (vsock CID 2 port 5005),
/// write the chain link, and wait for the ACK.
///
/// Returns `Ok(())` on success, `Err(message)` if the link could not be
/// submitted. An error here means the backend has NOT yet ingested the link;
/// callers should reply error to the client so the operation can be retried.
///
/// The vsock write is chunked at 32 KiB per the per-write limit documented
/// in the repository conventions (single writes over AF_VSOCK fail above
/// ~32 KiB). The shared `submit_chain_link` helper in enclavia-protocol
/// handles chunking automatically.
async fn submit_chain_link_to_host(link: &ChainLink) -> Result<(), String> {
    let cid = enclavia_vsock::host_cid().await;
    let mut stream = match tokio::time::timeout(
        Duration::from_secs(30),
        VsockStream::connect(tokio_vsock::VsockAddr::new(cid, CHAIN_HOST_PORT)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Err(format!(
                "vsock {cid}:{CHAIN_HOST_PORT} connect failed: {e}"
            ));
        }
        Err(_) => {
            return Err(format!(
                "vsock {cid}:{CHAIN_HOST_PORT} connect timed out"
            ));
        }
    };

    let ack = enclavia_protocol::submit_chain_link(&mut stream, link, CHAIN_HOST_ACK_TIMEOUT)
        .await
        .map_err(|e| format!("chain-host submit failed: {e}"))?;

    if ack != CHAIN_LINK_ACK {
        warn!(ack_byte = ack, "chain-host sent unexpected ACK byte");
    }
    Ok(())
}

/// Build a chain attestation for the given payload bytes.
/// `user_data = sha256(payload)`. Talks to `/dev/nsm` in both
/// environments: real hardware on Nitro, QEMU's emulated NSM device in
/// debug (same wire shape, self-signed instead of AWS-CA-signed).
/// Runs the blocking `/dev/nsm` ioctl on Tokio's blocking pool so async
/// worker threads are never stalled.
async fn build_chain_attestation(payload: &[u8]) -> Result<ValidatedAttestation, String> {
    let user_data: [u8; 32] = {
        let mut h = Sha256::new();
        h.update(payload);
        h.finalize().into()
    };
    // Random nonce: the chain ingest verifier does not check the document's
    // nonce field (there is no Noise session at this point), but we populate
    // it with random bytes to avoid a deterministic value.
    let mut nonce = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce);
    tokio::task::spawn_blocking(move || attestation::chain_attestation(&user_data, &nonce))
        .await
        .map_err(|e| format!("chain attestation task panicked: {e}"))?
        .map_err(|e| e.to_string())
}

/// Verify and dispatch a signed control command. Returns the user-visible
/// result message; rotates the nonce regardless of outcome.
async fn handle_control(
    payload: &[u8],
    signature: &[u8],
    control_pubkey: Option<&VerifyingKey>,
    nonce: &ControlNonce,
    crypto_bin: &str,
    min_upgrade_delay_secs: u64,
) -> (bool, String) {
    // Rotate the nonce after this call, regardless of outcome — a leaked
    // nonce is single-use whether or not the command verified.
    let mut current = nonce.lock().await;
    let expected = *current;
    *current = fresh_nonce();
    drop(current);

    let pubkey = match control_pubkey {
        Some(k) => k,
        None => {
            return (
                false,
                "control channel disabled (no control_public_key configured)".into(),
            );
        }
    };

    // Locked-in wire format (#47): 64-byte raw `r || s`, each 32 B
    // big-endian zero-padded. DER signatures from PIV/OpenSSL must be
    // re-encoded to this shape by the signer before being shipped. The
    // envelope is signed in the control-command domain, so no payload
    // signature can stand in for it.
    match verify_control_signature(pubkey, SignedDomain::ControlCommand, payload, signature) {
        Ok(()) => {}
        Err(ControlSignatureError::Shape) => {
            return (false, "signature must be 64 bytes raw r||s".into());
        }
        Err(ControlSignatureError::Invalid) => {
            return (false, "signature verification failed".into());
        }
    }

    let cmd: ControlCommand = match decode_canonical(payload) {
        Ok(c) => c,
        Err(e) => return (false, format!("malformed payload: {e}")),
    };

    match cmd {
        ControlCommand::PrepareUpgrade {
            payload: chain_payload,
            payload_signature,
            rekey,
            nonce: cmd_nonce,
        } => {
            if cmd_nonce != expected {
                return (false, "stale nonce, fetch a fresh attestation".into());
            }
            run_prepare_upgrade(
                pubkey,
                &chain_payload,
                &payload_signature,
                rekey.as_ref(),
                crypto_bin,
                min_upgrade_delay_secs,
            )
            .await
        }
        ControlCommand::RevokeUpgrade {
            payload: chain_payload,
            payload_signature,
            rollback,
            nonce: cmd_nonce,
        } => {
            if cmd_nonce != expected {
                return (false, "stale nonce, fetch a fresh attestation".into());
            }
            run_revoke_upgrade(
                pubkey,
                &chain_payload,
                &payload_signature,
                rollback,
                crypto_bin,
            )
            .await
        }
    }
}

/// Check a chain payload's control-key signature (64-byte raw `r || s`)
/// in its domain. The error is the user-visible message.
fn verify_payload_signature(
    pubkey: &VerifyingKey,
    domain: SignedDomain,
    chain_payload: &[u8],
    payload_signature: &[u8],
) -> Result<(), String> {
    match verify_control_signature(pubkey, domain, chain_payload, payload_signature) {
        Ok(()) => Ok(()),
        Err(ControlSignatureError::Shape) => {
            Err("payload_signature must be 64 bytes raw r||s".into())
        }
        Err(ControlSignatureError::Invalid) => {
            Err("payload_signature does not verify under the control pubkey".into())
        }
    }
}

/// Tolerance subtracted from the minimum-upgrade-delay floor to absorb
/// host/backend clock skew: the backend stamps `valid_from = its_now +
/// min_delay` moments before we check against our own clock, so a floor
/// with zero slack would reject every legitimate confirm whose backend
/// clock runs slightly behind ours. 60s is negligible against delays
/// measured in hours.
const CLOCK_SKEW_TOLERANCE_SECS: i64 = 60;

/// Does `valid_from` land before this enclave's measured minimum upgrade
/// delay floor (`now + min_delay_secs - CLOCK_SKEW_TOLERANCE_SECS`)?
///
/// `min_delay_secs == 0` means no floor was configured (pre-existing
/// behavior) and never rejects. A delay too large to add to `now` puts the
/// floor beyond any representable time, so every `valid_from` violates it.
/// Pure so the comparison is unit-testable without the chain-host
/// machinery.
fn violates_min_upgrade_delay(
    valid_from: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
    min_delay_secs: u64,
) -> bool {
    if min_delay_secs == 0 {
        return false;
    }
    let floor = i64::try_from(min_delay_secs)
        .ok()
        .and_then(chrono::Duration::try_seconds)
        .and_then(|delay| now.checked_add_signed(delay))
        .and_then(|t| t.checked_sub_signed(chrono::Duration::seconds(CLOCK_SKEW_TOLERANCE_SECS)));
    match floor {
        Some(floor) => valid_from < floor,
        None => true,
    }
}

/// Execute the `PrepareUpgrade` flow:
/// 1. Defence-in-depth: verify `payload_signature` against the control pubkey.
/// 2. Validate the CBOR payload decodes as `UpgradePayload`, with
///    `valid_until` at least `UPGRADE_WINDOW_MIN` after `valid_from`.
/// 3. Enforce the measured minimum upgrade delay on `valid_from`.
/// 4. Get a chain attestation binding `sha256(payload)`, and require the pin
///    identity it carries (PCR0-2 plus user PCRs 16-31) to equal the
///    payload's `from`.
/// 5. Optionally run `enclavia-crypto prepare-upgrade` (storage enclaves).
/// 6. Submit the `Upgrade` chain link to `chain-host`; wait for ACK.
///
/// The chain link is submitted BEFORE returning success so the backend sees
/// the link already ingested when the reply arrives on the Noise channel.
///
/// If the LUKS re-key fails, NO chain link is emitted and an error is returned.
/// If chain-host submission fails, an error is returned; the backend should
/// retry. For storage enclaves, `prepare-upgrade` will reject a repeat call
/// if a rollback stash already exists (see `enclavia-crypto`); the backend
/// enforces at most one in-flight upgrade.
async fn run_prepare_upgrade(
    pubkey: &VerifyingKey,
    chain_payload: &[u8],
    payload_signature: &[u8],
    rekey: Option<&RekeyParams>,
    bin: &str,
    min_upgrade_delay_secs: u64,
) -> (bool, String) {
    // The inner signature is what the synchronizer and the chain verify:
    // it must be an upgrade-payload signature under the control key.
    if let Err(e) = verify_payload_signature(
        pubkey,
        SignedDomain::UpgradePayload,
        chain_payload,
        payload_signature,
    ) {
        return (false, e);
    }

    // Validate the chain payload shape. Fail before touching storage.
    let payload =
        match decode_canonical::<enclavia_protocol::chain::UpgradePayload>(chain_payload) {
            Ok(p) => p,
            Err(e) => {
                return (
                    false,
                    format!("chain payload is not a valid UpgradePayload: {e}"),
                );
            }
        };

    // A window no Transition can use would only produce a dead link.
    if !enclavia_protocol::chain::upgrade_window_is_valid(payload.valid_from, payload.valid_until) {
        return (
            false,
            format!(
                "upgrade payload window {} to {} is shorter than the minimum of {} s",
                payload.valid_from,
                payload.valid_until,
                enclavia_protocol::chain::UPGRADE_WINDOW_MIN.num_seconds()
            ),
        );
    }

    // The measured minimum upgrade delay. `valid_from` is checked
    // against this enclave's OWN clock, not the signer-supplied
    // `issued_at`, so a compromised control key cannot fast-track an
    // activation past watching verifiers by backdating the payload.
    // CLOCK_SKEW_TOLERANCE_SECS absorbs host/backend clock skew (the
    // backend stamps `valid_from = its_now + min_delay` moments before
    // we check); it is negligible against delays measured in hours.
    // Enforced BEFORE the storage re-key and chain submission so a
    // rejected activation leaves no trace. Caveat: the guest clock is
    // host-influenced, and a guest clock set BACK admits a `valid_from`
    // earlier than the delay intends (the floor is computed from it); the
    // synchronizer's `valid_from` gate on NSM time is the barrier that
    // does not depend on it.
    if min_upgrade_delay_secs > 0 {
        let now = chrono::Utc::now();
        if violates_min_upgrade_delay(payload.valid_from, now, min_upgrade_delay_secs) {
            let earliest = now + chrono::Duration::seconds(min_upgrade_delay_secs as i64)
                - chrono::Duration::seconds(CLOCK_SKEW_TOLERANCE_SECS);
            return (
                false,
                format!(
                    "valid_from {} violates the measured minimum upgrade delay: this enclave \
                     requires activation at least {}s after now ({}); earliest acceptable is {}",
                    payload.valid_from, min_upgrade_delay_secs, now, earliest,
                ),
            );
        }
    }

    // Chain attestation, taken before the storage re-key: the synchronizer
    // and the chain validator only honour an upgrade link whose attestation
    // carries exactly the payload's `from` identity, so a payload naming any
    // other identity is refused here, before storage is touched.
    let attestation = match build_chain_attestation(chain_payload).await {
        Ok(a) => a,
        Err(e) => return (false, format!("chain attestation failed: {e}")),
    };
    if *attestation.identity() != payload.from {
        return (
            false,
            format!(
                "upgrade payload `from` identity does not match this enclave: \
                 payload {:?}, attested {:?}",
                payload.from,
                attestation.identity()
            ),
        );
    }

    // Storage re-key (only for storage enclaves). The PCR0-2 of the signed
    // payload's `to` identity are forwarded so `enclavia-crypto` can verify
    // the NEW KMS key's policy gates Decrypt to exactly the enclave version
    // being upgraded to (see the binary's `--expected-pcr*` args).
    if let Some(rk) = rekey {
        let (ok, msg) = run_enclavia_crypto_prepare_upgrade(
            &rk.new_public_key,
            &rk.new_key_id,
            &payload.to.image_pcrs_hex(),
            bin,
        )
        .await;
        if !ok {
            // Do NOT emit a chain link if the LUKS step failed.
            return (false, format!("storage re-key failed: {msg}"));
        }
        info!("storage re-key succeeded");
    }

    let link = ChainLink {
        id: None,
        sequence: None,
        kind: ChainLinkKind::Upgrade,
        payload: chain_payload.to_vec(),
        attestation: attestation.into_bytes(),
        signature: Some(payload_signature.to_vec()),
    };

    // Submit to chain-host and wait for ACK BEFORE replying to the client.
    if let Err(e) = submit_chain_link_to_host(&link).await {
        return (false, format!("chain-host submission failed: {e}"));
    }

    (
        true,
        "prepare-upgrade completed: chain link submitted".into(),
    )
}

/// The measured config's synchronizer trust anchors, set once in `main`.
/// `None` inside means this enclave does not pin its storage to the
/// synchronizer; unset (tests) is treated the same.
static SYNCHRONIZER: std::sync::OnceLock<Option<config::SynchronizerTrust>> =
    std::sync::OnceLock::new();

fn synchronizer_trust() -> Option<&'static config::SynchronizerTrust> {
    SYNCHRONIZER.get().and_then(Option::as_ref)
}

/// Execute the `RevokeUpgrade` flow:
/// 1. Defence-in-depth: verify `payload_signature` against the control pubkey.
/// 2. Validate the CBOR payload decodes as `RevocationPayload`.
/// 3. Get a chain attestation and build the `Revocation` chain link.
/// 4. If this enclave pins its storage to the synchronizer, commit the
///    revocation there and wait for its acknowledgement.
/// 5. Optionally run `enclavia-crypto revoke-upgrade` (storage enclaves).
/// 6. Submit the `Revocation` chain link to `chain-host`; wait for ACK.
///
/// Step 4 comes before anything else changes: the host keeps a copy of the
/// signed upgrade link, and only the synchronizer refusing it stops the host
/// from restoring the pre-upgrade LUKS header and completing the upgrade
/// anyway once `valid_from` passes. If the synchronizer does not commit the
/// revocation (including a synchronizer that does not support revocations),
/// the command fails and nothing is reported as revoked; the revocation is
/// idempotent there, so the operator's retry is safe.
async fn run_revoke_upgrade(
    pubkey: &VerifyingKey,
    chain_payload: &[u8],
    payload_signature: &[u8],
    rollback: bool,
    bin: &str,
) -> (bool, String) {
    if let Err(e) = verify_payload_signature(
        pubkey,
        SignedDomain::RevocationPayload,
        chain_payload,
        payload_signature,
    ) {
        return (false, e);
    }

    if let Err(e) =
        decode_canonical::<enclavia_protocol::chain::RevocationPayload>(chain_payload)
    {
        return (
            false,
            format!("chain payload is not a valid RevocationPayload: {e}"),
        );
    }

    let attestation = match build_chain_attestation(chain_payload).await {
        Ok(a) => a,
        Err(e) => return (false, format!("chain attestation failed: {e}")),
    };

    let link = ChainLink {
        id: None,
        sequence: None,
        kind: ChainLinkKind::Revocation,
        payload: chain_payload.to_vec(),
        attestation: attestation.into_bytes(),
        signature: Some(payload_signature.to_vec()),
    };

    // Once the synchronizer has committed the revocation it is permanent:
    // the link can never move the pin again. A later step failing does not
    // undo that, so its error says so; the operator only has to finish the
    // remaining steps.
    let mut durable = "";
    if let Some(trust) = synchronizer_trust() {
        let mut control_pubkey = [0u8; 65];
        control_pubkey.copy_from_slice(pubkey.to_encoded_point(false).as_bytes());
        if let Err(e) = sync_revoke::commit_revocation(trust, control_pubkey, &link).await {
            return (
                false,
                format!("synchronizer did not commit the revocation, upgrade NOT revoked: {e}"),
            );
        }
        durable = " (the synchronizer already committed the revocation: the upgrade link is \
                   revoked for good and can never move the pin; retry to finish the remaining \
                   steps)";
    } else {
        info!("storage is not pinned to a synchronizer; no revocation to commit there");
    }

    if rollback {
        let (ok, msg) = run_enclavia_crypto_revoke_upgrade(bin).await;
        if !ok {
            return (false, format!("storage rollback failed: {msg}{durable}"));
        }
        info!("storage rollback succeeded");
    }

    if let Err(e) = submit_chain_link_to_host(&link).await {
        return (false, format!("chain-host submission failed: {e}{durable}"));
    }

    (
        true,
        "revoke-upgrade completed: chain link submitted".into(),
    )
}

/// Pull a fresh CBOR creds map from the on-demand IMDS relay the backend
/// re-armed on the parent for this upgrade (a single-shot `secrets-host
/// --source imds` on vsock `AWS_CREDS_VSOCK_PORT`). Same length-prefixed
/// framing as the boot-time `enclavia-secrets-init` pull. In-memory only: the
/// `kms:Decrypt`-capable creds never touch the enclave's disk.
async fn pull_upgrade_kms_creds() -> Result<BTreeMap<String, Vec<u8>>, String> {
    // Matches `enclavia-secrets-init`'s `AWS_CREDS_HOST_PORT` and `ACK_BYTE`
    // (`0x06`, matching `secrets-host/src/main.rs`).
    const AWS_CREDS_VSOCK_PORT: u32 = 5013;
    const ACK_BYTE: u8 = 0x06;
    const MAX_PAYLOAD_BYTES: usize = 1 << 20;
    const CREDS_PULL_TIMEOUT: Duration = Duration::from_secs(10);

    let cid = enclavia_vsock::host_cid().await;
    // Bound the entire connect + read + ACK sequence so a partial host frame
    // cannot wedge the upgrade control task indefinitely.
    let bytes = tokio::time::timeout(CREDS_PULL_TIMEOUT, async {
        let mut stream =
            VsockStream::connect(tokio_vsock::VsockAddr::new(cid, AWS_CREDS_VSOCK_PORT))
                .await
                .map_err(|e| format!("vsock {cid}:{AWS_CREDS_VSOCK_PORT} connect: {e}"))?;

        // 4-byte BE length prefix, then exactly N bytes of CBOR (the host stays
        // blocked on our ack below rather than shutting down the write half).
        let mut len_buf = [0u8; 4];
        stream
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| format!("reading creds length prefix: {e}"))?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_PAYLOAD_BYTES {
            return Err(format!("creds payload length {len} out of range"));
        }
        let mut bytes = vec![0u8; len];
        stream
            .read_exact(&mut bytes)
            .await
            .map_err(|e| format!("reading creds payload: {e}"))?;
        // Ack so the single-shot relay can serve-once and exit.
        let _ = stream.write_all(&[ACK_BYTE]).await;
        Ok(bytes)
    })
    .await
    .map_err(|_| {
        format!(
            "vsock {cid}:{AWS_CREDS_VSOCK_PORT} creds pull timed out after {CREDS_PULL_TIMEOUT:?}"
        )
    })??;

    ciborium::de::from_reader(&bytes[..]).map_err(|e| format!("decoding creds CBOR: {e}"))
}

/// Validate an AWS region identifier (`^[a-z]{2}(-[a-z]+)+-[0-9]+$`).
fn is_valid_aws_region(region: &str) -> bool {
    if region.is_empty() || region.len() > 32 {
        return false;
    }
    let parts: Vec<&str> = region.split('-').collect();
    if parts.len() < 3 {
        return false;
    }
    let first = parts[0];
    let last = parts[parts.len() - 1];
    let middle = &parts[1..parts.len() - 1];
    first.len() == 2
        && first.bytes().all(|b| b.is_ascii_lowercase())
        && !last.is_empty()
        && last.bytes().all(|b| b.is_ascii_digit())
        && middle
            .iter()
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_lowercase()))
}

/// Env keys we forward from the host-pulled creds map into the
/// `enclavia-crypto` subprocess. ANY other key is rejected outright: the
/// map is host-controlled, and the subprocess honours security-critical
/// env knobs (`LUKS_CURRENT_KEY_FILE`, `NBD_DEVICE`, `CRYPTSETUP_BIN`,
/// `KMS_VSOCK_PORT`, ...), so forwarding arbitrary keys would let the
/// parent redirect the plaintext LUKS passphrase to a host-visible sink
/// (e.g. `LUKS_CURRENT_KEY_FILE=/dev/nbd0` or `/dev/console`).
const ALLOWED_CREDS_ENV: [&str; 4] = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_REGION",
];

/// Baseline env keys forwarded from `enclavia-server`'s own environment into
/// the `enclavia-crypto` subprocess after `Command::env_clear()`. Everything
/// else is scrubbed so inherited variables can never bypass `filter_creds_env`
/// or inject `LUKS_CURRENT_KEY_FILE` / `NBD_DEVICE` / `CRYPTSETUP_BIN`.
const ALLOWED_INHERITED_CRYPTO_ENV: [&str; 2] = ["PATH", "RUST_LOG"];

/// Build a scrubbed `tokio::process::Command` for `enclavia-crypto`: starts
/// from `env_clear()` and copies only [`ALLOWED_INHERITED_CRYPTO_ENV`].
fn build_enclavia_crypto_command(bin: &str) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(bin);
    command.env_clear();
    for key in ALLOWED_INHERITED_CRYPTO_ENV {
        if let Ok(val) = std::env::var(key) {
            command.env(key, val);
        }
    }
    command
}

/// Filter the host-supplied creds map down to [`ALLOWED_CREDS_ENV`],
/// fail-closed: any unexpected key (or a value that is not clean UTF-8 /
/// contains NUL, which would make `Command::env` panic, or an invalid
/// `AWS_REGION`) rejects the whole pull. Pure so the policy is unit-testable.
fn filter_creds_env(creds: &BTreeMap<String, Vec<u8>>) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::with_capacity(creds.len());
    for (k, v) in creds {
        if !ALLOWED_CREDS_ENV.contains(&k.as_str()) {
            return Err(format!(
                "creds map carries unexpected key {k:?}; refusing to inject any of it \
                 (only {ALLOWED_CREDS_ENV:?} are ever forwarded to enclavia-crypto)"
            ));
        }
        let value = String::from_utf8(v.clone())
            .map_err(|_| format!("creds value for {k} is not valid UTF-8"))?;
        if value.contains('\0') {
            return Err(format!("creds value for {k} contains a NUL byte"));
        }
        if k == "AWS_REGION" && !is_valid_aws_region(&value) {
            return Err(format!("creds value for AWS_REGION ({value:?}) is not a valid AWS region"));
        }
        out.push((k.clone(), value));
    }
    Ok(out)
}

/// On real Nitro (host CID 3), pull a fresh `kms:Decrypt`-capable creds set
/// from the on-demand relay the backend re-armed on the parent (vsock 5013)
/// and inject it (plus the `KMS_AWS_REGION` bridge) into `command`'s env.
///
/// BOTH `prepare-upgrade` and `revoke-upgrade` re-derive the current LUKS
/// passphrase via `kms:Decrypt` AFTER `init.sh` scrubbed the boot creds (the
/// workload must never see them), so both need this. Under QEMU (host CID 2)
/// the enclave talks to mock-kms and needs no creds, so this is a no-op. The
/// creds live only in the subprocess env, never on disk.
///
/// SECURITY: the map is host-controlled, so it passes through
/// [`filter_creds_env`] (strict allowlist) before touching the subprocess
/// env, and a missing `AWS_REGION` is fatal here — silently proceeding
/// would leave `KMS_AWS_REGION` unset and drop `enclavia-crypto` to its
/// plaintext mock-KMS transport on a production enclave.
async fn inject_upgrade_kms_creds(
    command: &mut tokio::process::Command,
) -> Result<(), String> {
    if enclavia_vsock::host_cid().await != 3 {
        return Ok(());
    }
    let creds = pull_upgrade_kms_creds().await?;
    let env = filter_creds_env(&creds)?;
    let mut region: Option<String> = None;
    for (k, v) in &env {
        if k == "AWS_REGION" {
            region = Some(v.clone());
        }
        command.env(k, v);
    }
    // `enclavia-crypto` selects its real-KMS transport off KMS_AWS_REGION; the
    // creds feed delivers the region under the standard name AWS_REGION. On
    // real Nitro an absent region is an error, never a silent mock fallback.
    match region {
        Some(r) if !r.trim().is_empty() => {
            command.env("KMS_AWS_REGION", r);
        }
        _ => {
            return Err(
                "creds map has no AWS_REGION on real Nitro; refusing to run enclavia-crypto \
                 without it (it would select the plaintext mock-KMS transport)"
                    .into(),
            );
        }
    }
    Ok(())
}

/// Format a failed `enclavia-crypto` subprocess into a user-visible error.
/// `enclavia-crypto` logs its fatal error via tracing to STDOUT (the
/// subscriber default), so capturing only stderr would drop the cause and
/// leave just the bare exit code. Surface the last non-empty line of either
/// stream.
fn format_enclavia_crypto_failure(subcommand: &str, output: &std::process::Output) -> String {
    let last_line = |buf: &[u8]| -> String {
        String::from_utf8_lossy(buf)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .next_back()
            .unwrap_or("")
            .to_string()
    };
    let detail: Vec<String> = [last_line(&output.stdout), last_line(&output.stderr)]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    let suffix = if detail.is_empty() {
        String::new()
    } else {
        format!(": {}", detail.join(" | "))
    };
    format!(
        "enclavia-crypto {subcommand} exited with {}{}",
        output.status, suffix
    )
}

/// Spawn `enclavia-crypto prepare-upgrade` and translate its exit status into
/// a user-visible result. The new public key is base64-encoded for the CLI;
/// the key id is passed through unchanged. `to_pcrs` (PCR0-2 of the signed
/// `UpgradePayload`'s `to` identity) is forwarded so the binary can require the NEW KMS key's
/// policy to gate `kms:Decrypt` to exactly those measurements before it seals
/// anything under the key (the upgrade-time counterpart of the boot-time
/// policy check; without it a compromised control key could seal the fresh
/// passphrase to an attacker-held key with no attestation gate at all).
async fn run_enclavia_crypto_prepare_upgrade(
    new_public_key: &[u8],
    new_key_id: &str,
    to_pcrs: &enclavia_protocol::chain::PcrsHex,
    bin: &str,
) -> (bool, String) {
    use base64::Engine as _;
    let pubkey_b64 = base64::engine::general_purpose::STANDARD.encode(new_public_key);

    let mut command = build_enclavia_crypto_command(bin);
    command.args([
        "prepare-upgrade",
        "--new-public-key",
        &pubkey_b64,
        "--new-key-id",
        new_key_id,
        "--expected-pcr0",
        &to_pcrs.pcr0,
        "--expected-pcr1",
        &to_pcrs.pcr1,
        "--expected-pcr2",
        &to_pcrs.pcr2,
    ]);

    // The re-key re-derives the CURRENT LUKS passphrase via `kms:Decrypt`
    // (`enclavia-crypto prepare-upgrade` step 2), which needs fresh KMS creds
    // on real Nitro (a no-op under QEMU).
    if let Err(e) = inject_upgrade_kms_creds(&mut command).await {
        return (false, format!("failed to pull fresh KMS creds for re-key: {e}"));
    }

    let output = match command.output().await {
        Ok(o) => o,
        Err(e) => return (false, format!("failed to spawn {bin}: {e}")),
    };

    if output.status.success() {
        (true, "prepare-upgrade completed".into())
    } else {
        (
            false,
            format_enclavia_crypto_failure("prepare-upgrade", &output),
        )
    }
}

/// Spawn `enclavia-crypto revoke-upgrade` and translate its exit status.
async fn run_enclavia_crypto_revoke_upgrade(bin: &str) -> (bool, String) {
    let mut command = build_enclavia_crypto_command(bin);
    command.arg("revoke-upgrade");

    // revoke-upgrade re-derives the current LUKS passphrase via `kms:Decrypt`
    // to authenticate `cryptsetup luksKillSlot`, exactly like prepare-upgrade,
    // so it needs the same fresh KMS creds injected (the boot creds were
    // scrubbed). Without this, revoke-upgrade fails on real Nitro with a bare
    // `kms:Decrypt` error while succeeding under QEMU's mock-kms.
    if let Err(e) = inject_upgrade_kms_creds(&mut command).await {
        return (
            false,
            format!("failed to pull fresh KMS creds for rollback: {e}"),
        );
    }

    let output = match command.output().await {
        Ok(o) => o,
        Err(e) => return (false, format!("failed to spawn {bin}: {e}")),
    };

    if output.status.success() {
        (true, "revoke-upgrade completed".into())
    } else {
        (
            false,
            format_enclavia_crypto_failure("revoke-upgrade", &output),
        )
    }
}

/// How long we wait for the workload's HTTP response before giving up on a
/// one-shot `Data` request. The connection stays open until the workload sends
/// FIN (driven by the `Connection: close` header that the SDK inserts on every
/// `Data` request, see `enclavia/src/request.rs`).
const FORWARD_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);

/// Read chunk size for the byte pump on an open stream.
const STREAM_READ_CHUNK: usize = 16 * 1024;

/// How long a dial to the workload may keep retrying `ConnectionRefused`
/// while the workload is still booting.
///
/// The enclave starts serving the control/data channels (and the launcher
/// publishes the proxy target) as soon as `enclavia-server` is up, but the
/// customer container may take much longer to bind its port: on a customer's
/// slow-booting Lightning node we measured ~20 seconds between the
/// proxy-target being published and the workload's own "Listening on
/// 0.0.0.0:3001" log line. During that window every proxied request used to
/// fail instantly with "Connection refused (os error 111)", which the proxy
/// surfaced to end users as a 502.
const WORKLOAD_STARTUP_GRACE: Duration = Duration::from_secs(60);

/// Sleep between dial attempts inside the startup grace window.
const WORKLOAD_DIAL_RETRY_INTERVAL: Duration = Duration::from_millis(250);

/// Set once the first dial to the workload succeeds. After that, a refused
/// dial means the workload crashed or closed its listener, and we fail fast
/// instead of stalling clients for up to [`WORKLOAD_STARTUP_GRACE`].
static WORKLOAD_SEEN_UP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Dial the workload, absorbing `ConnectionRefused` during startup.
///
/// While `seen_up` is still false (the workload has never been observed
/// listening), a refused dial is retried every `retry_interval` until
/// `grace` has elapsed. The first successful connect sets `seen_up`, after
/// which refused dials (and any other error kind, always) fail immediately
/// with the original error, preserving the caller's error reporting.
async fn connect_with_startup_grace(
    addr: &str,
    seen_up: &std::sync::atomic::AtomicBool,
    retry_interval: Duration,
    grace: Duration,
) -> std::io::Result<TcpStream> {
    use std::sync::atomic::Ordering;

    let deadline = tokio::time::Instant::now() + grace;
    loop {
        match TcpStream::connect(addr).await {
            Ok(stream) => {
                seen_up.store(true, Ordering::Relaxed);
                return Ok(stream);
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::ConnectionRefused
                    && !seen_up.load(Ordering::Relaxed)
                    && tokio::time::Instant::now() + retry_interval <= deadline =>
            {
                trace!(addr, "workload not listening yet, retrying dial");
                tokio::time::sleep(retry_interval).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// [`connect_with_startup_grace`] with the production constants and the
/// process-wide [`WORKLOAD_SEEN_UP`] flag.
async fn connect_to_workload(addr: &str) -> std::io::Result<TcpStream> {
    connect_with_startup_grace(
        addr,
        &WORKLOAD_SEEN_UP,
        WORKLOAD_DIAL_RETRY_INTERVAL,
        WORKLOAD_STARTUP_GRACE,
    )
    .await
}

/// Commands handed from the per-connection handler to a per-stream pump after
/// the initial `OpenStream` request: extra bytes to write into the TCP, or a
/// close signal.
enum StreamCommand {
    /// Bytes to write, holding their share of [`STREAM_QUEUE_BUDGET`] until
    /// written or dropped.
    Data(Vec<u8>, SemaphorePermit<'static>),
    Close(StreamHalf),
}

/// Cap on client bytes queued for workload streams across the whole server.
/// Each stream queues up to `MAX_IN_FLIGHT` frames and a connection can hold
/// `MAX_IN_FLIGHT` streams, so without a shared cap clients stalled on a slow
/// workload could queue gigabytes. A full budget makes `StreamData` wait (the
/// same backpressure as a full stream queue), it does not drop data.
const STREAM_QUEUE_BUDGET_BYTES: usize = 16 * 1024 * 1024;
const _: () = assert!(STREAM_QUEUE_BUDGET_BYTES >= MAX_PAYLOAD_SIZE);
static STREAM_QUEUE_BUDGET: Semaphore = Semaphore::const_new(STREAM_QUEUE_BUDGET_BYTES);

/// One-shot forward of a `Data` request: write the payload, read until EOF (or
/// timeout), and return the full response as a single buffer.
///
/// We deliberately do NOT half-close the write side after sending the request,
/// even though it's the textbook "I'm done sending" signal. Uvicorn's
/// asyncio-based HTTP/1.1 protocol handler interprets the FIN arriving on its
/// read side as "peer gone, abort" and closes the connection without
/// dispatching the request, even when the request was fully buffered and
/// `Connection: close` was set (confirmed against a customer enclave running
/// nutshell-mint and against a minimal FastAPI/uvicorn reproduction). We rely
/// instead on the client-supplied `Connection: close` header to make the
/// workload close after responding; `read_to_end` returns once the workload
/// sends its FIN.
async fn forward_to_container(container_addr: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut stream = connect_to_workload(container_addr)
        .await
        .map_err(|e| e.to_string())?;
    stream.write_all(payload).await.map_err(|e| e.to_string())?;

    let mut response = Vec::new();
    // A one-shot `ServerMessage::Data` must fit inside a single Noise message
    // (`MAX_NOISE_PLAINTEXT`). Cap the read here so an oversized or runaway
    // workload response cannot OOM the enclave before `CborWriter::send`
    // rejects it as `FrameTooLarge`.
    let cap = enclavia_protocol::MAX_NOISE_PLAINTEXT as u64 + 1;
    let mut limited = stream.take(cap);
    tokio::time::timeout(FORWARD_RESPONSE_TIMEOUT, limited.read_to_end(&mut response))
        .await
        .map_err(|_| {
            format!(
                "workload did not respond within {}s; if it is an HTTP/1.1 keep-alive server, ensure clients send `Connection: close`",
                FORWARD_RESPONSE_TIMEOUT.as_secs()
            )
        })?
        .map_err(|e| e.to_string())?;
    if response.len() > enclavia_protocol::MAX_NOISE_PLAINTEXT {
        return Err(format!(
            "workload response too large for one-shot Data (exceeded {} bytes); use a stream (OpenStream) for large exchanges",
            enclavia_protocol::MAX_NOISE_PLAINTEXT
        ));
    }
    Ok(response)
}

/// Open a bidirectional byte pipe to the workload for an `OpenStream` request.
/// Write the initial payload, then pump bytes both ways until either side
/// closes. Every workload->client read becomes `ServerMessage::StreamData`;
/// every `ClientMessage::StreamData` is written to the TCP. `StreamClose` is
/// emitted on workload-side EOF; client-side `StreamClose{Write}` is mapped
/// to TCP `shutdown(WRITE)`.
///
/// The server treats the payload and the response as opaque bytes — no HTTP
/// parsing — so a future non-Rust frontend (an nginx C module, a WASM SDK)
/// can implement the client side without dragging in `httparse`. Any
/// `101 Switching Protocols` detection lives entirely in the SDK.
///
/// Same no-write-half-close behavior as `forward_to_container`: WebSocket
/// upgrades don't send `Connection: close`, but uvicorn's reaction to a FIN
/// arriving on the request side is severe enough that we don't risk it.
async fn pump_bidirectional(
    id: u64,
    container_addr: &str,
    initial_payload: Vec<u8>,
    response_tx: mpsc::Sender<ServerMessage>,
    mut cmd_rx: mpsc::Receiver<StreamCommand>,
) {
    let tcp = match connect_to_workload(container_addr).await {
        Ok(s) => s,
        Err(e) => {
            let _ = response_tx
                .send(ServerMessage::Error {
                    id,
                    message: e.to_string(),
                })
                .await;
            return;
        }
    };
    let (mut tcp_r, mut tcp_w) = tokio::io::split(tcp);

    if let Err(e) = tcp_w.write_all(&initial_payload).await {
        let _ = response_tx
            .send(ServerMessage::Error {
                id,
                message: e.to_string(),
            })
            .await;
        return;
    }

    let mut buf = vec![0u8; STREAM_READ_CHUNK];
    let mut workload_eof = false;
    loop {
        tokio::select! {
            read = tcp_r.read(&mut buf), if !workload_eof => {
                match read {
                    Ok(0) => {
                        let _ = response_tx
                            .send(ServerMessage::StreamClose { id })
                            .await;
                        workload_eof = true;
                    }
                    Ok(n) => {
                        if response_tx
                            .send(ServerMessage::StreamData { id, payload: buf[..n].to_vec() })
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = response_tx
                            .send(ServerMessage::Error { id, message: e.to_string() })
                            .await;
                        return;
                    }
                }
            }

            cmd = cmd_rx.recv() => {
                match cmd {
                    // The budget permit is released once the bytes are written.
                    Some(StreamCommand::Data(bytes, _permit)) => {
                        if let Err(e) = tcp_w.write_all(&bytes).await {
                            let _ = response_tx
                                .send(ServerMessage::Error { id, message: e.to_string() })
                                .await;
                            return;
                        }
                    }
                    Some(StreamCommand::Close(StreamHalf::Write)) => {
                        let _ = tcp_w.shutdown().await;
                    }
                    Some(StreamCommand::Close(StreamHalf::Both)) | None => {
                        return;
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SessionTimeouts {
    client_idle: Duration,
    stream_idle: Duration,
    write: Duration,
    writer_drain: Duration,
}

impl Default for SessionTimeouts {
    fn default() -> Self {
        Self {
            client_idle: CLIENT_IDLE_TIMEOUT,
            stream_idle: STREAM_IDLE_TIMEOUT,
            write: WRITE_TIMEOUT,
            writer_drain: WRITER_DRAIN_TIMEOUT,
        }
    }
}

#[instrument(skip(stream, container_addr, control_pubkey, nonce))]
async fn handle_client<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    kind: ChannelKind,
    container_addr: String,
    control_pubkey: Option<Arc<VerifyingKey>>,
    nonce: ControlNonce,
    crypto_bin: Arc<String>,
    min_upgrade_delay_secs: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    handle_client_with_timeouts(
        stream,
        kind,
        container_addr,
        control_pubkey,
        nonce,
        crypto_bin,
        min_upgrade_delay_secs,
        SessionTimeouts::default(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_client_with_timeouts<
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
>(
    stream: S,
    kind: ChannelKind,
    container_addr: String,
    control_pubkey: Option<Arc<VerifyingKey>>,
    nonce: ControlNonce,
    crypto_bin: Arc<String>,
    min_upgrade_delay_secs: u64,
    timeouts: SessionTimeouts,
) -> Result<(), Box<dyn std::error::Error>> {
    info!(?kind, "Client connected, performing handshake");

    let (transport, handshake_hash) =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, perform_cbor_handshake_as_responder(stream))
            .await
            .map_err(|_| format!("client handshake timed out after {HANDSHAKE_TIMEOUT:?}"))??;
    info!("Handshake completed successfully");

    // Split the Noise+CBOR transport into independent read and write halves.
    // A dedicated writer task drains `response_rx` so the reader loop can never
    // self-deadlock on a full `response_tx`, and `reader.receive()` is never
    // multiplexed in a `select!` that could cancel it mid-frame after reading
    // the 4-byte length prefix.
    let (mut reader, mut writer) = transport.into_split();
    let (response_tx, mut response_rx) = mpsc::channel::<ServerMessage>(MAX_IN_FLIGHT);
    let (writer_done_tx, mut writer_done_rx) = tokio::sync::oneshot::channel::<()>();

    // Bidirectional activity clock (milliseconds since `session_start`). Both
    // inbound messages and completed outbound writes advance it so active
    // server-push streams (SSE / receive-only WebSockets) are not killed by
    // client silence, while truly idle sessions still time out.
    let session_start = tokio::time::Instant::now();
    let last_activity_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let writer_activity = Arc::clone(&last_activity_ms);

    let write_timeout = timeouts.write;
    let writer_task = tokio::spawn(async move {
        while let Some(response) = response_rx.recv().await {
            let too_large = match tokio::time::timeout(write_timeout, writer.send(&response)).await
            {
                Ok(Ok(())) => {
                    writer_activity.store(
                        session_start.elapsed().as_millis() as u64,
                        std::sync::atomic::Ordering::Relaxed,
                    );
                    continue;
                }
                Ok(Err(e)) => match e.downcast_ref::<FrameTooLarge>() {
                    Some(too_large) => *too_large,
                    None => {
                        warn!(error = %e, "Failed to send response, tearing down session");
                        break;
                    }
                },
                Err(_elapsed) => {
                    warn!(
                        timeout_secs = write_timeout.as_secs(),
                        "Client write timed out (stalled reader), tearing down session"
                    );
                    break;
                }
            };
            let Some(id) = reply_id(&response) else {
                warn!(error = %too_large, "Dropped an unsendable reply");
                continue;
            };
            warn!(id, error = %too_large, "Reply too large for one message, failing the request");
            let error = ServerMessage::Error {
                id,
                message: format!(
                    "reply too large for one message ({too_large}); use a stream (OpenStream) for large exchanges"
                ),
            };
            match tokio::time::timeout(write_timeout, writer.send(&error)).await {
                Ok(Ok(())) => {
                    writer_activity.store(
                        session_start.elapsed().as_millis() as u64,
                        std::sync::atomic::Ordering::Relaxed,
                    );
                }
                Ok(Err(e)) => {
                    warn!(error = %e, "Failed to send FrameTooLarge error reply, tearing down session");
                    break;
                }
                Err(_elapsed) => {
                    warn!(
                        timeout_secs = write_timeout.as_secs(),
                        "Timed out sending FrameTooLarge error reply, tearing down session"
                    );
                    break;
                }
            }
        }
        let _ = writer_done_tx.send(());
    });

    let in_flight = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
    // Every per-request task and stream pump belongs to this session and is
    // aborted when it ends. A pump blocked writing to a workload that stopped
    // reading would otherwise keep its socket, queued bytes and permit forever.
    let mut tasks = tokio::task::JoinSet::new();
    let streams: Arc<std::sync::Mutex<HashMap<u64, mpsc::Sender<StreamCommand>>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let mut session_err: Option<String> = None;

    // Helper: compute the current idle deadline from `last_activity_ms` and
    // whether any stream or in-flight request is currently active.
    let current_deadline = |streams: &std::sync::Mutex<HashMap<u64, mpsc::Sender<StreamCommand>>>,
                            in_flight: &Semaphore| {
        let active = !streams.lock().unwrap().is_empty()
            || in_flight.available_permits() < MAX_IN_FLIGHT;
        let idle = if active {
            timeouts.stream_idle
        } else {
            timeouts.client_idle
        };
        let last_ms = last_activity_ms.load(std::sync::atomic::Ordering::Relaxed);
        (session_start + Duration::from_millis(last_ms) + idle, idle)
    };

    'session: loop {
        // Pin `reader.receive()` once per message so checking/extending the
        // bidirectional idle deadline NEVER cancels `reader.receive()`
        // mid-frame (preventing length-prefix desync).
        let read_fut = reader.receive::<ClientMessage>();
        tokio::pin!(read_fut);

        let msg = loop {
            let (deadline, idle_timeout) = current_deadline(&streams, &in_flight);
            tokio::select! {
                _ = &mut writer_done_rx => {
                    warn!("Writer task ended, closing client connection");
                    break 'session;
                }
                res = &mut read_fut => {
                    match res {
                        Ok(msg) => break msg,
                        Err(e) => {
                            warn!("Error receiving message, closing connection: {}", e);
                            break 'session;
                        }
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    // Re-check against the latest activity timestamp: outbound
                    // stream traffic (or a newly opened stream/request) may
                    // have pushed the deadline forward since `sleep_until` was
                    // armed.
                    let (refreshed, _) = current_deadline(&streams, &in_flight);
                    if tokio::time::Instant::now() < refreshed {
                        continue;
                    }
                    warn!(
                        timeout_secs = idle_timeout.as_secs(),
                        "Client idle timeout, closing connection"
                    );
                    break 'session;
                }
            }
        };

        last_activity_ms.store(
            session_start.elapsed().as_millis() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        // Reap finished tasks so the set only holds live ones.
        while tasks.try_join_next().is_some() {}

        // NEVER log the message body: Data/OpenStream/StreamData
        // carry the decrypted customer traffic (HTTP requests with
        // credentials), and this log goes to the enclave console,
        // which the host can read. Variant + ids + lengths only.
        trace!(summary = %client_message_summary(&msg), "Received message from client");

        // Channel gating (#47 hardening). Control messages are
        // only accepted on the host-only control listener; the control
        // listener never proxies bytes to the container.
        let allowed = !matches!(
            (&msg, kind),
            (
                ClientMessage::GetControlNonce | ClientMessage::Control { .. },
                ChannelKind::Public,
            ) | (
                ClientMessage::Data { .. }
                    | ClientMessage::OpenStream { .. }
                    | ClientMessage::StreamData { .. }
                    | ClientMessage::StreamClose { .. },
                ChannelKind::Control,
            )
        );
        if !allowed {
            warn!(?kind, "message variant not allowed on this channel, closing");
            let _ = tokio::time::timeout(
                timeouts.write,
                response_tx.send(ServerMessage::ControlResult {
                    success: false,
                    message: format!(
                        "message not accepted on the {} channel",
                        match kind {
                            ChannelKind::Public => "public",
                            ChannelKind::Control => "control",
                        }
                    ),
                }),
            )
            .await;
            break 'session;
        }

        match msg {
            ClientMessage::RequestAttestation => {
                let control_nonce = *nonce.lock().await;
                let hs_hash = handshake_hash.clone();
                let attestation_res = tokio::task::spawn_blocking(move || {
                    attestation::session_attestation(&hs_hash, &control_nonce)
                })
                .await;
                let attestation_data = match attestation_res {
                    Ok(Ok(data)) => data,
                    Ok(Err(e)) => {
                        error!(error = %e, "Session attestation failed, closing connection");
                        session_err = Some(e.to_string());
                        break 'session;
                    }
                    Err(e) => {
                        error!(error = %e, "Session attestation task panicked, closing connection");
                        session_err = Some(format!("session attestation task panicked: {e}"));
                        break 'session;
                    }
                };
                let response = ServerMessage::Attestation {
                    data: attestation_data,
                    control_nonce,
                };
                if !send_bounded(&response_tx, response, timeouts.write).await {
                    warn!("Writer task closed or timed out while sending attestation response");
                    break 'session;
                }
            }
            ClientMessage::GetControlNonce => {
                let control_nonce = *nonce.lock().await;
                let response = ServerMessage::ControlNonce {
                    nonce: control_nonce,
                };
                if !send_bounded(&response_tx, response, timeouts.write).await {
                    warn!("Writer task closed or timed out while sending ControlNonce response");
                    break 'session;
                }
            }
            ClientMessage::Control { payload, signature } => {
                let (success, message) = handle_control(
                    &payload,
                    &signature,
                    control_pubkey.as_deref(),
                    &nonce,
                    crypto_bin.as_str(),
                    min_upgrade_delay_secs,
                )
                .await;
                if !success {
                    warn!(message = %message, "Control command rejected");
                }
                let response = ServerMessage::ControlResult { success, message };
                if !send_bounded(&response_tx, response, timeouts.write).await {
                    warn!("Writer task closed or timed out while sending control result");
                    break 'session;
                }
            }
            ClientMessage::Data { id, payload } => {
                if payload.len() > MAX_PAYLOAD_SIZE {
                    warn!(id, size = payload.len(), max = MAX_PAYLOAD_SIZE, "Payload exceeds size limit");
                    if !send_bounded(
                        &response_tx,
                        ServerMessage::Error {
                            id,
                            message: "payload too large".into(),
                        },
                        timeouts.write,
                    )
                    .await
                    {
                        break 'session;
                    }
                    continue;
                }

                let permit = tokio::select! {
                    _ = &mut writer_done_rx => {
                        warn!("Writer task ended while awaiting in-flight permit");
                        break 'session;
                    }
                    res = tokio::time::timeout(timeouts.write, in_flight.clone().acquire_owned()) => {
                        match res {
                            Ok(Ok(p)) => p,
                            Ok(Err(_)) => break 'session,
                            Err(_) => {
                                warn!("Timed out waiting for in-flight slot, closing connection");
                                break 'session;
                            }
                        }
                    }
                };
                let tx = response_tx.clone();
                let addr = container_addr.clone();

                tasks.spawn(async move {
                    let response = match forward_to_container(&addr, &payload).await {
                        Ok(response_bytes) => ServerMessage::Data {
                            id,
                            payload: response_bytes,
                        },
                        Err(e) => {
                            error!(id, error = %e, "Failed to forward to container");
                            ServerMessage::Error { id, message: e }
                        }
                    };
                    let _ = tx.send(response).await;
                    drop(permit);
                });
            }
            ClientMessage::OpenStream { id, payload } => {
                if payload.len() > MAX_PAYLOAD_SIZE {
                    warn!(id, size = payload.len(), max = MAX_PAYLOAD_SIZE, "OpenStream payload exceeds size limit");
                    if !send_bounded(
                        &response_tx,
                        ServerMessage::Error {
                            id,
                            message: "payload too large".into(),
                        },
                        timeouts.write,
                    )
                    .await
                    {
                        break 'session;
                    }
                    continue;
                }

                // Reject duplicate active stream ids rather than overwriting
                // the map entry and orphaning the earlier pump task.
                if streams.lock().unwrap().contains_key(&id) {
                    warn!(id, "Duplicate OpenStream id rejected");
                    if !send_bounded(
                        &response_tx,
                        ServerMessage::Error {
                            id,
                            message: "duplicate stream id".into(),
                        },
                        timeouts.write,
                    )
                    .await
                    {
                        break 'session;
                    }
                    continue;
                }

                let permit = tokio::select! {
                    _ = &mut writer_done_rx => {
                        warn!("Writer task ended while awaiting stream permit");
                        break 'session;
                    }
                    res = tokio::time::timeout(timeouts.write, in_flight.clone().acquire_owned()) => {
                        match res {
                            Ok(Ok(p)) => p,
                            Ok(Err(_)) => break 'session,
                            Err(_) => {
                                warn!("Timed out waiting for stream slot, closing connection");
                                break 'session;
                            }
                        }
                    }
                };
                let tx = response_tx.clone();
                let addr = container_addr.clone();

                let (cmd_tx, cmd_rx) = mpsc::channel::<StreamCommand>(MAX_IN_FLIGHT);
                let inserted = {
                    let mut map = streams.lock().unwrap();
                    if let std::collections::hash_map::Entry::Vacant(entry) = map.entry(id) {
                        entry.insert(cmd_tx);
                        true
                    } else {
                        false
                    }
                };
                if !inserted {
                    drop(permit);
                    if !send_bounded(
                        &response_tx,
                        ServerMessage::Error {
                            id,
                            message: "duplicate stream id".into(),
                        },
                        timeouts.write,
                    )
                    .await
                    {
                        break 'session;
                    }
                    continue;
                }
                let streams_for_reap = Arc::clone(&streams);

                tasks.spawn(async move {
                    pump_bidirectional(id, &addr, payload, tx, cmd_rx).await;
                    streams_for_reap.lock().unwrap().remove(&id);
                    drop(permit);
                });
            }
            ClientMessage::StreamData { id, payload } => {
                let maybe_tx = streams.lock().unwrap().get(&id).cloned();
                match maybe_tx {
                    Some(tx) => {
                        if payload.len() > MAX_PAYLOAD_SIZE {
                            warn!(id, size = payload.len(), max = MAX_PAYLOAD_SIZE, "StreamData payload exceeds size limit");
                            if !send_bounded(
                                &response_tx,
                                ServerMessage::Error {
                                    id,
                                    message: "payload too large".into(),
                                },
                                timeouts.write,
                            )
                            .await
                            {
                                break 'session;
                            }
                            continue;
                        }
                        // Size checked above, so it fits in u32 and in the budget.
                        let queue = async {
                            let permit = STREAM_QUEUE_BUDGET
                                .acquire_many(payload.len() as u32)
                                .await
                                .expect("STREAM_QUEUE_BUDGET is never closed");
                            tx.send(StreamCommand::Data(payload, permit)).await
                        };
                        match tokio::time::timeout(timeouts.write, queue).await {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) => {
                                streams.lock().unwrap().remove(&id);
                            }
                            Err(_) => {
                                warn!(id, "Timed out forwarding StreamData to stalled workload, closing stream");
                                streams.lock().unwrap().remove(&id);
                                if !send_bounded(
                                    &response_tx,
                                    ServerMessage::Error {
                                        id,
                                        message: "stream write timed out".into(),
                                    },
                                    timeouts.write,
                                )
                                .await
                                {
                                    break 'session;
                                }
                            }
                        }
                    }
                    None => {
                        warn!(id, "Received StreamData for unknown stream id");
                        if !send_bounded(
                            &response_tx,
                            ServerMessage::Error {
                                id,
                                message: "unknown stream id".into(),
                            },
                            timeouts.write,
                        )
                        .await
                        {
                            break 'session;
                        }
                    }
                }
            }
            ClientMessage::StreamClose { id, half } => {
                let maybe_tx = if matches!(half, StreamHalf::Both) {
                    streams.lock().unwrap().remove(&id)
                } else {
                    streams.lock().unwrap().get(&id).cloned()
                };
                if let Some(tx) = maybe_tx {
                    match tokio::time::timeout(
                        timeouts.write,
                        tx.send(StreamCommand::Close(half)),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) | Err(_) => {
                            streams.lock().unwrap().remove(&id);
                        }
                    }
                }
            }
        }
    }

    // Close all active stream command channels so pumps exit promptly, then
    // drop `response_tx` and allow the writer task a bounded window to drain
    // any final message (such as a channel-gating rejection) before aborting
    // it so a stalled reader can never hold an admission permit indefinitely.
    streams.lock().unwrap().clear();
    tasks.abort_all();
    drop(response_tx);
    let mut writer_task = writer_task;
    if tokio::time::timeout(timeouts.writer_drain, &mut writer_task)
        .await
        .is_err()
    {
        warn!(
            timeout_secs = timeouts.writer_drain.as_secs(),
            "Writer task did not drain in time, aborting"
        );
        writer_task.abort();
    }

    match session_err {
        Some(e) => Err(e.into()),
        None => Ok(()),
    }
}

async fn send_bounded(
    tx: &mpsc::Sender<ServerMessage>,
    msg: ServerMessage,
    timeout: Duration,
) -> bool {
    matches!(tokio::time::timeout(timeout, tx.send(msg)).await, Ok(Ok(())))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .init();

    let args: Vec<String> = std::env::args().collect();
    let container_addr = {
        let mut addr = DEFAULT_CONTAINER_ADDR.to_string();
        let mut iter = args.iter().skip(1);
        while let Some(arg) = iter.next() {
            if arg == "--container-addr" {
                if let Some(val) = iter.next() {
                    addr = val.clone();
                }
            }
        }
        addr
    };

    let max_clients = max_concurrent_clients();
    let semaphore = Arc::new(Semaphore::new(max_clients));

    let server_config = match config::load(Path::new(config::CONFIG_PATH)) {
        Ok(c) => c,
        Err(e) if e.is::<config::BuildFlavourMismatch>() => {
            error!(error = %e, "refusing to start");
            std::process::exit(1);
        }
        Err(e) => {
            warn!(error = %e, "Failed to load enclavia config, control channel will be disabled");
            config::ServerConfig::default()
        }
    };
    let control_pubkey = server_config.control_public_key.map(Arc::new);
    let min_upgrade_delay_secs = server_config.min_upgrade_delay_secs;
    let synchronizer_enabled = server_config.synchronizer.is_some();
    let _ = SYNCHRONIZER.set(server_config.synchronizer);
    let nonce: ControlNonce = Arc::new(Mutex::new(fresh_nonce()));
    // The re-key binary path is a fixed, compiled-in constant: it receives
    // the freshly injected KMS creds and drives the LUKS re-key, so it must
    // come from the measured rootfs and never from a host-influenceable
    // env var (same trust-anchor contract as /etc/enclavia/config.json).
    let crypto_bin = Arc::new("/bin/enclavia-crypto".to_string());

    info!(
        container = %container_addr,
        max_clients,
        control_enabled = control_pubkey.is_some(),
        min_upgrade_delay_secs,
        synchronizer_enabled,
        crypto_bin = %crypto_bin,
        "Starting enclavia server",
    );

    let public_listener = VsockListener::bind(tokio_vsock::VsockAddr::new(VSOCK_CID, VSOCK_PORT))?;
    info!(
        "Server listening on vsock port: {} (CID: {})",
        VSOCK_PORT, VSOCK_CID
    );
    let control_listener =
        VsockListener::bind(tokio_vsock::VsockAddr::new(VSOCK_CID, CONTROL_VSOCK_PORT))?;
    info!(
        "Control channel listening on vsock port: {} (CID: {})",
        CONTROL_VSOCK_PORT, VSOCK_CID
    );

    // The control channel gets its own small admission semaphore: a
    // public connection flood must not be able to starve the backend's
    // control dispatch out of a permit.
    let control_semaphore = Arc::new(Semaphore::new(MAX_CONTROL_CLIENTS));

    let public_task = tokio::spawn(accept_loop(
        public_listener,
        ChannelKind::Public,
        container_addr.clone(),
        semaphore,
        control_pubkey.clone(),
        Arc::clone(&nonce),
        Arc::clone(&crypto_bin),
        min_upgrade_delay_secs,
    ));
    let control_task = tokio::spawn(accept_loop(
        control_listener,
        ChannelKind::Control,
        container_addr,
        control_semaphore,
        control_pubkey,
        nonce,
        crypto_bin,
        min_upgrade_delay_secs,
    ));

    // Both loops run forever; if either task exits the server is in an
    // unrecoverable state and should die loudly so init restarts it.
    let (a, b) = tokio::join!(public_task, control_task);
    a?;
    b?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn accept_loop(
    listener: VsockListener,
    kind: ChannelKind,
    container_addr: String,
    semaphore: Arc<Semaphore>,
    control_pubkey: Option<Arc<VerifyingKey>>,
    nonce: ControlNonce,
    crypto_bin: Arc<String>,
    min_upgrade_delay_secs: u64,
) {
    loop {
        // Acquire the admission permit BEFORE accepting or spawning so an
        // incoming flood cannot spawn unbounded tasks or exhaust FDs while
        // waiting on the semaphore.
        let permit = match semaphore.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => {
                error!(?kind, "Admission semaphore closed, stopping accept loop");
                return;
            }
        };
        match listener.accept().await {
            Ok((stream, _)) => {
                let addr = container_addr.clone();
                let pubkey = control_pubkey.clone();
                let nonce = Arc::clone(&nonce);
                let crypto = Arc::clone(&crypto_bin);
                tokio::spawn(async move {
                    let _permit = permit;
                    info!(?kind, "Client admitted (permit acquired)");
                    if let Err(e) = handle_client(
                        stream,
                        kind,
                        addr,
                        pubkey,
                        nonce,
                        crypto,
                        min_upgrade_delay_secs,
                    )
                    .await
                    {
                        error!(error = %e, "Error handling client");
                    }
                });
            }
            Err(e) => {
                drop(permit);
                error!(?kind, error = %e, "Error accepting connection");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! Tests for the signed Control channel: signature verification,
    //! single-use nonce semantics, malformed input handling, and dispatch
    //! to an enclavia-crypto subprocess (stubbed with `true`/`false`).
    //!
    //! Chain-host submission will fail in these tests (no daemon running);
    //! tests that check the full happy-path would need an in-process mock
    //! chain-host. The nonce rotation and rejection paths don't need it.
    use super::*;
    use enclavia_protocol::ControlCommand;
    use enclavia_protocol::signing::SignedDomain;
    use p256::ecdsa::SigningKey;

    pub(super) fn fixed_pair() -> (SigningKey, VerifyingKey) {
        // Deterministic 32-byte scalar in (0, n). Seeds with `i+1` so
        // the first byte is 1 — guarantees a non-zero scalar that is
        // also far below the P-256 group order (n is just under 2^256;
        // any value with high byte < 0xff is safely below).
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let sk = SigningKey::from_slice(&seed).expect("non-zero seed yields a valid scalar");
        let pk = *sk.verifying_key();
        (sk, pk)
    }

    /// The 64-byte raw r||s signature (#47) over `msg` in `domain`.
    fn sign_raw(sk: &SigningKey, domain: SignedDomain, msg: &[u8]) -> Vec<u8> {
        enclavia_protocol::signing::sign_control(sk, domain, msg).to_vec()
    }

    fn cbor_encode<T: serde::Serialize>(v: &T) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(v, &mut out).unwrap();
        out
    }

    fn sample_upgrade_payload(nonce_seed: u8) -> Vec<u8> {
        use enclavia_protocol::chain::UpgradePayload;
        use enclavia_protocol::pin_identity::{PinIdentity, ZERO_USER_PCRS};
        let identity = PinIdentity::new([[0xaa; 48], [0xbb; 48], [0xcc; 48]], ZERO_USER_PCRS);
        let payload = UpgradePayload {
            enclave_id: uuid::Uuid::new_v4(),
            from: identity.clone(),
            to: identity,
            image_digest: "sha256:test".into(),
            valid_from: chrono::Utc::now() + chrono::Duration::days(1),
            valid_until: (chrono::Utc::now() + chrono::Duration::days(1)) + chrono::Duration::days(7),
            issued_at: chrono::Utc::now(),
            nonce: vec![nonce_seed; 32],
        };
        let mut out = Vec::new();
        ciborium::into_writer(&payload, &mut out).unwrap();
        out
    }

    fn sample_revocation_payload(nonce_seed: u8) -> Vec<u8> {
        use enclavia_protocol::chain::RevocationPayload;
        let payload = RevocationPayload {
            enclave_id: uuid::Uuid::new_v4(),
            revokes: uuid::Uuid::new_v4(),
            issued_at: chrono::Utc::now(),
            nonce: vec![nonce_seed; 32],
            revokes_link: [nonce_seed; 32],
        };
        let mut out = Vec::new();
        ciborium::into_writer(&payload, &mut out).unwrap();
        out
    }

    fn make_prepare_upgrade_command(
        nonce: [u8; 32],
        sk: &SigningKey,
        chain_payload: Vec<u8>,
        rekey: Option<RekeyParams>,
    ) -> Vec<u8> {
        let payload_signature = sign_raw(sk, SignedDomain::UpgradePayload, &chain_payload);
        cbor_encode(&ControlCommand::PrepareUpgrade {
            payload: chain_payload,
            payload_signature,
            rekey,
            nonce,
        })
    }

    fn make_revoke_upgrade_command(
        nonce: [u8; 32],
        sk: &SigningKey,
        chain_payload: Vec<u8>,
        rollback: bool,
    ) -> Vec<u8> {
        let payload_signature = sign_raw(sk, SignedDomain::RevocationPayload, &chain_payload);
        cbor_encode(&ControlCommand::RevokeUpgrade {
            payload: chain_payload,
            payload_signature,
            rollback,
            nonce,
        })
    }

    #[tokio::test]
    async fn rejects_when_no_control_key_configured() {
        let nonce_value = [42u8; 32];
        let nonce: ControlNonce = Arc::new(Mutex::new(nonce_value));
        let (sk, _) = fixed_pair();
        let chain_payload = sample_upgrade_payload(0x01);
        let payload = make_prepare_upgrade_command(nonce_value, &sk, chain_payload, None);
        let signature = sign_raw(&sk, SignedDomain::ControlCommand, &payload);

        let (ok, msg) = handle_control(&payload, &signature, None, &nonce, "true", 0).await;
        assert!(!ok, "msg = {msg}");
        assert!(msg.contains("control channel disabled"), "msg = {msg}");
        // Nonce is still rotated even without a configured key — leakage of
        // the failure path must not let an attacker pin the nonce.
        assert_ne!(*nonce.lock().await, nonce_value);
    }

    #[tokio::test]
    async fn rejects_bad_signature_length() {
        let nonce_value = [1u8; 32];
        let nonce: ControlNonce = Arc::new(Mutex::new(nonce_value));
        let (sk, pk) = fixed_pair();
        let chain_payload = sample_upgrade_payload(0x02);
        let payload = make_prepare_upgrade_command(nonce_value, &sk, chain_payload, None);

        let (ok, msg) = handle_control(&payload, &[0u8; 5], Some(&pk), &nonce, "true", 0).await;
        assert!(!ok);
        assert!(msg.contains("64 bytes"), "msg = {msg}");
    }

    #[tokio::test]
    async fn rejects_invalid_signature() {
        let nonce_value = [1u8; 32];
        let nonce: ControlNonce = Arc::new(Mutex::new(nonce_value));
        let (_, pk) = fixed_pair();
        // Sign the payload with a DIFFERENT key.
        let mut wrong_seed = [0u8; 32];
        for (i, b) in wrong_seed.iter_mut().enumerate() {
            *b = (i + 2) as u8;
        }
        let wrong_sk = SigningKey::from_slice(&wrong_seed).unwrap();
        let chain_payload = sample_upgrade_payload(0x03);
        let payload = make_prepare_upgrade_command(nonce_value, &wrong_sk, chain_payload, None);
        let signature = sign_raw(&wrong_sk, SignedDomain::ControlCommand, &payload);

        let (ok, msg) = handle_control(&payload, &signature, Some(&pk), &nonce, "true", 0).await;
        assert!(!ok);
        assert!(msg.contains("signature verification"), "msg = {msg}");
    }

    /// Each signature counts only in its own domain: an envelope signed as
    /// a payload, or an inner payload signed as a revocation, is refused.
    #[tokio::test]
    async fn rejects_signatures_from_another_domain() {
        let nonce_value = [0x51u8; 32];
        let nonce: ControlNonce = Arc::new(Mutex::new(nonce_value));
        let (sk, pk) = fixed_pair();
        let cmd = make_prepare_upgrade_command(nonce_value, &sk, sample_upgrade_payload(0x0a), None);
        let signature = sign_raw(&sk, SignedDomain::UpgradePayload, &cmd);
        let (ok, msg) = handle_control(&cmd, &signature, Some(&pk), &nonce, "true", 0).await;
        assert!(!ok);
        assert!(msg.contains("signature verification"), "msg = {msg}");

        let server_nonce = *nonce.lock().await;
        let chain_payload = sample_upgrade_payload(0x0b);
        let cmd = cbor_encode(&ControlCommand::PrepareUpgrade {
            payload_signature: sign_raw(&sk, SignedDomain::RevocationPayload, &chain_payload),
            payload: chain_payload,
            rekey: None,
            nonce: server_nonce,
        });
        let signature = sign_raw(&sk, SignedDomain::ControlCommand, &cmd);
        let (ok, msg) = handle_control(&cmd, &signature, Some(&pk), &nonce, "true", 0).await;
        assert!(!ok);
        assert!(msg.contains("payload_signature does not verify"), "msg = {msg}");
    }

    /// A correctly signed command that is not the canonical encoding of
    /// what it decodes to is refused before it is executed.
    #[tokio::test]
    async fn rejects_non_canonical_command() {
        let nonce_value = [0x52u8; 32];
        let nonce: ControlNonce = Arc::new(Mutex::new(nonce_value));
        let (sk, pk) = fixed_pair();
        let mut cmd =
            make_prepare_upgrade_command(nonce_value, &sk, sample_upgrade_payload(0x0c), None);
        cmd.push(0x00);
        let signature = sign_raw(&sk, SignedDomain::ControlCommand, &cmd);
        let (ok, msg) = handle_control(&cmd, &signature, Some(&pk), &nonce, "true", 0).await;
        assert!(!ok);
        assert!(msg.contains("malformed payload"), "msg = {msg}");
    }

    #[tokio::test]
    async fn rejects_malformed_payload() {
        let nonce_value = [7u8; 32];
        let nonce: ControlNonce = Arc::new(Mutex::new(nonce_value));
        let (sk, pk) = fixed_pair();
        let bogus = b"\xff\xff\xff not cbor".to_vec();
        let signature = sign_raw(&sk, SignedDomain::ControlCommand, &bogus);

        let (ok, msg) = handle_control(&bogus, &signature, Some(&pk), &nonce, "true", 0).await;
        assert!(!ok);
        assert!(msg.contains("malformed payload"), "msg = {msg}");
    }

    #[tokio::test]
    async fn rejects_stale_nonce() {
        let server_nonce = [9u8; 32];
        let nonce: ControlNonce = Arc::new(Mutex::new(server_nonce));
        let (sk, pk) = fixed_pair();

        // Sign a payload bearing the *wrong* nonce — server must reject it.
        let chain_payload = sample_upgrade_payload(0x04);
        let payload = make_prepare_upgrade_command([0u8; 32], &sk, chain_payload, None);
        let signature = sign_raw(&sk, SignedDomain::ControlCommand, &payload);

        let (ok, msg) = handle_control(&payload, &signature, Some(&pk), &nonce, "true", 0).await;
        assert!(!ok);
        assert!(msg.contains("stale nonce"), "msg = {msg}");
    }

    #[tokio::test]
    async fn nonce_rotates_after_each_call() {
        let initial = [0xAAu8; 32];
        let nonce: ControlNonce = Arc::new(Mutex::new(initial));
        let (sk, pk) = fixed_pair();

        // First call: sign with the initial nonce. enclavia-crypto is stubbed
        // to `true` but chain-host connect will fail (no daemon in tests).
        // Nonce rotation does not depend on downstream success.
        let chain_payload = sample_upgrade_payload(0x05);
        let payload = make_prepare_upgrade_command(initial, &sk, chain_payload, None);
        let signature = sign_raw(&sk, SignedDomain::ControlCommand, &payload);
        let _ = handle_control(&payload, &signature, Some(&pk), &nonce, "true", 0).await;

        // Server nonce should have rotated to something new.
        let after = *nonce.lock().await;
        assert_ne!(after, initial);

        // Replaying the same payload (still bearing the old nonce) must fail.
        let (ok2, msg2) = handle_control(&payload, &signature, Some(&pk), &nonce, "true", 0).await;
        assert!(!ok2);
        assert!(msg2.contains("stale nonce"), "msg = {msg2}");
    }

    #[tokio::test]
    async fn dispatch_failure_surfaces_in_message() {
        let initial = [0xBBu8; 32];
        let nonce: ControlNonce = Arc::new(Mutex::new(initial));
        let (sk, pk) = fixed_pair();

        let chain_payload = sample_upgrade_payload(0x06);
        let payload = make_prepare_upgrade_command(initial, &sk, chain_payload, None);
        let signature = sign_raw(&sk, SignedDomain::ControlCommand, &payload);
        // `false` exits 1 — verifies that enclavia-crypto failure is
        // reported back rather than silently masked.
        // Chain attestation (NSM) also fails in unit-test context (no /dev/nsm),
        // so any of those error strings is a valid signal that failures surface.
        let (ok, msg) = handle_control(&payload, &signature, Some(&pk), &nonce, "false", 0).await;
        assert!(!ok);
        assert!(
            msg.contains("enclavia-crypto exited")
                || msg.contains("chain-host")
                || msg.contains("chain attestation"),
            "msg = {msg}"
        );
    }

    #[tokio::test]
    async fn revoke_upgrade_rejects_stale_nonce() {
        let server_nonce = [0xCCu8; 32];
        let nonce: ControlNonce = Arc::new(Mutex::new(server_nonce));
        let (sk, pk) = fixed_pair();

        let chain_payload = sample_revocation_payload(0x07);
        let payload = make_revoke_upgrade_command([0u8; 32], &sk, chain_payload, false);
        let signature = sign_raw(&sk, SignedDomain::ControlCommand, &payload);

        let (ok, msg) = handle_control(&payload, &signature, Some(&pk), &nonce, "true", 0).await;
        assert!(!ok);
        assert!(msg.contains("stale nonce"), "msg = {msg}");
    }

    #[tokio::test]
    async fn revoke_upgrade_rejects_wrong_payload_shape() {
        let server_nonce = [0xDDu8; 32];
        let nonce: ControlNonce = Arc::new(Mutex::new(server_nonce));
        let (sk, pk) = fixed_pair();

        // Use an UpgradePayload as the chain payload for a RevokeUpgrade command.
        let wrong_payload = sample_upgrade_payload(0x08);
        let payload_signature = sign_raw(&sk, SignedDomain::RevocationPayload, &wrong_payload);
        let cmd = cbor_encode(&ControlCommand::RevokeUpgrade {
            payload: wrong_payload,
            payload_signature,
            rollback: false,
            nonce: server_nonce,
        });
        let signature = sign_raw(&sk, SignedDomain::ControlCommand, &cmd);

        let (ok, msg) = handle_control(&cmd, &signature, Some(&pk), &nonce, "true", 0).await;
        assert!(!ok, "msg = {msg}");
        assert!(msg.contains("RevocationPayload"), "msg = {msg}");
    }

    #[tokio::test]
    async fn prepare_upgrade_bad_chain_payload_signature() {
        let server_nonce = [0xEEu8; 32];
        let nonce: ControlNonce = Arc::new(Mutex::new(server_nonce));
        let (sk, pk) = fixed_pair();
        let mut wrong_seed = [0u8; 32];
        for (i, b) in wrong_seed.iter_mut().enumerate() {
            *b = (i + 50) as u8;
        }
        let sk2 = SigningKey::from_slice(&wrong_seed).unwrap();

        let chain_payload = sample_upgrade_payload(0x09);
        let wrong_payload_sig = sign_raw(&sk2, SignedDomain::UpgradePayload, &chain_payload);
        let cmd = cbor_encode(&ControlCommand::PrepareUpgrade {
            payload: chain_payload,
            payload_signature: wrong_payload_sig,
            rekey: None,
            nonce: server_nonce,
        });
        let signature = sign_raw(&sk, SignedDomain::ControlCommand, &cmd);

        let (ok, msg) = handle_control(&cmd, &signature, Some(&pk), &nonce, "true", 0).await;
        assert!(!ok, "msg = {msg}");
        assert!(msg.contains("payload_signature"), "msg = {msg}");
    }

    #[test]
    fn min_delay_floor_comparison() {
        use chrono::{Duration, Utc};
        let now = Utc::now();
        let day: u64 = 86_400;

        // Zero configured delay never rejects, however early valid_from is.
        assert!(!violates_min_upgrade_delay(
            now - Duration::days(365),
            now,
            0
        ));

        // Exactly at the floor (now + delay - tolerance) passes.
        let floor =
            now + Duration::seconds(day as i64) - Duration::seconds(CLOCK_SKEW_TOLERANCE_SECS);
        assert!(!violates_min_upgrade_delay(floor, now, day));

        // One second under the floor is rejected: the tolerance is the
        // only slack, anything below it violates the measured delay.
        assert!(violates_min_upgrade_delay(
            floor - Duration::seconds(1),
            now,
            day
        ));

        // Exactly now + delay (no skew slack needed) passes comfortably.
        assert!(!violates_min_upgrade_delay(
            now + Duration::seconds(day as i64),
            now,
            day
        ));

        // "Immediate" activation (valid_from = now) is rejected.
        assert!(violates_min_upgrade_delay(now, now, day));

        // A delay too large for the clock arithmetic (or for i64) refuses
        // instead of wrapping or panicking.
        assert!(violates_min_upgrade_delay(now + Duration::days(365), now, u64::MAX));
        assert!(violates_min_upgrade_delay(
            now + Duration::days(365),
            now,
            i64::MAX as u64
        ));
    }

    #[tokio::test]
    async fn prepare_upgrade_rejects_valid_from_under_min_delay() {
        let server_nonce = [0x11u8; 32];
        let nonce: ControlNonce = Arc::new(Mutex::new(server_nonce));
        let (sk, pk) = fixed_pair();

        // sample_upgrade_payload stamps valid_from = now + 1 day; a
        // configured 2-day floor must reject it with the delay message,
        // BEFORE any enclavia-crypto / chain-host dispatch is attempted.
        let chain_payload = sample_upgrade_payload(0x0A);
        let payload = make_prepare_upgrade_command(server_nonce, &sk, chain_payload, None);
        let signature = sign_raw(&sk, SignedDomain::ControlCommand, &payload);

        let (ok, msg) =
            handle_control(&payload, &signature, Some(&pk), &nonce, "true", 2 * 86_400).await;
        assert!(!ok, "msg = {msg}");
        assert!(
            msg.contains("measured minimum upgrade delay"),
            "msg = {msg}"
        );
    }

    /// An upgrade payload whose window is empty or one millisecond shorter
    /// than the minimum is refused before anything else happens; a window of
    /// exactly the minimum gets past the check.
    #[tokio::test]
    async fn prepare_upgrade_rejects_a_short_window() {
        use enclavia_protocol::chain::UPGRADE_WINDOW_MIN;
        let one_ms = chrono::Duration::milliseconds(1);
        for (window, refused) in [
            (chrono::Duration::zero(), true),
            (UPGRADE_WINDOW_MIN - one_ms, true),
            (UPGRADE_WINDOW_MIN, false),
        ] {
            let server_nonce = [0x12u8; 32];
            let nonce: ControlNonce = Arc::new(Mutex::new(server_nonce));
            let (sk, pk) = fixed_pair();
            let mut payload: enclavia_protocol::chain::UpgradePayload =
                ciborium::from_reader(sample_upgrade_payload(0x0B).as_slice()).unwrap();
            payload.valid_until = payload.valid_from + window;
            let cmd =
                make_prepare_upgrade_command(server_nonce, &sk, cbor_encode(&payload), None);
            let signature = sign_raw(&sk, SignedDomain::ControlCommand, &cmd);
            let (ok, msg) = handle_control(&cmd, &signature, Some(&pk), &nonce, "true", 0).await;
            assert!(!ok, "msg = {msg}");
            assert_eq!(
                msg.contains("shorter than the minimum"),
                refused,
                "window {window}: msg = {msg}"
            );
        }
    }

    #[tokio::test]
    async fn prepare_upgrade_min_delay_satisfied_proceeds_past_the_check() {
        let server_nonce = [0x22u8; 32];
        let nonce: ControlNonce = Arc::new(Mutex::new(server_nonce));
        let (sk, pk) = fixed_pair();

        // valid_from = now + 1 day satisfies a 1-hour floor; the command
        // proceeds past the delay check and fails later at chain
        // attestation / chain-host (no NSM or daemon in unit tests).
        let chain_payload = sample_upgrade_payload(0x0B);
        let payload = make_prepare_upgrade_command(server_nonce, &sk, chain_payload, None);
        let signature = sign_raw(&sk, SignedDomain::ControlCommand, &payload);

        let (ok, msg) =
            handle_control(&payload, &signature, Some(&pk), &nonce, "true", 3_600).await;
        assert!(!ok, "unit tests cannot reach the happy path (no NSM)");
        assert!(
            !msg.contains("measured minimum upgrade delay"),
            "msg = {msg}"
        );
    }
}

#[cfg(test)]
mod stream_tests {
    //! In-process loopback tests for the bidirectional pump. Drives the same
    //! channel API the per-connection handler uses, so we exercise the byte
    //! pump without needing the full Noise/CBOR layer or QEMU.
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn bind_local() -> (TcpListener, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        (listener, addr)
    }

    #[tokio::test]
    async fn data_request_returns_full_response_as_single_frame() {
        let (listener, addr) = bind_local().await;

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let _ = socket.read(&mut buf).await.unwrap();
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                )
                .await
                .unwrap();
            // Drop closes the socket -> EOF on the reader side.
        });

        let request = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_vec();
        let resp = forward_to_container(&addr, &request)
            .await
            .expect("forward");
        let s = String::from_utf8_lossy(&resp);
        assert!(s.starts_with("HTTP/1.1 200 OK\r\n"), "got: {s}");
        assert!(s.ends_with("hello"), "got: {s}");
    }

    #[tokio::test]
    async fn open_stream_pumps_bytes_both_ways() {
        let (listener, addr) = bind_local().await;

        // Workload: read the initial payload, send a "head-like" prefix, then
        // echo whatever arrives until the client half-closes. The server
        // doesn't parse the payload — to it, both the head and the echoed
        // frames are opaque bytes.
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut peek = vec![0u8; 4096];
            let _ = socket.read(&mut peek).await.unwrap();
            socket
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nFIRST-PUSH")
                .await
                .unwrap();

            let mut buf = vec![0u8; 4096];
            loop {
                match socket.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if socket.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        let (resp_tx, mut resp_rx) = mpsc::channel::<ServerMessage>(16);
        let (cmd_tx, cmd_rx) = mpsc::channel::<StreamCommand>(16);
        let request =
            b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                .to_vec();
        let stream = tokio::spawn({
            let addr = addr.clone();
            async move { pump_bidirectional(7, &addr, request, resp_tx, cmd_rx).await }
        });

        // The first frame arrives as StreamData carrying whatever the workload
        // wrote, head and any pushed bytes alike. No special-casing in the
        // server: the SDK is responsible for splitting head from body.
        let mut accumulated: Vec<u8> = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(5), resp_rx.recv()).await {
                Ok(Some(ServerMessage::StreamData { id, payload })) => {
                    assert_eq!(id, 7);
                    accumulated.extend_from_slice(&payload);
                    if accumulated
                        .windows(b"FIRST-PUSH".len())
                        .any(|w| w == b"FIRST-PUSH")
                    {
                        break;
                    }
                }
                other => panic!("expected StreamData with head + push, got {other:?}"),
            }
        }
        assert!(accumulated.starts_with(b"HTTP/1.1 101 "));
        assert!(
            accumulated
                .windows(b"\r\n\r\n".len())
                .any(|w| w == b"\r\n\r\n")
        );

        // Send a few stream payloads, expect each to come back as StreamData.
        let payloads = [b"hello".to_vec(), b"world".to_vec(), b"ws-tunnel".to_vec()];
        for chunk in &payloads {
            let permit = STREAM_QUEUE_BUDGET
                .acquire_many(chunk.len() as u32)
                .await
                .unwrap();
            cmd_tx
                .send(StreamCommand::Data(chunk.clone(), permit))
                .await
                .unwrap();
        }

        let expected: Vec<u8> = payloads.iter().flatten().copied().collect();
        let mut received: Vec<u8> = Vec::new();
        while received.len() < expected.len() {
            match tokio::time::timeout(Duration::from_secs(5), resp_rx.recv()).await {
                Ok(Some(ServerMessage::StreamData { id, payload })) => {
                    assert_eq!(id, 7);
                    received.extend_from_slice(&payload);
                }
                Ok(Some(other)) => panic!("unexpected message during pump: {other:?}"),
                Ok(None) => panic!("response channel closed early"),
                Err(_) => panic!("timed out waiting for echoed bytes"),
            }
        }
        assert_eq!(received, expected);

        // Half-close the write side from the client; the loopback server reads
        // EOF and closes its socket, which closes the workload->client half too.
        cmd_tx
            .send(StreamCommand::Close(StreamHalf::Write))
            .await
            .unwrap();

        // Expect a StreamClose for the workload-side EOF.
        loop {
            match tokio::time::timeout(Duration::from_secs(5), resp_rx.recv()).await {
                Ok(Some(ServerMessage::StreamClose { id })) => {
                    assert_eq!(id, 7);
                    break;
                }
                Ok(Some(ServerMessage::StreamData { .. })) => continue, // benign trailing bytes
                Ok(Some(other)) => panic!("unexpected message after close: {other:?}"),
                Ok(None) => panic!("response channel closed without StreamClose"),
                Err(_) => panic!("timed out waiting for StreamClose"),
            }
        }

        // After workload EOF we tear down the stream from our side too.
        drop(cmd_tx);
        let _ = tokio::time::timeout(Duration::from_secs(5), stream)
            .await
            .unwrap();
    }
}

#[cfg(test)]
mod channel_gating_tests {
    //! Channel-split tests (#47 hardening): control variants are only
    //! accepted on the host-only control listener, data variants only on
    //! the public listener, and a public `Control` attempt must not spin
    //! the single-use nonce.
    use super::tests::fixed_pair;
    use super::*;

    /// Spawn `handle_client` over an in-memory duplex on the given
    /// channel kind and return an initiator-side CBOR transport into it.
    /// `container_addr` points nowhere; channel-gating tests never reach
    /// the proxy path.
    async fn connect_to_channel(
        kind: ChannelKind,
        pk: VerifyingKey,
        nonce: ControlNonce,
    ) -> enclavia_protocol::CborTransport<tokio::io::DuplexStream> {
        let (client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _ = handle_client(
                server,
                kind,
                "127.0.0.1:1".into(),
                Some(Arc::new(pk)),
                nonce,
                Arc::new("true".to_string()),
                0,
            )
            .await;
        });
        let (cbor, _hh) = enclavia_protocol::perform_cbor_handshake_as_initiator(client)
            .await
            .expect("initiator handshake");
        cbor
    }

    #[tokio::test]
    async fn public_channel_rejects_control_without_rotating_nonce() {
        let nonce_value = [7u8; 32];
        let nonce: ControlNonce = Arc::new(Mutex::new(nonce_value));
        let (_sk, pk) = fixed_pair();

        let mut cbor = connect_to_channel(ChannelKind::Public, pk, Arc::clone(&nonce)).await;
        cbor.send(&ClientMessage::Control {
            payload: vec![1, 2, 3],
            signature: vec![0u8; 64],
        })
        .await
        .expect("send");

        match cbor.receive::<ServerMessage>().await.expect("receive") {
            ServerMessage::ControlResult { success, message } => {
                assert!(!success);
                assert!(message.contains("public channel"), "message = {message}");
            }
            other => panic!("expected ControlResult, got {other:?}"),
        }

        // The defining regression: a public Control attempt must NOT spin
        // the nonce. Before the channel split, any internet client could
        // rotate it out from under a legitimate dispatch.
        assert_eq!(*nonce.lock().await, nonce_value);

        // And the connection is closed.
        assert!(cbor.receive::<ServerMessage>().await.is_err());
    }

    #[tokio::test]
    async fn public_channel_rejects_get_control_nonce() {
        let nonce: ControlNonce = Arc::new(Mutex::new([9u8; 32]));
        let (_sk, pk) = fixed_pair();

        let mut cbor = connect_to_channel(ChannelKind::Public, pk, nonce).await;
        cbor.send(&ClientMessage::GetControlNonce)
            .await
            .expect("send");

        match cbor.receive::<ServerMessage>().await.expect("receive") {
            ServerMessage::ControlResult { success, message } => {
                assert!(!success);
                assert!(message.contains("public channel"), "message = {message}");
            }
            other => panic!("expected ControlResult, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn control_channel_serves_nonce_and_consumes_it_on_attempt() {
        let nonce_value = [3u8; 32];
        let nonce: ControlNonce = Arc::new(Mutex::new(nonce_value));
        let (_sk, pk) = fixed_pair();

        let mut cbor = connect_to_channel(ChannelKind::Control, pk, Arc::clone(&nonce)).await;

        cbor.send(&ClientMessage::GetControlNonce)
            .await
            .expect("send");
        match cbor.receive::<ServerMessage>().await.expect("receive") {
            ServerMessage::ControlNonce { nonce: got } => assert_eq!(got, nonce_value),
            other => panic!("expected ControlNonce, got {other:?}"),
        }

        // A (garbage) Control attempt on the control channel still
        // rotates the nonce: single-use semantics are unchanged where
        // control messages are actually allowed.
        cbor.send(&ClientMessage::Control {
            payload: vec![1, 2, 3],
            signature: vec![0u8; 10],
        })
        .await
        .expect("send");
        match cbor.receive::<ServerMessage>().await.expect("receive") {
            ServerMessage::ControlResult { success, message } => {
                assert!(!success);
                assert!(message.contains("64 bytes"), "message = {message}");
            }
            other => panic!("expected ControlResult, got {other:?}"),
        }
        assert_ne!(*nonce.lock().await, nonce_value);
    }

    #[tokio::test]
    async fn control_channel_rejects_data_proxying() {
        let nonce: ControlNonce = Arc::new(Mutex::new([5u8; 32]));
        let (_sk, pk) = fixed_pair();

        let mut cbor = connect_to_channel(ChannelKind::Control, pk, nonce).await;
        cbor.send(&ClientMessage::Data {
            id: 1,
            payload: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
        })
        .await
        .expect("send");

        match cbor.receive::<ServerMessage>().await.expect("receive") {
            ServerMessage::ControlResult { success, message } => {
                assert!(!success);
                assert!(message.contains("control channel"), "message = {message}");
            }
            other => panic!("expected ControlResult, got {other:?}"),
        }
        assert!(cbor.receive::<ServerMessage>().await.is_err());
    }
}

#[cfg(test)]
mod oversize_reply_tests {
    //! A reply that cannot fit in one Noise message fails only its own
    //! request: the session and its other requests keep working.
    use super::tests::fixed_pair;
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const BIG: usize = 200 * 1024;

    /// HTTP workload: `/big` answers with a body far larger than one Noise
    /// message, anything else with `ok`. Closes after each response.
    async fn spawn_workload() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        let n = socket.read(&mut buf).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&buf[..n]);
                    }
                    let body = if req.starts_with(b"GET /big ") {
                        vec![b'x'; BIG]
                    } else {
                        b"ok".to_vec()
                    };
                    let mut resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .into_bytes();
                    resp.extend_from_slice(&body);
                    let _ = socket.write_all(&resp).await;
                });
            }
        });
        addr
    }

    async fn connect(
        workload: String,
    ) -> enclavia_protocol::CborTransport<tokio::io::DuplexStream> {
        let (client, server) = tokio::io::duplex(256 * 1024);
        let (_sk, pk) = fixed_pair();
        let nonce: ControlNonce = Arc::new(Mutex::new([1u8; 32]));
        tokio::spawn(async move {
            let _ = handle_client(
                server,
                ChannelKind::Public,
                workload,
                Some(Arc::new(pk)),
                nonce,
                Arc::new("true".to_string()),
                0,
            )
            .await;
        });
        let (cbor, _hh) = enclavia_protocol::perform_cbor_handshake_as_initiator(client)
            .await
            .expect("initiator handshake");
        cbor
    }

    fn get(path: &str) -> Vec<u8> {
        format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").into_bytes()
    }

    async fn recv(
        cbor: &mut enclavia_protocol::CborTransport<tokio::io::DuplexStream>,
    ) -> ServerMessage {
        tokio::time::timeout(Duration::from_secs(10), cbor.receive::<ServerMessage>())
            .await
            .expect("reply within timeout")
            .expect("session still up")
    }

    #[tokio::test]
    async fn oversized_data_reply_fails_only_that_request() {
        let mut cbor = connect(spawn_workload().await).await;

        cbor.send(&ClientMessage::Data {
            id: 1,
            payload: get("/big"),
        })
        .await
        .unwrap();
        match recv(&mut cbor).await {
            ServerMessage::Error { id, message } => {
                assert_eq!(id, 1);
                assert!(message.contains("too large"), "message = {message}");
            }
            other => panic!("expected Error for the oversized reply, got {other:?}"),
        }

        // Same session: a small one-shot request still works.
        cbor.send(&ClientMessage::Data {
            id: 2,
            payload: get("/small"),
        })
        .await
        .unwrap();
        match recv(&mut cbor).await {
            ServerMessage::Data { id, payload } => {
                assert_eq!(id, 2);
                assert!(payload.ends_with(b"\r\n\r\nok"));
            }
            other => panic!("expected Data, got {other:?}"),
        }

        // And the same large response arrives whole over a stream.
        cbor.send(&ClientMessage::OpenStream {
            id: 3,
            payload: get("/big"),
        })
        .await
        .unwrap();
        let mut response = Vec::new();
        loop {
            match recv(&mut cbor).await {
                ServerMessage::StreamData { id: 3, payload } => {
                    response.extend_from_slice(&payload)
                }
                ServerMessage::StreamClose { id: 3 } => break,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(response.ends_with(&vec![b'x'; BIG]));
        cbor.send(&ClientMessage::StreamClose {
            id: 3,
            half: StreamHalf::Both,
        })
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod workload_dial_grace_tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use tokio::net::TcpListener;

    use super::connect_with_startup_grace;

    /// Test-scale timings: real code uses 250ms/60s, tests shrink both.
    const RETRY: Duration = Duration::from_millis(20);
    const GRACE: Duration = Duration::from_secs(5);

    /// Grab a loopback port that currently has no listener.
    async fn free_addr() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        drop(listener);
        addr
    }

    #[tokio::test]
    async fn refused_then_listening_within_grace_succeeds_and_sets_flag() {
        let addr = free_addr().await;
        let seen_up = AtomicBool::new(false);

        // Workload "boots" 100ms in: nothing is listening at first, then a
        // listener appears on the same port.
        let bind_addr = addr.clone();
        let binder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let listener = TcpListener::bind(&bind_addr).await.unwrap();
            // Hold the listener long enough for the dial to land.
            let _ = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await;
        });

        let result = connect_with_startup_grace(&addr, &seen_up, RETRY, GRACE).await;
        assert!(result.is_ok(), "dial should succeed once the workload binds");
        assert!(seen_up.load(Ordering::Relaxed), "first success must set the flag");
        binder.await.unwrap();
    }

    #[tokio::test]
    async fn refused_after_seen_up_fails_immediately() {
        let addr = free_addr().await;
        let seen_up = AtomicBool::new(true);

        let start = tokio::time::Instant::now();
        let err = connect_with_startup_grace(&addr, &seen_up, RETRY, GRACE)
            .await
            .expect_err("nothing is listening");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
        // No retry loop: the failure must come back well before even one
        // retry interval elapses.
        assert!(
            start.elapsed() < GRACE / 2,
            "post-startup refused dial must fail fast, took {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn non_refused_errors_fail_immediately() {
        // An unresolvable hostname yields a non-ConnectionRefused error.
        let seen_up = AtomicBool::new(false);

        let start = tokio::time::Instant::now();
        let err = connect_with_startup_grace(
            "this-host-does-not-exist.invalid:1",
            &seen_up,
            RETRY,
            GRACE,
        )
        .await
        .expect_err("resolution must fail");
        assert_ne!(err.kind(), std::io::ErrorKind::ConnectionRefused);
        assert!(!seen_up.load(Ordering::Relaxed));
        assert!(
            start.elapsed() < GRACE / 2,
            "non-refused errors must not be retried, took {:?}",
            start.elapsed()
        );
    }
}

#[cfg(test)]
mod host_input_hardening_tests {
    //! Regression tests for the host-controlled-input hardening: the creds
    //! env allowlist and the payload-free client-message logging.
    use super::*;

    fn creds(pairs: &[(&str, &[u8])]) -> BTreeMap<String, Vec<u8>> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_vec()))
            .collect()
    }

    #[test]
    fn filter_creds_env_accepts_the_aws_set() {
        let out = filter_creds_env(&creds(&[
            ("AWS_ACCESS_KEY_ID", b"AKIA..."),
            ("AWS_SECRET_ACCESS_KEY", b"secret"),
            ("AWS_SESSION_TOKEN", b"token"),
            ("AWS_REGION", b"eu-central-1"),
        ]))
        .expect("the four AWS keys pass");
        assert_eq!(out.len(), 4);
        assert!(out.iter().any(|(k, _)| k == "AWS_REGION"));
    }

    #[test]
    fn filter_creds_env_rejects_unexpected_keys() {
        // The exfiltration class this closes: a host-injected env knob that
        // redirects the plaintext LUKS passphrase to a host-visible sink.
        for bad in [
            "LUKS_CURRENT_KEY_FILE",
            "LUKS_NEW_KEY_FILE",
            "NBD_DEVICE",
            "CRYPTSETUP_BIN",
            "KMS_VSOCK_PORT",
            "META_VSOCK_PORT",
            "UPGRADE_ROLLBACK_STASH",
            "RUST_LOG",
        ] {
            let err = filter_creds_env(&creds(&[
                ("AWS_REGION", b"eu-central-1"),
                (bad, b"/dev/nbd0"),
            ]))
            .expect_err("unexpected key must reject the whole pull");
            assert!(err.contains(bad), "error should name the key: {err}");
        }
    }

    #[test]
    fn filter_creds_env_rejects_nul_and_non_utf8_values() {
        // NUL in a value would make `Command::env` panic (control-task DoS).
        let err = filter_creds_env(&creds(&[("AWS_REGION", b"eu\0central")]))
            .expect_err("NUL value rejected");
        assert!(err.contains("NUL"), "{err}");
        let err = filter_creds_env(&creds(&[("AWS_REGION", &[0xff, 0xfe])]))
            .expect_err("non-UTF-8 value rejected");
        assert!(err.contains("UTF-8"), "{err}");
        let err = filter_creds_env(&creds(&[("AWS_REGION", b"eu-central-1.evil.com")]))
            .expect_err("invalid AWS_REGION rejected");
        assert!(err.contains("AWS_REGION"), "{err}");
    }

    #[test]
    fn build_enclavia_crypto_command_scrubs_inherited_env() {
        // Verify env_clear() is applied so dangerous inherited variables
        // (e.g. LUKS_CURRENT_KEY_FILE) are never visible to the subprocess.
        let cmd = build_enclavia_crypto_command("/bin/true");
        let std_cmd = cmd.as_std();
        let envs: Vec<_> = std_cmd.get_envs().collect();
        for (k, _) in &envs {
            let key = k.to_string_lossy();
            assert!(
                ALLOWED_INHERITED_CRYPTO_ENV.contains(&key.as_ref()),
                "unexpected env key passed to enclavia-crypto: {key}"
            );
        }
    }

    #[test]
    fn client_message_summary_never_contains_payload_bytes() {
        let secret = b"Authorization: Bearer hunter2";
        for msg in [
            ClientMessage::Data {
                id: 7,
                payload: secret.to_vec(),
            },
            ClientMessage::OpenStream {
                id: 8,
                payload: secret.to_vec(),
            },
            ClientMessage::StreamData {
                id: 9,
                payload: secret.to_vec(),
            },
            ClientMessage::Control {
                payload: secret.to_vec(),
                signature: vec![0u8; 64],
            },
        ] {
            let summary = client_message_summary(&msg);
            assert!(
                !summary.contains("hunter2") && !summary.contains("Bearer"),
                "summary leaks payload: {summary}"
            );
        }
        // And it still carries the useful debugging context.
        let s = client_message_summary(&ClientMessage::Data {
            id: 42,
            payload: vec![0u8; 100],
        });
        assert!(s.contains("42") && s.contains("100"), "{s}");
    }

    #[test]
    fn max_concurrent_clients_is_at_least_64() {
        let cap = max_concurrent_clients();
        assert!((64..=512).contains(&cap), "cap={cap}");
    }

    #[tokio::test]
    async fn forward_to_container_caps_oversized_response() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 64];
            let _ = sock.read(&mut req_buf).await;
            // Send 100 KiB (> MAX_NOISE_PLAINTEXT = 65519).
            let big = vec![b'A'; 100 * 1024];
            let _ = sock.write_all(&big).await;
        });

        let err = forward_to_container(&addr, b"GET / HTTP/1.1\r\n\r\n")
            .await
            .expect_err("oversized one-shot response must fail without OOM");
        assert!(err.contains("exceeded"), "{err}");
    }

    #[tokio::test]
    async fn duplicate_open_stream_id_is_rejected() {
        use enclavia_protocol::perform_cbor_handshake_as_initiator;
        use tokio::net::TcpListener;

        let workload = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let workload_addr = workload.local_addr().unwrap().to_string();
        let _workload_task = tokio::spawn(async move {
            // Accept stream 1 and keep it open until dropped.
            let (mut s, _) = workload.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        let nonce = Arc::new(Mutex::new([0u8; 32]));
        let server_task = tokio::spawn(async move {
            let _ = handle_client(
                server_stream,
                ChannelKind::Public,
                workload_addr,
                None,
                nonce,
                Arc::new("/bin/true".into()),
                0,
            )
            .await;
        });

        let (mut transport, _) = perform_cbor_handshake_as_initiator(client_stream)
            .await
            .unwrap();
        transport
            .send(&ClientMessage::OpenStream {
                id: 1,
                payload: b"first".to_vec(),
            })
            .await
            .unwrap();
        // Send a duplicate OpenStream with the same active id=1.
        transport
            .send(&ClientMessage::OpenStream {
                id: 1,
                payload: b"second".to_vec(),
            })
            .await
            .unwrap();

        let reply: ServerMessage = transport.receive().await.unwrap();
        match reply {
            ServerMessage::Error { id, message } => {
                assert_eq!(id, 1);
                assert!(message.contains("duplicate stream id"), "{message}");
            }
            other => panic!("expected duplicate stream id error, got {other:?}"),
        }

        drop(transport);
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn outbound_stream_activity_keeps_session_alive_past_idle_timeout() {
        use enclavia_protocol::perform_cbor_handshake_as_initiator;
        use tokio::net::TcpListener;

        let workload = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let workload_addr = workload.local_addr().unwrap().to_string();
        let _workload_task = tokio::spawn(async move {
            let (mut s, _) = workload.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf).await;
            // Push 4 chunks spaced 90ms apart (360ms total > stream_idle=200ms)
            // while the client remains completely silent.
            for i in 0u8..4 {
                tokio::time::sleep(Duration::from_millis(90)).await;
                if s.write_all(&[b'x', i]).await.is_err() {
                    return;
                }
            }
            // Keep the socket open so the session only closes once BOTH
            // directions have been silent for stream_idle.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let timeouts = SessionTimeouts {
            client_idle: Duration::from_millis(100),
            stream_idle: Duration::from_millis(200),
            write: Duration::from_secs(2),
            writer_drain: Duration::from_millis(200),
        };

        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        let nonce = Arc::new(Mutex::new([0u8; 32]));
        let server_task = tokio::spawn(async move {
            handle_client_with_timeouts(
                server_stream,
                ChannelKind::Public,
                workload_addr,
                None,
                nonce,
                Arc::new("/bin/true".into()),
                0,
                timeouts,
            )
            .await
            .map_err(|e| e.to_string())
        });

        let (mut transport, _) = perform_cbor_handshake_as_initiator(client_stream)
            .await
            .unwrap();
        transport
            .send(&ClientMessage::OpenStream {
                id: 1,
                payload: b"subscribe".to_vec(),
            })
            .await
            .unwrap();

        for i in 0u8..4 {
            let msg: ServerMessage = transport.receive().await.expect("stream must stay alive");
            match msg {
                ServerMessage::StreamData { id, payload } => {
                    assert_eq!(id, 1);
                    assert_eq!(payload, vec![b'x', i]);
                }
                other => panic!("expected StreamData chunk {i}, got {other:?}"),
            }
        }

        // Now both directions go completely silent: server must close after
        // stream_idle instead of leaking the session forever.
        let eof = tokio::time::timeout(Duration::from_secs(2), transport.receive::<ServerMessage>())
            .await
            .expect("silent bidirectional stream must time out");
        assert!(eof.is_err(), "silent bidirectional stream should close");
        server_task.await.unwrap().expect("clean shutdown");
    }

    #[tokio::test]
    async fn session_end_aborts_pump_stalled_on_non_reading_workload() {
        use enclavia_protocol::perform_cbor_handshake_as_initiator;
        use tokio::net::TcpSocket;

        // A workload that accepts and never reads, with a tiny receive
        // buffer so the pump's writes stall quickly.
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let workload = socket.listen(1).unwrap();
        let workload_addr = workload.local_addr().unwrap().to_string();
        let _workload_task = tokio::spawn(async move {
            let (_s, _) = workload.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let timeouts = SessionTimeouts {
            client_idle: Duration::from_secs(10),
            stream_idle: Duration::from_secs(10),
            write: Duration::from_secs(2),
            writer_drain: Duration::from_millis(200),
        };
        let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
        let nonce = Arc::new(Mutex::new([0u8; 32]));
        let server_task = tokio::spawn(async move {
            let _ = handle_client_with_timeouts(
                server_stream,
                ChannelKind::Public,
                workload_addr,
                None,
                nonce,
                Arc::new("/bin/true".into()),
                0,
                timeouts,
            )
            .await;
        });

        let (mut transport, _) = perform_cbor_handshake_as_initiator(client_stream)
            .await
            .unwrap();
        transport
            .send(&ClientMessage::OpenStream {
                id: 1,
                payload: b"x".to_vec(),
            })
            .await
            .unwrap();
        for _ in 0..MAX_IN_FLIGHT {
            transport
                .send(&ClientMessage::StreamData {
                    id: 1,
                    payload: vec![0u8; 60_000],
                })
                .await
                .unwrap();
        }

        // The pump is stuck, so some of those bytes stay queued.
        let full = STREAM_QUEUE_BUDGET_BYTES;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while STREAM_QUEUE_BUDGET.available_permits() == full {
            assert!(
                tokio::time::Instant::now() < deadline,
                "test setup: no bytes queued, the pump never stalled"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Client goes away: the session must abort the pump and free them.
        drop(transport);
        let _ = server_task.await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while STREAM_QUEUE_BUDGET.available_permits() != full {
            assert!(
                tokio::time::Instant::now() < deadline,
                "queued stream bytes not released after the session ended"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn stalled_reader_client_is_torn_down_by_write_timeout() {
        use enclavia_protocol::perform_cbor_handshake_as_initiator;
        use tokio::net::TcpListener;

        let workload = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let workload_addr = workload.local_addr().unwrap().to_string();
        let _workload_task = tokio::spawn(async move {
            let (mut s, _) = workload.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf).await;
            // Flood outbound bytes so the tiny client duplex buffer fills up.
            let chunk = vec![b'Z'; 16 * 1024];
            for _ in 0..8 {
                if s.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let timeouts = SessionTimeouts {
            client_idle: Duration::from_secs(10),
            stream_idle: Duration::from_secs(10),
            write: Duration::from_millis(150),
            writer_drain: Duration::from_millis(150),
        };

        // Tiny duplex buffer: once handshake completes and client stops
        // reading, `writer.send` blocks on the full buffer and write timeout fires.
        let (client_stream, server_stream) = tokio::io::duplex(512);
        let nonce = Arc::new(Mutex::new([0u8; 32]));
        let server_task = tokio::spawn(async move {
            handle_client_with_timeouts(
                server_stream,
                ChannelKind::Public,
                workload_addr,
                None,
                nonce,
                Arc::new("/bin/true".into()),
                0,
                timeouts,
            )
            .await
            .map_err(|e| e.to_string())
        });

        let (mut transport, _) = perform_cbor_handshake_as_initiator(client_stream)
            .await
            .unwrap();
        transport
            .send(&ClientMessage::OpenStream {
                id: 1,
                payload: b"flood".to_vec(),
            })
            .await
            .unwrap();

        // Client deliberately holds `transport` open and NEVER reads.
        // Server must tear down cleanly well before stream_idle (10s).
        let res = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("handle_client must not hang on stalled reader");
        res.unwrap().expect("clean teardown on write timeout");
        drop(transport);
    }
}
