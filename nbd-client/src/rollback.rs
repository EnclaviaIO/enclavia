//! Anti-rollback wiring: pin btrfs superblock writes to the synchronizer
//! cluster (EnclaviaIO/enclavia-crates#16, final integration phase).
//!
//! The nbd-client sits between the in-enclave kernel and the host-side
//! storage relay, below dm-crypt: every byte it sees is LUKS ciphertext.
//! The btrfs PRIMARY superblock lives at filesystem offset 64 KiB
//! ([`SB_PRIMARY_FS_OFFSET`], translated through the LUKS data offset),
//! and btrfs commits it last in every transaction, so the (ciphertext)
//! content of that 4 KiB region is a freshness beacon for the whole
//! filesystem. We pin `SHA-256(region ciphertext)` to the synchronizer:
//!
//! * **Boot:** before the kernel is allowed to touch the device, read
//!   the region directly off the host stream and compare against the
//!   cluster's pinned commitment. Any mismatch is rollback evidence and
//!   the client REFUSES to serve (fail-stop). A blank (all-zero) region
//!   with no pinned key is a fresh device: register it and proceed,
//!   unless the measured config marks this image as an upgrade target
//!   ([`ImageRole::UpgradeTarget`]), which never registers and goes to the
//!   Transition branch below like a written region.
//!   A WRITTEN region with no pinned key under our PCR key is either a
//!   rollback or the first boot after a staged upgrade (#46): the pin
//!   then lives under the OLD image's key, and the disambiguator is the
//!   #47 upgrade `ChainLink`, fetched best-effort from `chain-host` and
//!   submitted as a `Transition` RPC the ORACLE verifies end to end.
//!   Without a link (or on rejection) the verdict stays fail-stop.
//! * **Runtime:** every NBD write that covers the region is hashed on
//!   the way through, a `Pin` RPC is issued, and the corresponding NBD
//!   reply to the kernel is HELD until the cluster's durable `PinOk`
//!   arrives (the replicated server only ACKs a Pin once the entry is
//!   committed on a quorum of voters, see `synchronizer::raft::serve`).
//!   Unrelated requests are never stalled: the reply pump parks only the
//!   gated reply and keeps forwarding everything else.
//!
//! ## Fail-stop policy
//!
//! There is NO degraded mode. The synchronizer being unreachable, slow
//! past the explicit timeouts, or answering anything unexpected is fatal:
//! the process exits non-zero and the device is never (or no longer)
//! served. Serving without freshness assurance would silently reopen the
//! rollback hole this module exists to close.
//!
//! Bounded RETRY is not a degraded mode and does not weaken any of that.
//! Two transient conditions are re-tried before the same fail-stop
//! verdict is reached: a dropped session ([`SYNC_RECONNECT_ATTEMPTS`]
//! full re-establishments, each with fresh MUTUAL attestation) and the
//! oracle's documented `Unavailable` "no durable quorum right now"
//! refusal ([`SYNC_UNAVAILABLE_BUDGET`] of wall clock). Throughout, the
//! gated NBD reply stays parked, so the kernel still never sees an ack
//! for a write that is not pinned; when a budget runs out the device
//! fail-stops exactly as it did before.
//!
//! ## Mutual authentication: verifying the oracle (#208)
//!
//! The session protocol authenticates BOTH ways. This enclave attests to
//! the synchronizer (client `Authenticate`), and the synchronizer
//! attests back: its first frame is its own NSM document bound to the
//! same Noise handshake hash, which the client verifies and checks
//! against the expected synchronizer PCRs before issuing any RPC.
//! Without that check `Noise_NN` would leave the oracle's end of the
//! host-relayed channel unauthenticated: the host could terminate the
//! session itself and answer `Get`/`Pin` with arbitrarily stale state,
//! which is exactly the rollback this module exists to prevent.
//!
//! **Trust-anchor contract.** The expected synchronizer PCRs and the
//! `debug_attestation` flag are read from the enclave config
//! (`/etc/enclavia/config.json`), which is baked into the EIF and
//! therefore covered by THIS enclave's own measurements. They MUST NEVER
//! come from host-controlled input (environment variables, vsock
//! side-channels, kernel cmdline): a host that chooses the expected PCRs
//! or flips `debug_attestation` can impersonate the oracle and the whole
//! check is worthless. With [`ENV_SYNCHRONIZER_ENABLED`] set, a missing
//! or empty `synchronizer.expected_pcrs` config is fail-stop. The
//! skip-chain path `debug_attestation` selects is compiled only into the
//! debug build, and a `debug_attestation` that disagrees with the build is
//! fail-stop too, so a production image cannot skip the chain at all.
//!
//! ## Opt-in gate
//!
//! The wiring activates only when [`ENV_SYNCHRONIZER_ENABLED`] is set to
//! `1` or `true` in the environment. Without it, nbd-client behaves
//! byte-for-byte as before (no synchronizer connection, no gating), so
//! enclaves without storage rollback protection keep booting as today —
//! and log a prominent warning saying so (enclavia#99).
//!
//! On production images the variable is not host-controlled: the
//! measured EIF init exports it exactly when the builder-stamped config
//! (`synchronizer.enabled`, set via the builder's
//! `--synchronizer-enabled`) says so, which makes the on/off choice part
//! of PCR0/1/2 and therefore visible in the attestation the customer
//! verifies. An unrecognized value (anything other than `1`/`true` /
//! `0`/`false`/empty/unset) is fail-stop rather than silently "off":
//! see [`synchronizer_enabled`].

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use enclavia_protocol::attestation::ValidatedAttestation;
use enclavia_protocol::chain::{ChainLink, ChainLinkKind, UpgradePayload};
use enclavia_protocol::signing::decode_canonical;
use sha2::{Digest, Sha256};
use synchronizer::client::{Client, ClientError, Handshake, ServerPcrPolicy};
use synchronizer::wire::RpcError;
use synchronizer::{Commitment, PcrKey, Version};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::nbd;

/// Boxed fatal error: any of these tears the whole nbd-client down.
pub type FatalError = Box<dyn std::error::Error + Send + Sync>;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Filesystem-relative byte offset of the PRIMARY btrfs superblock
/// (64 KiB). Mirror copies (64 MiB, 256 GiB) are deliberately NOT
/// pinned: btrfs mounts from the primary, and pinning one beacon keeps
/// boot verification a single read + compare. Translated to a device
/// offset by adding the LUKS data offset.
pub const SB_PRIMARY_FS_OFFSET: u64 = 0x10000;

/// Length in bytes of the pinned superblock region. `struct
/// btrfs_super_block` occupies one 4 KiB block; kernel writes to it are
/// 4 KiB-aligned and at least 4 KiB long, so a legitimate superblock
/// write always covers the region entirely.
pub const SB_REGION_LEN: usize = 4096;

/// Time allowed for the vsock connect to the host-side synchronizer
/// relay (CID 2, port [`enclavia_protocol::mesh::SYNCHRONIZER_CUSTOMER_RELAY_PORT`]).
/// Expiry = the rollback oracle is unreachable = fail-stop; there is no
/// retry loop because serving without the oracle is never acceptable.
pub const SYNC_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Time allowed for one synchronizer interaction: the Noise handshake +
/// NSM attest + Authenticate at session setup, and each Get / Pin RPC
/// afterwards. Generous because a Pin in the replicated deployment only
/// ACKs once a quorum has committed it (which may ride out a leader
/// re-election), but finite: expiry is treated exactly like the oracle being
/// unreachable, i.e. fail-stop.
pub const SYNC_RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Vsock port of the host-side `chain-host` daemon (same constant as
/// `enclavia-chain-init`; the #46 fetch verb shares the submit socket).
pub const CHAIN_HOST_PORT: u32 = 5005;

/// Overall ceiling for the chain-host upgrade-link fetch (dial + frame
/// round trip). Deliberately short AND non-fatal: the fetch only runs
/// on the written-superblock-but-no-pin boot path, and any failure
/// collapses to "no link", which fail-stops exactly as before #46.
pub const CHAIN_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Cap on the chain-host fetch response frame. An upgrade link is a few
/// KiB (CBOR payload + ~5 KiB NSM document + 64-byte signature); 256 KiB
/// bounds a misbehaving host with generous slack.
pub const CHAIN_FETCH_MAX_FRAME: u32 = 256 * 1024;

/// Environment variable that opts an enclave into the anti-rollback
/// wiring (`1` / `true`). Absent or any other value: nbd-client runs
/// exactly as before this module existed.
pub const ENV_SYNCHRONIZER_ENABLED: &str = "SYNCHRONIZER_ENABLED";

/// Path of the enclave config JSON carrying the synchronizer trust
/// anchors (mirrors `enclavia-server::config::CONFIG_PATH` and the
/// hard-coded path `enclavia-chain-init` reads). This is a fixed,
/// compiled-in constant on purpose: the file is part of the measured EIF
/// rootfs, and its trust anchors (expected oracle PCRs, `debug_attestation`,
/// the #47 control public key) MUST NOT be locatable via host-controlled
/// input. Honouring an env-var override (as this module previously did via
/// `ENCLAVIA_CONFIG_PATH`) would let the parent VM redirect the path to an
/// unmeasured file of its choosing and substitute its own trust anchors, so
/// there is deliberately no override.
pub const CONFIG_PATH: &str = "/etc/enclavia/config.json";

/// True when the operator opted this enclave into synchronizer pinning.
///
/// Fail-stops (panics, which aborts the boot before the device is ever
/// served) on a value it does not recognize: the flag arms the
/// anti-rollback wiring, and a typo'd `SYNCHRONIZER_ENABLED=yes` that
/// silently mapped to "off" would boot an unprotected enclave that the
/// operator believes is protected (enclavia#99). Absent, `0`, `false`,
/// and empty remain "off": on production images the variable is
/// exported by the measured EIF init exactly when the builder-stamped
/// config says `synchronizer.enabled == true`, so absence is the
/// measured "this enclave has no rollback protection" choice, not a
/// host-droppable toggle.
pub fn synchronizer_enabled() -> bool {
    parse_synchronizer_flag(std::env::var(ENV_SYNCHRONIZER_ENABLED).ok().as_deref())
        .unwrap_or_else(|e| panic!("{e}"))
}

/// Pure parser behind [`synchronizer_enabled`], split out for tests.
pub fn parse_synchronizer_flag(value: Option<&str>) -> Result<bool, String> {
    match value {
        None => Ok(false),
        Some(v) if v == "1" || v.eq_ignore_ascii_case("true") => Ok(true),
        Some(v) if v.is_empty() || v == "0" || v.eq_ignore_ascii_case("false") => Ok(false),
        Some(v) => Err(format!(
            "unrecognized {ENV_SYNCHRONIZER_ENABLED}={v:?}: use 1/true to arm the anti-rollback \
             wiring or 0/false/unset to disable it; refusing to guess for a value that decides \
             whether the volume is rollback-protected"
        )),
    }
}

// ---------------------------------------------------------------------------
// Pure pieces: region geometry, commitment, boot decision
// ---------------------------------------------------------------------------

/// How an NBD write relates to the pinned superblock region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SbOverlap {
    /// The write does not touch the region at all.
    None,
    /// The write covers the ENTIRE region; the region's new content is
    /// `payload[payload_offset .. payload_offset + SB_REGION_LEN]`.
    Full {
        /// Byte offset of the region within the write payload.
        payload_offset: usize,
    },
    /// The write covers part of the region but not all of it. We cannot
    /// compute the region's full post-write content from the payload
    /// alone, so this is a fail-stop condition (it also never happens
    /// for legitimate btrfs superblock writes, which are whole-block).
    Partial,
}

/// Classify an NBD write (`offset`, `length` in device bytes) against
/// the primary superblock region, translated through the LUKS
/// `data_offset`.
pub fn primary_sb_overlap(offset: u64, length: u32, data_offset: u64) -> SbOverlap {
    let Some(region_start) = data_offset.checked_add(SB_PRIMARY_FS_OFFSET) else {
        // Overflowing data_offset cannot safely locate the superblock: fail-stop.
        return SbOverlap::Partial;
    };
    let Some(region_end) = region_start.checked_add(SB_REGION_LEN as u64) else {
        return SbOverlap::Partial;
    };
    let write_end = offset.saturating_add(length as u64);
    if write_end <= region_start || offset >= region_end {
        return SbOverlap::None;
    }
    if offset <= region_start && write_end >= region_end {
        return SbOverlap::Full {
            payload_offset: (region_start - offset) as usize,
        };
    }
    SbOverlap::Partial
}

/// The pinned commitment for a superblock region: SHA-256 over the raw
/// 4 KiB of (LUKS-ciphertext) region content.
pub fn commitment_of_region(region: &[u8]) -> [u8; 32] {
    Sha256::digest(region).into()
}

/// A region that has never been written: all zeroes. The host-side
/// storage daemon creates disk images zero-filled, and dm-crypt
/// ciphertext is never a 4 KiB run of zeroes in practice, so an all-zero
/// region means no btrfs superblock has ever been committed through
/// this device.
pub fn region_is_blank(region: &[u8]) -> bool {
    region.iter().all(|b| *b == 0)
}

/// What the synchronizer answered to the boot-time `Get`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GetOutcome {
    /// The key is registered; this is its latest pinned commitment.
    Found {
        /// Latest pinned commitment bytes.
        commitment: [u8; 32],
        /// Its current per-key version (the CAS input for the next pin).
        version: Version,
    },
    /// The key has never been registered (or was retired).
    NotFound,
}

/// Boot-time verdict. Only `Serve` / `RegisterThenServe` let the device
/// reach the kernel; `FailStop` aborts the process before any I/O is
/// served.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootDecision {
    /// Pinned commitment matches the device: serve.
    Serve,
    /// Fresh device, unregistered key: `Register` the blank region's
    /// commitment, then serve. The only place the client ever registers.
    RegisterThenServe,
    /// Written superblock, no pin under our key: either a rollback or
    /// the first boot after a staged upgrade (#46). Attempt a PCR
    /// `Transition` with a chain-host-fetched #47 upgrade link; without
    /// one, or on oracle rejection, fail-stop with the carried reason.
    /// NEVER falls back to Register: registering over a written region
    /// is exactly the history-erasure hole this module closes.
    TransitionOrFailStop(String),
    /// Rollback evidence or inconsistency: refuse to serve. The carried
    /// string is the operator-facing reason.
    FailStop(String),
}

/// What this image may do with a key the oracle does not know. Read from
/// the measured config (`synchronizer.upgrade_target`), set by the builder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageRole {
    /// The enclave's first image: a blank volume under an unknown key is a
    /// fresh enclave, which registers.
    Genesis,
    /// An image built as the target of an upgrade. Its pin can only come
    /// from the `Transition` out of its predecessor, which carries the
    /// predecessor's state, so it never registers: otherwise the host could
    /// boot it on a blank disk once the upgrade link exists, have it serve
    /// an empty volume as the owner's designated successor while the
    /// predecessor's data is acknowledged, and block the real `Transition`
    /// for good (the successor key would already exist).
    UpgradeTarget,
}

/// The boot-time decision table. Pure so it can be tested exhaustively;
/// this is the heart of the rollback-protection kernel.
///
/// | device region | synchronizer | image role | verdict |
/// |---------------|--------------|------------|---------|
/// | any           | Found, hash matches    | any | Serve |
/// | any           | Found, hash mismatches | any | FailStop (rollback or corruption) |
/// | blank         | NotFound               | genesis | RegisterThenServe (fresh device) |
/// | blank         | NotFound               | upgrade target | TransitionOrFailStop (an upgrade target never registers) |
/// | non-blank     | NotFound               | any | TransitionOrFailStop (staged upgrade, #46, or rollback evidence) |
///
/// Note the blank + Found case falls out of the hash compare: a pinned
/// commitment over a blank region (registered at first boot, no write
/// yet) matches a still-blank device and serves; a pinned commitment
/// over real data against a blanked device mismatches and fail-stops
/// (a wiped/substituted disk is a rollback).
pub fn boot_decision(region: &[u8], outcome: &GetOutcome, role: ImageRole) -> BootDecision {
    match outcome {
        GetOutcome::Found { commitment, .. } => {
            if commitment_of_region(region) == *commitment {
                BootDecision::Serve
            } else {
                BootDecision::FailStop(
                    "superblock commitment mismatch: device content does not match the \
                     synchronizer's pinned state (rollback or corruption); refusing to serve"
                        .to_string(),
                )
            }
        }
        GetOutcome::NotFound => {
            if region_is_blank(region) {
                match role {
                    ImageRole::Genesis => BootDecision::RegisterThenServe,
                    ImageRole::UpgradeTarget => BootDecision::TransitionOrFailStop(
                        "this image is an upgrade target and the synchronizer has no pinned \
                         state for it: it can only adopt its predecessor's pin by a \
                         Transition, never register a fresh volume; refusing to serve"
                            .to_string(),
                    ),
                }
            } else {
                BootDecision::TransitionOrFailStop(
                    "device carries a written superblock region but the synchronizer has no \
                     pinned state for this enclave (rollback evidence: history was erased); \
                     refusing to serve"
                        .to_string(),
                )
            }
        }
    }
}

/// Map a `Client::get` result onto the decision table's [`GetOutcome`].
/// Only the structured `NotFound` is survivable; every other error (I/O,
/// crypto, Unavailable, Unauthorized, ...) is fatal, per the fail-stop
/// policy.
pub fn get_outcome(
    result: Result<(Commitment, Version), ClientError>,
) -> Result<GetOutcome, ClientError> {
    match result {
        Ok((commitment, version)) => Ok(GetOutcome::Found {
            commitment: commitment.0,
            version,
        }),
        Err(ClientError::Rpc(RpcError::NotFound)) => Ok(GetOutcome::NotFound),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// Runtime region verification (closes the boot-verify TOCTOU)
// ---------------------------------------------------------------------------

/// What a region-covering READ must match at reply time.
#[derive(Clone, Copy, Debug)]
struct ReadWatch {
    /// Byte offset of the region within the read payload.
    payload_offset: usize,
    /// The watch seq of the newest pinned commitment when the read was
    /// issued: content at least this fresh is acceptable, anything older
    /// is rollback evidence.
    accept_from_seq: u64,
}

/// Boot-verified snapshot of the LUKS2 header area (`[0, pinned.len())`)
/// together with the configured `data_offset`.
///
/// Carried from [`boot`] into [`RegionWatch`] so runtime NBD reads overlapping
/// `[0, data_offset)` are verified byte-for-byte against the boot-verified
/// header (closing the boot-TOCTOU where a malicious storage host serves the
/// expected header to `BOOT_HDR_READ_HANDLE` and a different `segments.0.offset`
/// header to `cryptsetup luksOpen`), while legitimate enclave-originated writes
/// (`luksFormat`, `luksAddKey`, `luksKillSlot`) update the pinned copy in
/// lockstep.
#[derive(Clone, Debug, Default)]
pub struct LuksHeaderPin {
    /// Configured LUKS data offset (0 disables runtime LUKS header pinning).
    data_offset: u64,
    /// Expected raw bytes of `[0, pinned.len())` on the device.
    pinned: Vec<u8>,
}

impl LuksHeaderPin {
    /// Disabled pin (used when `data_offset == 0` or in unit tests that do not
    /// exercise LUKS header pinning).
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Construct a pin for a configured `data_offset` and initial pinned bytes.
    pub fn new(data_offset: u64, pinned: Vec<u8>) -> Self {
        Self {
            data_offset,
            pinned,
        }
    }

    /// Maximum prefix of `[0, data_offset)` tracked byte-for-byte by the pin.
    pub fn max_pin_len(data_offset: u64) -> usize {
        std::cmp::min(data_offset, LUKS2_MAX_HDR_SIZE.saturating_mul(2)) as usize
    }
}

#[derive(Default)]
struct RegionWatchInner {
    /// (seq, commitment) in pin order, newest last. Seq 0 is the
    /// boot-verified commitment; each gated write takes the next seq.
    history: VecDeque<(u64, [u8; 32])>,
    /// (seq, commitment) of gated writes whose pins are still in flight,
    /// keyed by the NBD write handle.
    pending: HashMap<u64, (u64, [u8; 32])>,
    /// Region-covering reads in flight, keyed by the NBD read handle.
    reads: HashMap<u64, ReadWatch>,
    /// Reads overlapping the LUKS2 header area `[0, luks_data_offset)`, keyed
    /// by NBD read handle -> `(device_offset, length, accept_from_seq)`.
    luks_reads: HashMap<u64, (u64, u32, u64)>,
    /// Configured LUKS data offset (0 disables LUKS header pinning).
    luks_data_offset: u64,
    /// Latest expected raw bytes of `[0, luks_pinned.len())` (primary +
    /// secondary LUKS2 headers; boot-verified prefix on an unformatted volume
    /// until `luksFormat`).
    luks_pinned: Vec<u8>,
    /// Monotonic sequence number for `luks_pinned`, incremented on every
    /// enclave-originated write mirrored via `apply_luks_write`.
    luks_seq: u64,
    /// `(luks_seq, pinned_bytes)` history retained while overlapping reads are
    /// in flight so an in-flight read issued before `apply_luks_write` accepts
    /// either pre-write or post-write bytes without false fail-stops, while
    /// still rejecting anything older than the read's issue-time `luks_seq`.
    luks_history: VecDeque<(u64, Vec<u8>)>,
    next_seq: u64,
}

/// Shared runtime view of the superblock region's acceptable contents.
///
/// The boot-time verify checks the device ONCE, before the kernel attaches,
/// via a single pre-attach read the host can trivially recognize (fixed
/// handle, fixed offset, fixed length) — and then serve a different,
/// rolled-back device for all subsequent traffic. This watch closes that
/// TOCTOU by verifying EVERY read reply that fully covers the region, at a
/// point the host cannot distinguish from btrfs's own superblock reads:
///
/// * the boot seeds `history` with the verified commitment;
/// * every gated (superblock) write registers its new commitment in
///   `pending` at gate time, and the pin actor moves it to `history` on
///   the durable PinOk;
/// * a read that fully covers the region records, at ISSUE time, the seq
///   of the newest pinned commitment (`accept_from_seq`); at REPLY time
///   its region bytes are hashed and must equal SOME known commitment
///   with seq >= `accept_from_seq` — content at least as fresh as when
///   the read was issued.
///
/// A legitimately concurrent read/write pair can yield either the pre- or
/// post-write content (both accepted, since a pending write's commitment
/// is known from its payload), so honest out-of-order NBD replies never
/// false-positive. Anything OLDER than the read's issue-time state is
/// rollback evidence and fatal. Reads can therefore never be answered
/// with state older than the moment they were issued — the guarantee the
/// single recognizable pre-attach read could not provide. (Reads that
/// only PARTIALLY cover the region are not verified: the full region is
/// never visible in one payload. btrfs reads the superblock as one 4 KiB
/// block, so the mount-time read — the critical one — is always covered.)
pub struct RegionWatch {
    inner: Mutex<RegionWatchInner>,
}

/// Hard cap on retained superblock commitment history entries. Bounds memory
/// if a hostile storage host stalls a watched superblock read indefinitely
/// while newer commits continue landing.
const MAX_SB_HISTORY: usize = 1024;

/// Maximum retained LUKS2 header snapshots in `luks_history` (bounds memory
/// even if a pathological burst of header writes races a slow read).
const MAX_LUKS_HISTORY: usize = 64;

impl RegionWatch {
    /// Seed the watch with the boot-verified region commitment (seq 0) and no
    /// LUKS header pin (for unit tests that only exercise superblock pinning).
    #[cfg(test)]
    pub fn new(boot_commitment: [u8; 32]) -> Self {
        Self::new_with_luks(boot_commitment, LuksHeaderPin::disabled())
    }

    /// Seed the watch with both the boot-verified superblock commitment and
    /// the boot-verified LUKS2 header pin.
    pub fn new_with_luks(boot_commitment: [u8; 32], luks: LuksHeaderPin) -> Self {
        let mut inner = RegionWatchInner::default();
        inner.history.push_back((0, boot_commitment));
        inner.luks_data_offset = luks.data_offset;
        inner.luks_history.push_back((0, luks.pinned.clone()));
        inner.luks_pinned = luks.pinned;
        inner.luks_seq = 0;
        inner.next_seq = 1;
        Self {
            inner: Mutex::new(inner),
        }
    }

    fn prune_luks_history(i: &mut RegionWatchInner) {
        let keep_from = i
            .luks_reads
            .values()
            .map(|&(_, _, seq)| seq)
            .min()
            .unwrap_or(i.luks_seq);
        while i.luks_history.len() > 1 {
            let Some(&(seq, _)) = i.luks_history.front() else {
                break;
            };
            if seq < keep_from || i.luks_history.len() > MAX_LUKS_HISTORY {
                i.luks_history.pop_front();
            } else {
                break;
            }
        }
    }

    /// Issue-side (request proxy): register a read overlapping `[0, data_offset)`
    /// so its reply is verified against the pinned LUKS2 header (at or after
    /// the issue-time `luks_seq`) before reaching the kernel.
    pub fn watch_luks_read(&self, handle: u64, offset: u64, length: u32) {
        let mut i = self.inner.lock().unwrap();
        if i.luks_data_offset > 0 && length > 0 && offset < i.luks_data_offset {
            let seq = i.luks_seq;
            i.luks_reads.insert(handle, (offset, length, seq));
        }
    }

    /// Issue-side (request proxy): mirror an enclave-originated write
    /// overlapping `[0, data_offset)` into the pinned LUKS2 header copy
    /// (allowing `luksFormat`, `luksAddKey`, and `luksKillSlot` to update the
    /// header seamlessly) and reject any write that produces a complete LUKS2
    /// header whose crypt segment offset disagrees with `luks_data_offset`.
    pub fn apply_luks_write(&self, offset: u64, data: &[u8]) -> Result<(), String> {
        let mut i = self.inner.lock().unwrap();
        if i.luks_data_offset == 0 || data.is_empty() {
            return Ok(());
        }
        let max_pin = LuksHeaderPin::max_pin_len(i.luks_data_offset);
        if offset >= max_pin as u64 {
            return Ok(());
        }
        let write_start = offset as usize;
        let copy_len = std::cmp::min(data.len(), max_pin - write_start);
        let write_end = write_start + copy_len;

        // If this write writes the primary LUKS2 header prefix, expand the pin
        // window to cover both primary and secondary headers (`2 * hdr_size`).
        let mut needed_len = i.luks_pinned.len();
        if write_start == 0 && copy_len >= 16 && data[0..6] == LUKS2_MAGIC {
            let hdr_size = u64::from_be_bytes(data[8..16].try_into().unwrap());
            if (LUKS2_BINARY_HEADER_LEN..=LUKS2_MAX_HDR_SIZE).contains(&hdr_size) {
                let both = (hdr_size as usize).saturating_mul(2);
                needed_len = std::cmp::max(needed_len, std::cmp::min(both, max_pin));
            }
        }
        let mut updated = i.luks_pinned.clone();
        if needed_len > updated.len() {
            updated.resize(needed_len, 0);
        }

        // Only mirror bytes that fall within the currently tracked header span
        // (leaving keyslot material outside `[0, 2 * hdr_size)` untouched).
        if write_start < updated.len() {
            let apply_end = std::cmp::min(write_end, updated.len());
            let apply_len = apply_end - write_start;
            updated[write_start..apply_end].copy_from_slice(&data[..apply_len]);
        }

        // If the pinned primary (or secondary) header now parses as a complete
        // LUKS2 header, verify its crypt segment offset matches `data_offset`.
        // Partial mid-format writes that don't yet parse as JSON are allowed;
        // once the full JSON lands, the offset check enforces consistency.
        if let Ok(Some(actual)) = parse_luks2_data_offset(&updated) {
            if actual != i.luks_data_offset {
                return Err(format!(
                    "enclave write produced LUKS2 primary header with data offset {actual}, \
                     expected LUKS_DATA_OFFSET {} (fail-stop)",
                    i.luks_data_offset
                ));
            }
            let hdr_size = u64::from_be_bytes(updated[8..16].try_into().unwrap()) as usize;
            if updated.len() >= hdr_size.saturating_mul(2) {
                if let Ok(Some(sec_actual)) = parse_luks2_data_offset_with_magic(
                    &updated[hdr_size..],
                    LUKS2_SECONDARY_MAGIC,
                ) {
                    if sec_actual != i.luks_data_offset {
                        return Err(format!(
                            "enclave write produced LUKS2 secondary header with data offset \
                             {sec_actual}, expected LUKS_DATA_OFFSET {} (fail-stop)",
                            i.luks_data_offset
                        ));
                    }
                }
            }
        }

        i.luks_pinned = updated;
        i.luks_seq = i.luks_seq.saturating_add(1);
        let seq = i.luks_seq;
        let snapshot = i.luks_pinned.clone();
        i.luks_history.push_back((seq, snapshot));
        Self::prune_luks_history(&mut i);
        Ok(())
    }

    /// Reply-side: whether `handle` has an active LUKS header read watch.
    pub fn has_luks_read(&self, handle: u64) -> bool {
        self.inner.lock().unwrap().luks_reads.contains_key(&handle)
    }

    fn matches_luks_snapshot(
        pinned: &[u8],
        luks_data_offset: u64,
        offset: u64,
        read_end: u64,
        payload: &[u8],
    ) -> Result<(), String> {
        let pin_len = pinned.len() as u64;

        // 1. Byte-for-byte verification of any overlap with `[0, pin_len)`.
        if offset < pin_len {
            let hi = std::cmp::min(read_end, pin_len);
            let p_end = (hi - offset) as usize;
            let pin_start = offset as usize;
            let pin_end = hi as usize;
            if payload[..p_end] != pinned[pin_start..pin_end] {
                return Err("swapped or tampered".into());
            }
        }

        // 2. Reject any unexpected LUKS2 primary/secondary header magic at
        //    standard secondary probe offsets outside `[0, pin_len)`.
        for &sec_off in LUKS2_SECONDARY_OFFSETS {
            if sec_off < pin_len || sec_off.saturating_add(6) > luks_data_offset {
                continue;
            }
            if offset <= sec_off && read_end >= sec_off + 6 {
                let rel = (sec_off - offset) as usize;
                let magic = &payload[rel..rel + 6];
                if magic == LUKS2_MAGIC || magic == LUKS2_SECONDARY_MAGIC {
                    return Err(format!("unexpected unpinned LUKS2 header at secondary offset {sec_off}"));
                }
            }
        }
        Ok(())
    }

    /// Reply-side: verify a read reply overlapping `[0, data_offset)` against
    /// the pinned LUKS2 header snapshots at or after the read's issue-time
    /// `luks_seq`, and confirm no unpinned secondary LUKS2 header appeared at
    /// a standard probe offset.
    pub fn verify_luks_read(&self, handle: u64, payload: &[u8]) -> Result<(), String> {
        let mut i = self.inner.lock().unwrap();
        let Some((offset, length, accept_from_seq)) = i.luks_reads.remove(&handle) else {
            return Ok(());
        };
        if payload.len() != length as usize {
            Self::prune_luks_history(&mut i);
            return Err(format!(
                "LUKS header read (handle {handle}) payload length {} != expected {length}",
                payload.len()
            ));
        }
        let read_end = offset.saturating_add(length as u64);
        let luks_data_offset = i.luks_data_offset;

        let mut last_err = None;
        for (seq, pinned) in i.luks_history.iter().rev() {
            if *seq < accept_from_seq {
                break;
            }
            match Self::matches_luks_snapshot(pinned, luks_data_offset, offset, read_end, payload) {
                Ok(()) => {
                    Self::prune_luks_history(&mut i);
                    return Ok(());
                }
                Err(e) => {
                    if last_err.is_none() {
                        last_err = Some(e);
                    }
                }
            }
        }

        Self::prune_luks_history(&mut i);
        let detail = last_err.unwrap_or_else(|| "swapped or tampered".into());
        Err(format!(
            "LUKS2 header read (handle {handle}, offset {offset}, len {length}) does not \
             match the boot-verified header ({detail}): the storage host swapped or tampered with \
             the LUKS2 header (TOCTOU rollback attack); refusing to serve"
        ))
    }

    /// Issue-side (request proxy): register a read that fully covers the
    /// region. `payload_offset` locates the region inside the read payload.
    pub fn watch_read(&self, handle: u64, payload_offset: usize) {
        let mut i = self.inner.lock().unwrap();
        let accept_from = i.history.back().map(|(s, _)| *s).unwrap_or(0);
        i.reads.insert(
            handle,
            ReadWatch {
                payload_offset,
                accept_from_seq: accept_from,
            },
        );
    }

    /// Gate-side (request proxy): register a gated write's new commitment,
    /// in pin order (the pin actor drains jobs FIFO, so seqs assigned here
    /// match the order commitments land in `history`).
    pub fn begin_pending(&self, handle: u64, commitment: [u8; 32]) {
        let mut i = self.inner.lock().unwrap();
        let seq = i.next_seq;
        i.next_seq += 1;
        i.pending.insert(handle, (seq, commitment));
    }

    fn prune_sb_history(i: &mut RegionWatchInner) {
        let floor = i
            .reads
            .values()
            .map(|w| w.accept_from_seq)
            .min()
            .unwrap_or_else(|| i.history.back().map(|(s, _)| *s).unwrap_or(0));
        while i.history.len() > 1 {
            if i.history[0].0 >= floor && i.history.len() <= MAX_SB_HISTORY {
                break;
            }
            i.history.pop_front();
        }
    }

    /// PinOk (pin actor): move the write's commitment from pending to
    /// history, then prune history entries too old to ever be an
    /// acceptable answer again: with reads in flight, the floor is the
    /// oldest in-flight read's `accept_from_seq` (its issue-time state);
    /// with none, the floor is the newest entry (older content can only
    /// ever be served to a read issued before it was superseded, and no
    /// such read exists). Keeps the per-read scan bounded instead of
    /// growing with every commit, and enforces [`MAX_SB_HISTORY`] even if a
    /// hostile host stalls a read indefinitely.
    pub fn commit(&self, handle: u64) {
        let mut i = self.inner.lock().unwrap();
        let Some((seq, c)) = i.pending.remove(&handle) else {
            warn!(
                handle,
                "pin completed for a handle with no pending watch entry (bookkeeping bug?)"
            );
            return;
        };
        i.history.push_back((seq, c));
        Self::prune_sb_history(&mut i);
    }

    /// Reply-side: the payload offset recorded for `handle`, if this read
    /// covers the region (and must be verified after extraction).
    pub fn read_payload_offset(&self, handle: u64) -> Option<usize> {
        self.inner
            .lock()
            .unwrap()
            .reads
            .get(&handle)
            .map(|w| w.payload_offset)
    }

    /// Reply-side: verify a read reply's captured region bytes against
    /// "content at least as fresh as when the read was issued". Unwatched
    /// handles pass through. A mismatch is rollback evidence; the returned
    /// string is the fatal reason.
    pub fn verify_read(&self, handle: u64, region: &[u8]) -> Result<(), String> {
        let mut i = self.inner.lock().unwrap();
        let Some(w) = i.reads.remove(&handle) else {
            return Ok(());
        };
        let hash = commitment_of_region(region);
        let fresh = i
            .history
            .iter()
            .any(|(s, c)| *s >= w.accept_from_seq && *c == hash)
            || i.pending
                .values()
                .any(|(s, c)| *s >= w.accept_from_seq && *c == hash);
        Self::prune_sb_history(&mut i);
        if fresh {
            Ok(())
        } else {
            Err(format!(
                "superblock region read (handle {handle}) does not match any pinned state at \
                 least as fresh as its issue time: the host is serving stale device content \
                 (rollback); refusing to serve"
            ))
        }
    }

    /// Drop watch entries for `handle`. Retained for unit tests; runtime
    /// `gated_reply_proxy` now fail-stops on watched read errors instead.
    #[cfg(test)]
    pub fn drop_read(&self, handle: u64) {
        let mut i = self.inner.lock().unwrap();
        i.reads.remove(&handle);
        i.luks_reads.remove(&handle);
    }
}

/// Stream `n` payload bytes from `src` to `dst` in 32 KiB chunks while
/// capturing the leading `mirror_len` bytes (the prefix that overlaps the
/// pinned LUKS2 header window) and invoking `on_mirror_complete` BEFORE those
/// bytes are written to `dst`.
pub async fn forward_bytes_mirror_prefix<R, W, F>(
    src: &mut R,
    dst: &mut W,
    n: u64,
    mirror_len: usize,
    on_mirror_complete: F,
) -> Result<(), FatalError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnOnce(&[u8]) -> Result<(), String>,
{
    if mirror_len as u64 > n {
        return Err("mirror window exceeds payload length".into());
    }
    let mut captured = Vec::with_capacity(mirror_len);
    let mut buf = [0u8; 32 * 1024];
    let mut remaining = n;
    let mut callback = Some(on_mirror_complete);
    while remaining > 0 {
        let take = std::cmp::min(remaining as usize, buf.len());
        src.read_exact(&mut buf[..take]).await?;

        if captured.len() < mirror_len {
            let need = std::cmp::min(take, mirror_len - captured.len());
            captured.extend_from_slice(&buf[..need]);
            if captured.len() == mirror_len {
                if let Some(cb) = callback.take() {
                    cb(&captured).map_err(|e| -> FatalError { e.into() })?;
                }
            }
        }

        remaining -= take as u64;
        dst.write_all(&buf[..take]).await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Streaming extraction (request path)
// ---------------------------------------------------------------------------

/// Stream `n` payload bytes from `src` to `dst` in 32 KiB chunks (the
/// proven-safe vsock write size, see `forward_bytes` in main.rs) while
/// copying out `payload[extract_off .. extract_off + extract_len]`.
///
/// Used on superblock writes: the payload is forwarded to the host
/// unmodified and the region's new content is captured for hashing,
/// without ever buffering the whole payload.
///
/// `on_window_complete` fires the instant the extraction window is fully
/// captured, BEFORE the chunk carrying its last bytes is written to `dst`.
/// The host learns the region's new content only from what we forward, so
/// anything the callback registers (the pending pin commitment) is
/// registered before the host can possibly act on the new content — this
/// ordering is what lets a read racing the write accept the new content
/// without a false-positive rollback verdict.
pub async fn forward_bytes_extract<R, W, F>(
    src: &mut R,
    dst: &mut W,
    n: u64,
    extract_off: usize,
    extract_len: usize,
    on_window_complete: F,
) -> Result<Vec<u8>, FatalError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnOnce(&[u8]),
{
    if (extract_off as u64).saturating_add(extract_len as u64) > n {
        return Err("extraction window exceeds payload length".into());
    }
    let mut out = vec![0u8; extract_len];
    let mut buf = [0u8; 32 * 1024];
    let mut pos: u64 = 0;
    let mut remaining = n;
    let mut callback = Some(on_window_complete);
    while remaining > 0 {
        let take = std::cmp::min(remaining as usize, buf.len());
        src.read_exact(&mut buf[..take]).await?;

        // Copy the intersection of [pos, pos+take) with the window.
        let lo = std::cmp::max(pos, extract_off as u64);
        let hi = std::cmp::min(pos + take as u64, (extract_off + extract_len) as u64);
        if lo < hi {
            let src_start = (lo - pos) as usize;
            let dst_start = (lo - extract_off as u64) as usize;
            let len = (hi - lo) as usize;
            out[dst_start..dst_start + len].copy_from_slice(&buf[src_start..src_start + len]);
        }
        pos += take as u64;
        remaining -= take as u64;

        // Fire the callback the moment the window closes, before this
        // chunk reaches `dst` (see the doc comment for the ordering
        // argument).
        if pos >= (extract_off + extract_len) as u64 {
            if let Some(cb) = callback.take() {
                cb(&out);
            }
        }

        dst.write_all(&buf[..take]).await?;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// The pin gate (reply path)
// ---------------------------------------------------------------------------

/// Per-handle pin progress, shared between the request task (which gates
/// a handle), the pin actor (which resolves it), and the reply pump
/// (which holds / releases the NBD reply).
#[derive(Clone, Debug)]
enum PinStatus {
    /// Pin RPC in flight (or about to be); the reply must be held.
    Pending,
    /// Durable PinOk received; the reply may pass.
    Ok,
    /// Pin failed; carries the reason. Fail-stop.
    Failed(String),
}

/// What the reply pump should do with a reply (or a parked reply) for a
/// given handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateCheck {
    /// Handle was never gated: forward immediately.
    NotGated,
    /// Pin still in flight: hold the reply.
    Hold,
    /// Durable PinOk arrived: forward (the gate entry is consumed).
    Pass,
    /// Pin failed: fail-stop with this reason.
    Fail(String),
}

/// Shared gate state. Plain `std::sync::Mutex` (never held across an
/// await); wake-ups travel separately over the pump's nudge channel.
#[derive(Default)]
pub struct PinGate {
    inner: Mutex<HashMap<u64, PinStatus>>,
}

impl PinGate {
    /// Fresh gate with no gated handles.
    pub fn new() -> Self {
        Self::default()
    }

    /// Gate `handle`: its NBD reply must be held until the pin resolves.
    /// MUST be called before the corresponding request is forwarded to
    /// the host (so the gate entry exists before the reply can arrive).
    pub fn begin(&self, handle: u64) {
        self.inner
            .lock()
            .unwrap()
            .insert(handle, PinStatus::Pending);
    }

    /// Resolve `handle`'s pin as durably acknowledged.
    pub fn finish_ok(&self, handle: u64) {
        self.inner.lock().unwrap().insert(handle, PinStatus::Ok);
    }

    /// Resolve `handle`'s pin as failed (fail-stop reason attached).
    pub fn finish_err(&self, handle: u64, reason: String) {
        self.inner
            .lock()
            .unwrap()
            .insert(handle, PinStatus::Failed(reason));
    }

    /// Consult (and on `Pass`, consume) the gate for `handle`.
    pub fn check(&self, handle: u64) -> GateCheck {
        let mut map = self.inner.lock().unwrap();
        match map.get(&handle) {
            None => GateCheck::NotGated,
            Some(PinStatus::Pending) => GateCheck::Hold,
            Some(PinStatus::Ok) => {
                map.remove(&handle);
                GateCheck::Pass
            }
            Some(PinStatus::Failed(reason)) => GateCheck::Fail(reason.clone()),
        }
    }
}

// ---------------------------------------------------------------------------
// Pin actor
// ---------------------------------------------------------------------------

/// One queued superblock pin: the gated NBD handle and the commitment
/// hashed off the write payload.
#[derive(Clone, Copy, Debug)]
pub struct PinJob {
    /// NBD request handle whose reply is gated on this pin.
    pub handle: u64,
    /// `SHA-256(region ciphertext)` to pin.
    pub commitment: [u8; 32],
}

/// Hooks handed to the request proxy when the wiring is enabled.
pub struct SyncHooks {
    /// Shared gate; `begin` is called per superblock write.
    pub gate: Arc<PinGate>,
    /// Queue feeding the pin actor.
    pub pin_tx: mpsc::Sender<PinJob>,
    /// Runtime region watch: superblock-covering reads are verified
    /// against pinned history, gated writes register their new
    /// commitment here before the PinJob is queued.
    pub watch: Arc<RegionWatch>,
}

/// Issues one Pin RPC. Abstracted from the network client so the actor's
/// gate/ordering semantics are testable without a Noise stack.
#[allow(async_fn_in_trait)]
pub trait Pinner {
    /// Pin `commitment`; resolve only once the ack is durable. An `Err`
    /// is fatal for the whole device.
    async fn pin(&mut self, commitment: [u8; 32]) -> Result<(), String>;
}

/// How many times a failed pin may trigger a session re-establishment
/// before the fail-stop policy takes over. Each attempt is a FULL new
/// session (fresh dial through the relay, which fails over to a healthy
/// cluster node, then a fresh Noise handshake and MUTUAL attestation),
/// so reconnection never weakens authentication. Bounded so a truly
/// unreachable oracle still fail-stops promptly.
pub const SYNC_RECONNECT_ATTEMPTS: u32 = 3;

/// Pause before each reconnect attempt: long enough for relay failover
/// to route around a restarting cluster node, short enough that a gated
/// superblock write does not stall the guest noticeably.
pub const SYNC_RECONNECT_BACKOFF: Duration = Duration::from_secs(2);

/// Whether a pin failure is plausibly a dropped connection (a cluster
/// node restart severs the relay splice) rather than a protocol-level
/// answer. Only these trigger reconnection; a structured `Rpc` refusal,
/// a malformed frame, or a protocol mismatch stay immediately fatal,
/// because retrying them against another node would repeat the same
/// answer (or mask a real bug).
///
/// `Rpc(Unavailable)` is deliberately NOT in here: it is retryable, but
/// on the SAME session and under its own wall-clock budget rather than
/// by reconnecting. See [`PinFailure`] and [`SYNC_UNAVAILABLE_BUDGET`].
pub fn pin_error_is_retryable(e: &ClientError) -> bool {
    matches!(e, ClientError::Io(_) | ClientError::ConnectionClosed)
}

/// Whether the oracle answered the documented transient "no durable
/// quorum right now" refusal. This is the ONE structured `Rpc` error the
/// client retries: the synchronizer returns it while it cannot commit
/// (no leader during an election, or quorum lost while nodes rejoin), a
/// condition that clears on its own in seconds to minutes.
///
/// After a write, `Unavailable` means "outcome unknown", not "not applied":
/// the oracle bounds how long it waits for a quorum, and an entry it gave up
/// waiting for can still commit later. A retried pin names the same
/// `expected_version`, so a first attempt that did commit comes back as a
/// `VersionConflict` that the `Get` resolves to our own commitment.
pub fn pin_error_is_unavailable(e: &ClientError) -> bool {
    matches!(e, ClientError::Rpc(RpcError::Unavailable))
}

/// Wall-clock ceiling for tolerating `Rpc(Unavailable)` on one pin.
///
/// The oracle answers `Unavailable` while it has no quorum to commit
/// with, for example while restarted nodes are being re-admitted as
/// voters, which can take minutes. The reconnect budget alone
/// (3 reconnects x [`SYNC_RECONNECT_BACKOFF`] + RPC timeouts, ~96 s worst
/// case) is shorter than that.
///
/// Five minutes covers a rejoin with slack while keeping the
/// fail-stop policy intact: the budget is a DEADLINE checked against the
/// wall clock, not an attempt count, so the 30 s [`SYNC_RPC_TIMEOUT`]
/// cannot inflate it, and once it expires the pin fails exactly as
/// before. Throughout, the gated NBD reply stays parked — the kernel
/// never sees an ack for an unpinned superblock write, which is the
/// property the anti-rollback design rests on.
pub const SYNC_UNAVAILABLE_BUDGET: Duration = Duration::from_secs(300);

/// Wall-clock ceiling for tolerating `Rpc(Unavailable)` on boot-time `Get`
/// and `Register` RPCs (e.g. a brief Raft leader election during enclave boot).
pub const SYNC_BOOT_UNAVAILABLE_BUDGET: Duration = Duration::from_secs(60);

/// Pause between re-submissions while the oracle is answering
/// `Unavailable`. Short enough to catch the quorum coming back promptly,
/// long enough not to hammer a cluster that is already degraded.
pub const SYNC_UNAVAILABLE_BACKOFF: Duration = Duration::from_secs(2);

/// How the pin retry loop may respond to a failed attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinFailure {
    /// Fail-stop immediately: a definitive refusal (Unauthorized, a
    /// genuine fork, a protocol violation) that retrying cannot change.
    Fatal,
    /// The session looks dead (I/O error, closed connection, timeout):
    /// re-establish it, bounded by [`SYNC_RECONNECT_ATTEMPTS`].
    Session,
    /// The oracle is up but has no durable quorum right now: re-submit
    /// on the same session until [`SYNC_UNAVAILABLE_BUDGET`] expires.
    Unavailable,
}

/// Classify a [`ClientError`] for the pin retry loop.
pub fn classify_pin_error(e: &ClientError) -> PinFailure {
    if pin_error_is_unavailable(e) {
        PinFailure::Unavailable
    } else if pin_error_is_retryable(e) {
        PinFailure::Session
    } else {
        PinFailure::Fatal
    }
}

/// Re-establishes a full session after a dropped connection. Returns
/// the new client AND the key its attestation bound, which MUST equal
/// the old key (same enclave, same `/dev/nsm`, same PCRs): a mismatch
/// would mean our own attested identity changed mid-run, which is
/// fatal. Boxed so [`SyncPinner`] stays a nameable type.
pub type Reconnector<S> = Box<
    dyn FnMut() -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(Client<S>, PcrKey), String>> + Send>,
        > + Send,
>;

/// Production [`Pinner`]: the authenticated synchronizer session, with
/// [`SYNC_RPC_TIMEOUT`] applied per RPC and bounded session
/// re-establishment on dropped connections.
///
/// The pinner tracks the key's current per-key `Version` and names it as
/// the compare-and-swap `expected_version` on every pin: two live writers
/// for one key (a host-booted clone pair shares the image's PCRs) can then
/// never both keep pinning — the loser's first divergent pin is rejected
/// with `VersionConflict` instead of silently last-write-winning, which is
/// what stops a forked volume's acknowledged writes from being rolled back
/// undetected. A `VersionConflict` is NOT immediately fatal: an earlier
/// attempt of the SAME pin may have committed before its ack was lost
/// (the at-least-once retry semantics), so we disambiguate with a `Get` —
/// current commitment == ours means our pin landed (idempotent success);
/// anything else is a genuine fork and fatal.
pub struct SyncPinner<S> {
    client: Client<S>,
    key: PcrKey,
    /// The version we currently believe the key is at (the next pin's CAS
    /// input). Seeded from the boot `Get`/registration and advanced by
    /// every successful pin.
    expected: Version,
    reconnect: Option<Reconnector<S>>,
}

/// One pin RPC under [`SYNC_RPC_TIMEOUT`], naming `*expected` as the
/// compare-and-swap version and advancing it on success.
///
/// A `VersionConflict` is resolved with [`disambiguate_conflict`]: did an
/// earlier attempt of THIS pin commit before its ack was lost, or is a
/// different writer ahead of us (a fork)? This is what makes a retry safe
/// when the oracle answered an earlier attempt `Unavailable` (outcome
/// unknown) and that attempt committed anyway: the retry names the same
/// `expected`, fails the CAS, and the `Get` finds our own commitment.
pub async fn pin_once_on<O>(
    oracle: &mut O,
    key: PcrKey,
    expected: &mut Version,
    commitment: [u8; 32],
) -> Result<(), (PinFailure, String)>
where
    O: BootOracle,
{
    match tokio::time::timeout(
        SYNC_RPC_TIMEOUT,
        oracle.pin(key, *expected, Commitment(commitment)),
    )
    .await
    {
        Ok(Ok(version)) if version.0 == expected.0 + 1 => {
            debug!(version = version.0, "superblock pin durably acknowledged");
            *expected = version;
            Ok(())
        }
        // A compare-and-swap from `expected` lands at exactly `expected + 1`;
        // any other answer is not our pin.
        Ok(Ok(version)) => Err((
            PinFailure::Fatal,
            format!(
                "pin from version {} answered version {}: not the compare-and-swap \
                 this client sent; refusing to keep serving",
                expected.0, version.0
            ),
        )),
        // The oracle does not know our key. A running enclave was
        // registered (or transitioned) at boot, so this oracle has lost
        // that state or is another cluster. Never re-register: that would
        // start a second history of this volume.
        Ok(Err(ClientError::Rpc(RpcError::NotFound))) => Err((
            PinFailure::Fatal,
            "pin answered NotFound: the synchronizer does not know this enclave's key \
             (its state is lost, or this is another cluster); refusing to keep serving"
                .to_string(),
        )),
        Ok(Err(ClientError::Rpc(RpcError::VersionConflict))) => {
            let expected_next = expected
                .0
                .checked_add(1)
                .map(Version)
                .ok_or_else(|| {
                    (
                        PinFailure::Fatal,
                        "pin version overflow (u64::MAX); refusing to keep serving".to_string(),
                    )
                })?;
            *expected = disambiguate_conflict(oracle, key, commitment, expected_next).await?;
            Ok(())
        }
        Ok(Err(e)) => Err((classify_pin_error(&e), format!("pin rpc failed: {e}"))),
        // A timeout is indistinguishable from a dead node: retryable.
        Err(_) => Err((
            PinFailure::Session,
            format!("pin rpc timed out after {SYNC_RPC_TIMEOUT:?} (synchronizer unreachable)"),
        )),
    }
}

/// One pin attempt plus the session re-establishment hook, factored out
/// of [`SyncPinner`] so [`pin_with_retries`] (and its tests) can drive
/// the retry policy without a Noise stack.
#[allow(async_fn_in_trait)]
pub trait PinAttempt {
    /// Issue one Pin on the current session, resolving a
    /// `VersionConflict` against our own committed pin.
    async fn pin_once(&mut self, commitment: [u8; 32]) -> Result<(), (PinFailure, String)>;
    /// Whether a session re-establishment hook is configured at all.
    fn can_reconnect(&self) -> bool;
    /// Re-establish the session (fresh dial, handshake and MUTUAL
    /// attestation). `Err((PinFailure::Session, _))` just burns one
    /// attempt of the caller's budget; `Err((PinFailure::Fatal, _))`
    /// aborts immediately.
    async fn reconnect_session(&mut self) -> Result<(), (PinFailure, String)>;
}

impl<S> PinAttempt for SyncPinner<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    async fn pin_once(&mut self, commitment: [u8; 32]) -> Result<(), (PinFailure, String)> {
        pin_once_on(&mut self.client, self.key, &mut self.expected, commitment).await
    }

    fn can_reconnect(&self) -> bool {
        self.reconnect.is_some()
    }

    async fn reconnect_session(&mut self) -> Result<(), (PinFailure, String)> {
        let key_before = self.key;
        let reconnect = self
            .reconnect
            .as_mut()
            .ok_or((PinFailure::Fatal, "no reconnector configured".to_string()))?;
        let (client, key) = reconnect().await.map_err(|e| {
            (
                PinFailure::Session,
                format!("session re-establishment failed: {e}"),
            )
        })?;
        if key != key_before {
            // NOT retryable: our own attested identity changing mid-run
            // is fatal, and the caller must not paper over it.
            return Err((
                PinFailure::Fatal,
                format!(
                    "reconnected session attested a DIFFERENT key ({key:?} != {key_before:?}); \
                     our own identity cannot change mid-run, refusing"
                ),
            ));
        }
        self.client = client;
        Ok(())
    }
}

/// The retry policy around a single logical pin, shared by
/// [`SyncPinner`] and its tests.
///
/// Two independent, both-bounded tolerances, then fail-stop:
///
/// * [`PinFailure::Session`] (dropped connection / RPC timeout):
///   at most [`SYNC_RECONNECT_ATTEMPTS`] full session re-establishments,
///   exactly as before.
/// * [`PinFailure::Unavailable`] (the oracle has no durable quorum right
///   now): re-submit on the SAME session every
///   [`SYNC_UNAVAILABLE_BACKOFF`] until the
///   [`SYNC_UNAVAILABLE_BUDGET`] deadline, then fail-stop.
///
/// SAFETY: neither tolerance ever lets an unpinned write be acked. The
/// gated NBD reply stays parked for the whole loop, and re-submitting is
/// safe under the documented at-least-once semantics: a duplicate Pin
/// either passes the CAS again (the oracle deduplicates a committed
/// entry) or comes back `VersionConflict`, which
/// [`disambiguate_conflict`] resolves with a `Get` — our own commitment
/// means the earlier attempt landed, ANY other commitment is a fork and
/// stays fatal. Every pre-existing fail-stop reason ([`PinFailure::Fatal`]:
/// Unauthorized, attestation failure, mismatched commitment, protocol
/// violation) still fails on the first answer.
///
/// Both budgets are monotone (an attempt counter and a fixed deadline
/// taken at the first `Unavailable`), so the loop always terminates.
pub async fn pin_with_retries<T>(session: &mut T, commitment: [u8; 32]) -> Result<(), String>
where
    T: PinAttempt,
{
    let mut reconnects: u32 = 0;
    let mut unavailable_deadline: Option<tokio::time::Instant> = None;
    let mut last_err;

    loop {
        match session.pin_once(commitment).await {
            Ok(()) => return Ok(()),
            Err((PinFailure::Fatal, msg)) => return Err(msg),
            Err((PinFailure::Unavailable, msg)) => {
                let deadline = *unavailable_deadline
                    .get_or_insert_with(|| tokio::time::Instant::now() + SYNC_UNAVAILABLE_BUDGET);
                // Deadline-based, and checked BEFORE sleeping: the 30 s
                // RPC timeout can never push the loop past the budget by
                // more than the attempt already in flight.
                if tokio::time::Instant::now() + SYNC_UNAVAILABLE_BACKOFF >= deadline {
                    return Err(format!(
                        "pin still Unavailable after the {SYNC_UNAVAILABLE_BUDGET:?} \
                         no-quorum budget: {msg}"
                    ));
                }
                warn!(
                    last_err = %msg,
                    "oracle reports no durable quorum; re-submitting the pin within the budget"
                );
                tokio::time::sleep(SYNC_UNAVAILABLE_BACKOFF).await;
                continue;
            }
            Err((PinFailure::Session, msg)) => {
                if !session.can_reconnect() {
                    return Err(msg);
                }
                last_err = msg;
                // Bounded re-establishment. A re-establishment that
                // itself fails burns one attempt and retries the DIAL,
                // not the pin (an RPC on a known-dead session would only
                // wait out the RPC timeout).
                loop {
                    if reconnects >= SYNC_RECONNECT_ATTEMPTS {
                        return Err(format!(
                            "pin failed after {SYNC_RECONNECT_ATTEMPTS} session \
                             re-establishments: {last_err}"
                        ));
                    }
                    reconnects += 1;
                    warn!(
                        attempt = reconnects,
                        last_err, "pin failed on a dropped session; re-establishing"
                    );
                    tokio::time::sleep(SYNC_RECONNECT_BACKOFF).await;
                    match session.reconnect_session().await {
                        Ok(()) => break,
                        Err((PinFailure::Fatal, e)) => return Err(e),
                        Err((_, e)) => last_err = e,
                    }
                }
                info!(
                    attempt = reconnects,
                    "session re-established; retrying the pin"
                );
            }
        }
    }
}

impl<S> Pinner for SyncPinner<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    async fn pin(&mut self, commitment: [u8; 32]) -> Result<(), String> {
        pin_with_retries(self, commitment).await
    }
}

/// Drain [`PinJob`]s in order, resolving the gate after each durable
/// ack and nudging the reply pump. Any pin failure marks the gate and
/// returns an error, which tears the whole nbd-client down (fail-stop).
/// Returns `Ok(())` when the job queue closes (request proxy ended).
pub async fn pin_actor<P>(
    mut pinner: P,
    gate: Arc<PinGate>,
    watch: Arc<RegionWatch>,
    mut rx: mpsc::Receiver<PinJob>,
    nudge: mpsc::UnboundedSender<()>,
) -> Result<(), FatalError>
where
    P: Pinner,
{
    while let Some(job) = rx.recv().await {
        match pinner.pin(job.commitment).await {
            Ok(()) => {
                watch.commit(job.handle);
                gate.finish_ok(job.handle);
                let _ = nudge.send(());
            }
            Err(reason) => {
                gate.finish_err(job.handle, reason.clone());
                let _ = nudge.send(());
                return Err(
                    format!("synchronizer pin failed, refusing to keep serving: {reason}").into(),
                );
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Gated reply pump (replaces reply_proxy when the wiring is enabled)
// ---------------------------------------------------------------------------

/// Cancel-safe accumulation of up to `target` total bytes into `buf`.
/// Returns the number of bytes appended by this call (0 = EOF).
async fn read_into<R>(src: &mut R, buf: &mut Vec<u8>, target: usize) -> std::io::Result<usize>
where
    R: AsyncRead + Unpin,
{
    let remaining = target - buf.len();
    let mut limited = src.take(remaining as u64);
    limited.read_buf(buf).await
}

/// Forward NBD replies from the host to the kernel, holding the reply of
/// each gated (superblock-write) handle until its durable PinOk.
///
/// Identical wire behavior to `reply_proxy` for ungated traffic: read
/// replies stream their payload through a 32 KiB buffer, errored reads
/// are forwarded without payload. Gated write replies (16-byte header,
/// no payload) are parked in a side map and written out when the pin
/// actor nudges; everything else keeps flowing meanwhile, so unrelated
/// requests are never stalled. A failed or host-errored gated write is
/// fatal (fail-stop).
///
/// Additionally, every read reply that fully covers the superblock region
/// is captured en route and verified against the pinned history
/// ([`RegionWatch`]): the host cannot tell these verifications apart from
/// btrfs's own superblock reads, so it cannot serve a rolled-back device
/// after the (recognizable) pre-attach boot read — the boot-TOCTOU this
/// pump exists to close. A mismatch is fatal.
pub async fn gated_reply_proxy<R, W>(
    mut from_host: R,
    mut to_kernel: W,
    inflight: Arc<Mutex<HashMap<u64, u32>>>,
    gate: Arc<PinGate>,
    watch: Arc<RegionWatch>,
    mut nudge_rx: mpsc::UnboundedReceiver<()>,
) -> Result<(), FatalError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut stashed: HashMap<u64, [u8; 16]> = HashMap::new();
    let mut header: Vec<u8> = Vec::with_capacity(16);
    let mut nudge_open = true;

    loop {
        // Accumulate one 16-byte reply header, processing pin releases
        // while we wait. `read_into` is cancel-safe (partial progress
        // stays in `header`), so the select! cannot lose bytes.
        header.clear();
        while header.len() < 16 {
            tokio::select! {
                res = read_into(&mut from_host, &mut header, 16) => {
                    let n = res?;
                    if n == 0 {
                        if header.is_empty() && stashed.is_empty() {
                            tracing::debug!("gated_reply_proxy: host side EOF");
                            return Ok(());
                        }
                        return Err("host stream closed mid-reply or with gated superblock \
                                    replies still pending"
                            .into());
                    }
                }
                maybe = nudge_rx.recv(), if nudge_open => {
                    match maybe {
                        Some(()) => {
                            flush_stashed(&mut to_kernel, &mut stashed, &gate).await?;
                        }
                        None => nudge_open = false,
                    }
                }
            }
        }

        let magic = u32::from_be_bytes(header[0..4].try_into().unwrap());
        if magic != nbd::NBD_SIMPLE_REPLY_MAGIC {
            return Err(format!("bad NBD reply magic: {magic:#x}").into());
        }
        let error = u32::from_be_bytes(header[4..8].try_into().unwrap());
        let handle = u64::from_be_bytes(header[8..16].try_into().unwrap());
        let read_len = inflight.lock().unwrap().remove(&handle);

        if let Some(len) = read_len {
            // Read replies are never gated (only writes are), but any read
            // that covers the superblock region OR overlaps the LUKS2 header
            // area `[0, data_offset)` IS verified before any of its bytes
            // reach the kernel: buffer the reply, run the active verifiers,
            // and only then forward. Unwatched reads stream through as before.
            // The payload length comes from the kernel-issued request (bounded
            // by the kernel's own request-size caps), never the host.
            let sb_offset = watch.read_payload_offset(handle);
            let luks_watched = watch.has_luks_read(handle);
            if sb_offset.is_some() || luks_watched {
                if error != 0 {
                    // Fail-stop on any host-reported error for a watched
                    // primary-superblock or LUKS2-header read: forwarding
                    // EIO to the kernel would let btrfs/cryptsetup fall back
                    // to an unwatched backup superblock or secondary header.
                    return Err(format!(
                        "fatal: host returned NBD error {error} on watched {} read \
                         (handle {handle}); refusing to allow fallback to unwatched copy",
                        if sb_offset.is_some() {
                            "superblock"
                        } else {
                            "LUKS2 header"
                        }
                    )
                    .into());
                }
                let mut payload = vec![0u8; len as usize];
                from_host.read_exact(&mut payload).await?;
                if let Some(payload_offset) = sb_offset {
                    let region = &payload[payload_offset..payload_offset + SB_REGION_LEN];
                    watch
                        .verify_read(handle, region)
                        .map_err(|e| format!("fatal: {e}"))?;
                    debug!(
                        handle,
                        "superblock region read verified against pinned history"
                    );
                }
                if luks_watched {
                    watch
                        .verify_luks_read(handle, &payload)
                        .map_err(|e| format!("fatal: {e}"))?;
                    debug!(handle, "LUKS2 header read verified against boot pin");
                }
                to_kernel.write_all(&header).await?;
                to_kernel.write_all(&payload).await?;
                to_kernel.flush().await?;
            } else {
                to_kernel.write_all(&header).await?;
                if error == 0 {
                    crate::forward_bytes(&mut from_host, &mut to_kernel, len as u64).await?;
                } else {
                    warn!(error, handle, "NBD read reply errored");
                }
                to_kernel.flush().await?;
            }
            continue;
        }

        // Non-read reply: consult the gate.
        match gate.check(handle) {
            GateCheck::NotGated => {
                to_kernel.write_all(&header).await?;
                to_kernel.flush().await?;
            }
            GateCheck::Pass => {
                if error != 0 {
                    // The host failed the superblock write we already
                    // pinned (or are pinning): the device and the pinned
                    // state have diverged. Fail-stop; the next boot's
                    // verify would refuse this device anyway.
                    return Err(format!(
                        "host failed a gated superblock write (NBD error {error}); \
                         device no longer matches pinned state"
                    )
                    .into());
                }
                to_kernel.write_all(&header).await?;
                to_kernel.flush().await?;
            }
            GateCheck::Hold => {
                if error != 0 {
                    return Err(format!(
                        "host failed a gated superblock write (NBD error {error}) while \
                         its pin was in flight"
                    )
                    .into());
                }
                debug!(handle, "holding superblock write reply until durable PinOk");
                stashed.insert(handle, header[..16].try_into().unwrap());
            }
            GateCheck::Fail(reason) => {
                return Err(format!("superblock pin failed: {reason}").into());
            }
        }
    }
}

/// Re-examine every parked reply after a pin-actor nudge, releasing the
/// ones whose pin completed. A `Fail` (or a gate entry that vanished,
/// which would be a bookkeeping bug) is fatal.
async fn flush_stashed<W>(
    to_kernel: &mut W,
    stashed: &mut HashMap<u64, [u8; 16]>,
    gate: &PinGate,
) -> Result<(), FatalError>
where
    W: AsyncWrite + Unpin,
{
    let handles: Vec<u64> = stashed.keys().copied().collect();
    for handle in handles {
        match gate.check(handle) {
            GateCheck::Hold => {}
            GateCheck::Pass => {
                let hdr = stashed.remove(&handle).expect("stashed handle present");
                debug!(handle, "releasing superblock write reply (PinOk)");
                to_kernel.write_all(&hdr).await?;
                to_kernel.flush().await?;
            }
            GateCheck::Fail(reason) => {
                return Err(format!("superblock pin failed: {reason}").into());
            }
            GateCheck::NotGated => {
                return Err(format!(
                    "gate entry for stashed reply (handle {handle}) disappeared; \
                     refusing to serve with inconsistent gate state"
                )
                .into());
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Upgrade-link fetch (chain-host, #46)
// ---------------------------------------------------------------------------

/// Run chain-host's fetch verb on an established stream: write one
/// zero-length frame (`u32 BE 0`, exactly 4 zero bytes, where the
/// submit path puts a link), read back `[u32 BE len | CBOR ChainLink]`
/// carrying the enclave's LATEST upgrade link, or a zero length when
/// none exists.
///
/// Returns `None` for BOTH "no link" and every failure (truncated or
/// oversized frame, non-CBOR body): the fetch channel is host-relayed
/// and carries NO trust by design (the link is a bearer credential the
/// synchronizer verifies end to end), so a broken answer is
/// indistinguishable from a withheld one and must degrade to the same
/// fail-stop-as-before-#46 outcome, never a panic and never a weaker
/// verdict.
pub async fn fetch_link_over<S>(stream: &mut S) -> Option<ChainLink>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let result: Result<Option<ChainLink>, FatalError> = async {
        stream.write_all(&0u32.to_be_bytes()).await?;
        stream.flush().await?;

        let mut len_bytes = [0u8; 4];
        stream.read_exact(&mut len_bytes).await?;
        let len = u32::from_be_bytes(len_bytes);
        if len == 0 {
            return Ok(None);
        }
        if len > CHAIN_FETCH_MAX_FRAME {
            return Err(
                format!("response frame claims {len} bytes (cap {CHAIN_FETCH_MAX_FRAME})").into(),
            );
        }
        let mut buf = vec![0u8; len as usize];
        stream.read_exact(&mut buf).await?;
        let link: ChainLink = ciborium::from_reader(buf.as_slice())
            .map_err(|e| format!("response frame is not a CBOR ChainLink: {e}"))?;
        Ok(Some(link))
    }
    .await;

    match result {
        Ok(Some(link)) => {
            info!(
                sequence = ?link.sequence,
                "fetched latest upgrade link from chain-host"
            );
            Some(link)
        }
        Ok(None) => {
            debug!("chain-host has no upgrade link for this enclave");
            None
        }
        Err(e) => {
            warn!("chain-host upgrade-link fetch failed ({e}); treating as no link available");
            None
        }
    }
}

/// Dial chain-host (CID 2, port [`CHAIN_HOST_PORT`]) and fetch this
/// enclave's latest upgrade link. Best-effort by design: every failure
/// (connect refused, timeout, malformed frame) is logged at warn and
/// collapses to `None`, which the verify path treats exactly like "no
/// upgrade ever happened" (fail-stop on a written-but-unpinned device).
pub async fn fetch_latest_upgrade_link() -> Option<ChainLink> {
    let fetch = async {
        match tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(
            enclavia_vsock::host_cid().await,
            CHAIN_HOST_PORT,
        ))
        .await
        {
            Ok(mut stream) => fetch_link_over(&mut stream).await,
            Err(e) => {
                warn!("chain-host connect failed ({e}); treating as no upgrade link available");
                None
            }
        }
    };
    match tokio::time::timeout(CHAIN_FETCH_TIMEOUT, fetch).await {
        Ok(link) => link,
        Err(_) => {
            warn!(
                "chain-host upgrade-link fetch timed out after {CHAIN_FETCH_TIMEOUT:?}; \
                 treating as no upgrade link available"
            );
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Boot-time verification
// ---------------------------------------------------------------------------

/// NBD handle used for the boot-time direct superblock read, issued
/// before the kernel ever attaches (so it cannot collide with kernel
/// handles). ASCII "SYNCBOOT".
const BOOT_READ_HANDLE: u64 = 0x53594e43_424f4f54;

/// NBD handle for the boot-time LUKS2 header reads (ASCII "SYNCHDR!"),
/// same pre-attach window as [`BOOT_READ_HANDLE`].
const BOOT_HDR_READ_HANDLE: u64 = 0x53594e43_48445221;

/// Read `len` bytes at `offset` directly off the host NBD stream
/// (transmission phase, before the kernel is wired up), using `handle`.
async fn nbd_read_range<S>(
    stream: &mut S,
    handle: u64,
    offset: u64,
    len: u32,
) -> Result<Vec<u8>, FatalError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut header = [0u8; 28];
    header[0..4].copy_from_slice(&nbd::NBD_REQUEST_MAGIC.to_be_bytes());
    // bytes 4..6: command flags (zero); 6..8: type.
    header[6..8].copy_from_slice(&nbd::NBD_CMD_READ.to_be_bytes());
    header[8..16].copy_from_slice(&handle.to_be_bytes());
    header[16..24].copy_from_slice(&offset.to_be_bytes());
    header[24..28].copy_from_slice(&len.to_be_bytes());
    stream.write_all(&header).await?;
    stream.flush().await?;

    let mut reply = [0u8; 16];
    stream.read_exact(&mut reply).await?;
    let magic = u32::from_be_bytes(reply[0..4].try_into().unwrap());
    if magic != nbd::NBD_SIMPLE_REPLY_MAGIC {
        return Err(format!("boot verify: bad NBD reply magic {magic:#x}").into());
    }
    let error = u32::from_be_bytes(reply[4..8].try_into().unwrap());
    let got_handle = u64::from_be_bytes(reply[8..16].try_into().unwrap());
    if got_handle != handle {
        return Err(format!("boot verify: NBD reply for unexpected handle {got_handle:#x}").into());
    }
    if error != 0 {
        return Err(format!("boot verify: NBD read at offset {offset} failed ({error})").into());
    }
    let mut buf = vec![0u8; len as usize];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Read the pinned superblock region directly off the host NBD stream
/// (transmission phase, before the kernel is wired up).
pub async fn nbd_read_region<S>(stream: &mut S, device_offset: u64) -> Result<Vec<u8>, FatalError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    nbd_read_range(
        stream,
        BOOT_READ_HANDLE,
        device_offset,
        SB_REGION_LEN as u32,
    )
    .await
}

/// The RPCs boot verification issues on the authenticated session.
/// Abstracted from the network client (mirroring [`Pinner`]) so the
/// verify / transition flow is testable without a Noise stack.
#[allow(async_fn_in_trait)]
pub trait BootOracle {
    /// `Client::get`.
    async fn get(&mut self, key: PcrKey) -> Result<(Commitment, Version), ClientError>;
    /// `Client::register`: only the boot decision's fresh-device branch.
    async fn register(&mut self, key: PcrKey, commitment: Commitment) -> Result<(), ClientError>;
    /// `Client::pin` (compare-and-swap on a registered key).
    async fn pin(
        &mut self,
        key: PcrKey,
        expected_version: Version,
        commitment: Commitment,
    ) -> Result<Version, ClientError>;
    /// `Client::transition`: `commitment` is this volume's, as for a pin.
    async fn transition(
        &mut self,
        link: ChainLink,
        commitment: Commitment,
    ) -> Result<Version, ClientError>;
}

impl<S> BootOracle for Client<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    async fn get(&mut self, key: PcrKey) -> Result<(Commitment, Version), ClientError> {
        Client::get(self, key).await
    }
    async fn register(&mut self, key: PcrKey, commitment: Commitment) -> Result<(), ClientError> {
        Client::register(self, key, commitment).await
    }
    async fn pin(
        &mut self,
        key: PcrKey,
        expected_version: Version,
        commitment: Commitment,
    ) -> Result<Version, ClientError> {
        Client::pin(self, key, expected_version, commitment).await
    }
    async fn transition(
        &mut self,
        link: ChainLink,
        commitment: Commitment,
    ) -> Result<Version, ClientError> {
        Client::transition(self, link, commitment).await
    }
}

/// Resolve a `VersionConflict` (or `AlreadyRegistered`) with a `Get`: did an
/// earlier attempt of THIS client already land at `expected_version`?
///
/// SAFETY: the tolerance is strictly "the oracle holds the exact commitment we
/// tried to write AT `expected_version`" (`expected + 1` for a Pin, `0` for
/// initial Register). Any other commitment OR any other version means another
/// live writer touched this key and stays fail-stop.
pub async fn disambiguate_conflict<O>(
    oracle: &mut O,
    key: PcrKey,
    commitment: [u8; 32],
    expected_version: Version,
) -> Result<Version, (PinFailure, String)>
where
    O: BootOracle,
{
    match tokio::time::timeout(SYNC_RPC_TIMEOUT, oracle.get(key)).await {
        Ok(Ok((current, version)))
            if current == Commitment(commitment) && version == expected_version =>
        {
            info!(
                version = version.0,
                "pin version conflict resolved: our earlier attempt had already committed"
            );
            Ok(version)
        }
        Ok(Ok((current, version))) if current == Commitment(commitment) => Err((
            PinFailure::Fatal,
            format!(
                "pin version conflict: cluster holds matching commitment at version {} \
                 (expected {}); registration raced or another writer owns this key — \
                 volume fork detected, refusing to serve",
                version.0, expected_version.0
            ),
        )),
        Ok(Ok((_current, version))) => Err((
            PinFailure::Fatal,
            format!(
                "pin version conflict and the cluster holds a DIFFERENT commitment \
                 (version {}): a second live writer is pinning this key — volume fork \
                 detected, refusing to serve",
                version.0
            ),
        )),
        // The conflict was real but we can't even read the cluster:
        // treat like any unreachable-oracle error (retryable).
        Ok(Err(e)) => Err((
            classify_pin_error(&e),
            format!("conflict-disambiguation Get failed: {e}"),
        )),
        Err(_) => Err((
            PinFailure::Session,
            "conflict-disambiguation Get timed out (synchronizer unreachable)".to_string(),
        )),
    }
}

/// Issue a boot-time `Get`, retrying transient `RpcError::Unavailable`
/// responses (e.g. a brief Raft leader election during startup) within
/// [`SYNC_BOOT_UNAVAILABLE_BUDGET`].
async fn boot_get_with_retry<O: BootOracle>(
    oracle: &mut O,
    key: PcrKey,
    label: &str,
) -> Result<GetOutcome, FatalError> {
    let mut unavailable_deadline: Option<tokio::time::Instant> = None;
    loop {
        let result = tokio::time::timeout(SYNC_RPC_TIMEOUT, oracle.get(key))
            .await
            .map_err(|_| {
                format!(
                    "{label}: Get timed out after {SYNC_RPC_TIMEOUT:?} \
                     (synchronizer unreachable)"
                )
            })?;
        match result {
            Err(ClientError::Rpc(RpcError::Unavailable)) => {
                let deadline = *unavailable_deadline.get_or_insert_with(|| {
                    tokio::time::Instant::now() + SYNC_BOOT_UNAVAILABLE_BUDGET
                });
                if tokio::time::Instant::now() + SYNC_UNAVAILABLE_BACKOFF >= deadline {
                    return Err(format!(
                        "{label}: synchronizer Get still Unavailable after \
                         {SYNC_BOOT_UNAVAILABLE_BUDGET:?}"
                    )
                    .into());
                }
                warn!(
                    backoff = ?SYNC_UNAVAILABLE_BACKOFF,
                    "{label}: synchronizer Get returned Unavailable; retrying"
                );
                tokio::time::sleep(SYNC_UNAVAILABLE_BACKOFF).await;
            }
            other => {
                return get_outcome(other)
                    .map_err(|e| format!("{label}: synchronizer Get failed: {e}").into());
            }
        }
    }
}

/// Issue a boot-time `Register`, retrying transient `RpcError::Unavailable`
/// responses within [`SYNC_BOOT_UNAVAILABLE_BUDGET`]. An `AlreadyRegistered`
/// after a lost ack is disambiguated against our own commitment at `Version(0)`.
async fn boot_register_with_retry<O: BootOracle>(
    oracle: &mut O,
    key: PcrKey,
    commitment: Commitment,
) -> Result<(), FatalError> {
    let mut unavailable_deadline: Option<tokio::time::Instant> = None;
    loop {
        let result = tokio::time::timeout(SYNC_RPC_TIMEOUT, oracle.register(key, commitment))
            .await
            .map_err(|_| {
                format!(
                    "boot verify: Register timed out after {SYNC_RPC_TIMEOUT:?} \
                     (synchronizer unreachable)"
                )
            })?;
        match result {
            Ok(()) => return Ok(()),
            Err(ClientError::Rpc(RpcError::Unavailable)) => {
                let deadline = *unavailable_deadline.get_or_insert_with(|| {
                    tokio::time::Instant::now() + SYNC_BOOT_UNAVAILABLE_BUDGET
                });
                if tokio::time::Instant::now() + SYNC_UNAVAILABLE_BACKOFF >= deadline {
                    return Err(format!(
                        "boot verify: Register still Unavailable after \
                         {SYNC_BOOT_UNAVAILABLE_BUDGET:?}"
                    )
                    .into());
                }
                warn!(
                    backoff = ?SYNC_UNAVAILABLE_BACKOFF,
                    "boot verify: synchronizer Register returned Unavailable; retrying"
                );
                tokio::time::sleep(SYNC_UNAVAILABLE_BACKOFF).await;
            }
            Err(ClientError::Rpc(RpcError::AlreadyRegistered)) => {
                disambiguate_conflict(oracle, key, commitment.0, Version(0))
                    .await
                    .map_err(|(_, msg)| {
                        format!("boot verify: Register found the key registered: {msg}")
                    })?;
                return Ok(());
            }
            Err(e) => return Err(format!("boot verify: Register failed: {e}").into()),
        }
    }
}

/// Run the boot decision table against a live session: `Get`, compare,
/// and on a fresh device of a [`ImageRole::Genesis`] image register the
/// blank region. On the written-but-unpinned verdict, and on any unpinned
/// volume of an [`ImageRole::UpgradeTarget`] image, attempt the #46
/// staged-upgrade `Transition` (see [`transition_and_reverify`]); `upgrade_link` is the
/// LAZY chain-host fetch, awaited only on that branch. Any verdict other
/// than serve / register / successful transition propagates as a fatal
/// error.
///
/// Returns the key's current per-key version on success (the Found
/// version for a plain serve, `Version(0)` after a registration, the
/// carried-forward version after a transition): the CAS `expected_version`
/// the runtime pinner must name on its first pin.
pub async fn verify_or_register<O, F>(
    oracle: &mut O,
    key: PcrKey,
    role: ImageRole,
    region: &[u8],
    upgrade_link: F,
) -> Result<Version, FatalError>
where
    O: BootOracle,
    F: std::future::Future<Output = Option<ChainLink>>,
{
    let outcome = boot_get_with_retry(oracle, key, "boot verify").await?;

    match boot_decision(region, &outcome, role) {
        BootDecision::Serve => {
            info!("boot verify: superblock matches pinned commitment; serving");
            let GetOutcome::Found { version, .. } = outcome else {
                unreachable!("Serve implies Found");
            };
            Ok(version)
        }
        BootDecision::RegisterThenServe => {
            info!("boot verify: fresh device, registering with the synchronizer");
            let commitment = Commitment(commitment_of_region(region));
            boot_register_with_retry(oracle, key, commitment).await?;
            Ok(Version(0))
        }
        BootDecision::TransitionOrFailStop(reason) => {
            transition_and_reverify(oracle, key, region, upgrade_link, &reason).await
        }
        BootDecision::FailStop(reason) => Err(format!("boot verify: {reason}").into()),
    }
}

/// The #46 staged-upgrade branch of boot verification: the device
/// carries a written superblock but the oracle has no pin under our
/// (new) key, which is either a genuine rollback or the first boot
/// after a staged upgrade whose pin still lives under the OLD image's
/// PCR key. Disambiguate with the #47 upgrade link: if chain-host
/// serves one, submit `Transition { link, commitment }` on the
/// already-established, MUTUALLY-authenticated session (the only place this
/// is ever called from) and re-run the NORMAL verify against the migrated
/// pin, whose carried-forward commitment must match the disk. Anything short
/// of that full success (no link, non-upgrade link, oracle rejection,
/// post-transition mismatch) fail-stops exactly as before #46, with
/// the extra context appended to `fail_reason`.
///
/// `commitment` is this device's commitment, computed exactly as for a pin.
/// The oracle moves the pin only if it equals the predecessor's latest
/// commitment, so the disk check happens BEFORE the one-shot Transition: an
/// upgrade target booted on the wrong volume (blank, older, another
/// enclave's) is refused with `TransitionCommitmentMismatch`, the
/// predecessor keeps its pin, and the upgrade can still run on the right
/// volume. The post-transition `Get` + compare stays as defence in depth.
///
/// SECURITY: the link is a bearer credential the ORACLE verifies end to
/// end (control signature against the pubkey frozen for the old key,
/// attestation/payload binding, new key == session key), so the
/// host-relayed fetch channel adds no trust: a forged or substituted
/// link can at worst be rejected. This path NEVER registers; Register
/// over a written region is the rollback hole this module closes.
///
/// Returns the carried-forward per-key version (the post-transition
/// `Get`'s), which the runtime pinner needs as its first CAS input.
async fn transition_and_reverify<O, F>(
    oracle: &mut O,
    key: PcrKey,
    region: &[u8],
    upgrade_link: F,
    fail_reason: &str,
) -> Result<Version, FatalError>
where
    O: BootOracle,
    F: std::future::Future<Output = Option<ChainLink>>,
{
    let Some(link) = upgrade_link.await else {
        return Err(format!(
            "boot verify: {fail_reason} (no upgrade link available from chain-host, so this \
             is not a recoverable staged upgrade)"
        )
        .into());
    };
    if link.kind != ChainLinkKind::Upgrade {
        warn!(kind = ?link.kind, "chain-host returned a non-upgrade link; treating as no link");
        return Err(format!(
            "boot verify: {fail_reason} (chain-host returned a {:?} link where only an \
             Upgrade link can authorize a transition)",
            link.kind
        )
        .into());
    }
    // The oracle verifies the link end to end; this only refuses, before
    // submitting anything, a link that cannot be ours: not the canonical
    // encoding of an upgrade payload, or one moving some other identity's pin.
    match decode_canonical::<UpgradePayload>(&link.payload) {
        Ok(payload) if PcrKey(payload.to.key()) == key => {}
        Ok(_) => {
            return Err(format!(
                "boot verify: {fail_reason} (chain-host returned an upgrade link whose target \
                 is not this enclave's identity)"
            )
            .into());
        }
        Err(e) => {
            return Err(format!(
                "boot verify: {fail_reason} (chain-host returned an upgrade link whose payload \
                 is not a canonical UpgradePayload: {e})"
            )
            .into());
        }
    }

    info!("submitting PCR transition: adopting the pre-upgrade pinned state under this image");
    let commitment = Commitment(commitment_of_region(region));
    let version = tokio::time::timeout(SYNC_RPC_TIMEOUT, oracle.transition(link, commitment))
        .await
        .map_err(|_| {
            format!(
                "boot verify: Transition timed out after {SYNC_RPC_TIMEOUT:?} \
                 (synchronizer unreachable; the outcome is unknown and the transition may \
                 have committed: reboot to re-verify)"
            )
        })?
        .map_err(|e| match e {
            ClientError::Rpc(RpcError::TransitionCommitmentMismatch) => format!(
                "boot verify: {fail_reason} (this volume does not hold the predecessor's \
                 latest pinned state: wrong, blank or rolled-back volume. The synchronizer \
                 refused the transition and the predecessor keeps its pin, so the upgrade can \
                 still run on the right volume)"
            ),
            ClientError::Rpc(RpcError::Unavailable) => format!(
                "boot verify: {fail_reason} (the synchronizer could not confirm the PCR \
                 transition: the outcome is unknown and it may have committed; reboot to \
                 re-verify)"
            ),
            e => format!(
                "boot verify: {fail_reason} (the synchronizer rejected the PCR transition: {e})"
            ),
        })?;
    info!(
        version = version.0,
        "transition accepted; pinned state migrated to this image"
    );

    // Re-issue the Get and run the NORMAL verify path against the
    // migrated pin: same decision table, but transition and register are
    // no longer survivable answers (TransitionOk just told us the pin
    // exists under our key, so a second NotFound is oracle inconsistency,
    // and looping or registering would weaken the verdict).
    let outcome = boot_get_with_retry(oracle, key, "boot verify: post-transition").await?;
    match boot_decision(region, &outcome, ImageRole::UpgradeTarget) {
        BootDecision::Serve => {
            info!("boot verify: superblock matches the migrated pinned commitment; serving");
            let GetOutcome::Found { version, .. } = outcome else {
                unreachable!("Serve implies Found");
            };
            Ok(version)
        }
        BootDecision::FailStop(reason) => Err(format!("boot verify: {reason}").into()),
        BootDecision::RegisterThenServe | BootDecision::TransitionOrFailStop(_) => Err(
            "boot verify: the synchronizer reported no pin under our key immediately after \
             accepting the transition (inconsistent oracle state); refusing to serve"
                .into(),
        ),
    }
}

// ---------------------------------------------------------------------------
// LUKS2 data-offset cross-check (the watched region must be the REAL one)
// ---------------------------------------------------------------------------

/// LUKS2 fixed binary-header length; the JSON metadata area follows it.
const LUKS2_BINARY_HEADER_LEN: u64 = 4096;
/// LUKS2 primary header magic at offset 0 ("LUKS" + 0xBA 0xBE).
const LUKS2_MAGIC: [u8; 6] = [0x4c, 0x55, 0x4b, 0x53, 0xba, 0xbe];
/// LUKS2 secondary header magic ("SKUL" + 0xBA 0xBE).
const LUKS2_SECONDARY_MAGIC: [u8; 6] = [0x53, 0x4b, 0x55, 0x4c, 0xba, 0xbe];
/// Cap on the LUKS2 `hdr_size` we will read/parse (bounds a hostile
/// header's claimed size; real headers are 16 KiB).
const LUKS2_MAX_HDR_SIZE: u64 = 1 << 20;
/// Default pinned header span for an unformatted volume (covers standard
/// 16 KiB primary + 16 KiB secondary LUKS2 headers; expands dynamically if the
/// enclave formats with a larger `hdr_size`).
const LUKS2_DEFAULT_PIN_LEN: usize = 32 * 1024;
/// Standard LUKS2 secondary header probe offsets that `cryptsetup` checks if
/// the primary header is absent or corrupted.
const LUKS2_SECONDARY_OFFSETS: &[u64] = &[
    16 * 1024,
    32 * 1024,
    64 * 1024,
    128 * 1024,
    256 * 1024,
    512 * 1024,
    1024 * 1024,
    2 * 1024 * 1024,
    4 * 1024 * 1024,
];

/// Parse the data offset (bytes) of the first crypt segment out of a full
/// LUKS2 header (`[0, hdr_size)`). Returns `Ok(None)` when the blob does
/// not start with the primary LUKS2 magic (a fresh, never-formatted device).
/// Pure so it is unit-testable.
///
/// The JSON metadata area is zero-padded to `hdr_size` on disk (cryptsetup
/// pads with NULs), so the JSON string ends at the first NUL byte. Raw NUL
/// is impossible inside JSON, so truncating there is exactly what
/// cryptsetup itself does.
pub fn parse_luks2_data_offset(header: &[u8]) -> Result<Option<u64>, String> {
    parse_luks2_data_offset_with_magic(header, LUKS2_MAGIC)
}

fn parse_luks2_data_offset_with_magic(
    header: &[u8],
    expected_magic: [u8; 6],
) -> Result<Option<u64>, String> {
    if header.len() < LUKS2_BINARY_HEADER_LEN as usize || header[0..6] != expected_magic {
        return Ok(None);
    }
    let version = u16::from_be_bytes(header[6..8].try_into().unwrap());
    if version != 2 {
        return Err(format!("LUKS header version {version} is not 2"));
    }
    let hdr_size = u64::from_be_bytes(header[8..16].try_into().unwrap());
    if !(LUKS2_BINARY_HEADER_LEN..=LUKS2_MAX_HDR_SIZE).contains(&hdr_size) {
        return Err(format!("LUKS2 hdr_size {hdr_size} out of sane range"));
    }
    if (header.len() as u64) < hdr_size {
        return Err(format!(
            "LUKS2 header truncated: have {} bytes, hdr_size is {hdr_size}",
            header.len()
        ));
    }
    let json_area = &header[LUKS2_BINARY_HEADER_LEN as usize..hdr_size as usize];
    let json_end = json_area
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(json_area.len());
    let json: serde_json::Value = serde_json::from_slice(&json_area[..json_end])
        .map_err(|e| format!("LUKS2 JSON metadata does not parse: {e}"))?;
    let segments = json
        .get("segments")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "LUKS2 header has no `segments` object".to_string())?;
    // The crypt data segment is the one whose `type` is "crypt" (LUKS2
    // also lists no other segment types in practice).
    for (_id, seg) in segments {
        if seg.get("type").and_then(serde_json::Value::as_str) == Some("crypt") {
            let offset = seg
                .get("offset")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "LUKS2 crypt segment has no `offset`".to_string())?;
            return offset
                .parse::<u64>()
                .map(Some)
                .map_err(|e| format!("LUKS2 segment offset {offset:?} is not a number: {e}"));
        }
    }
    Err("LUKS2 header has no crypt segment".to_string())
}

/// Boot-time cross-check and pinning of the configured LUKS data offset against
/// the device's actual LUKS2 primary and secondary headers.
///
/// The watched superblock window is `[data_offset + 64 KiB, +4 KiB)`; if
/// `data_offset` disagrees with what `cryptsetup luksOpen` reads, the watch
/// covers the wrong 4 KiB and anti-rollback is silently absent. To close the
/// boot-verify TOCTOU where a malicious storage host serves the expected header
/// to this pre-attach check and a different header to `cryptsetup` at runtime,
/// this function returns a [`LuksHeaderPin`] containing the exact verified
/// header bytes (primary + secondary, or all-zeroes on a fresh volume). The
/// runtime [`RegionWatch`] enforces that every subsequent NBD read overlapping
/// `[0, data_offset)` matches the pinned bytes byte-for-byte before reaching
/// the kernel, while enclave-originated writes (`luksFormat`, `luksAddKey`,
/// `luksKillSlot`) update the pin in lockstep.
pub async fn verify_luks_data_offset<S>(
    stream: &mut S,
    expected: u64,
) -> Result<LuksHeaderPin, FatalError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if expected == 0 {
        info!("boot verify: LUKS_DATA_OFFSET is 0; LUKS2 header pinning disabled");
        return Ok(LuksHeaderPin::disabled());
    }
    let binary = nbd_read_range(
        stream,
        BOOT_HDR_READ_HANDLE,
        0,
        LUKS2_BINARY_HEADER_LEN as u32,
    )
    .await?;
    if binary[0..6] != LUKS2_MAGIC {
        // A fresh volume must have an all-zero primary header block: non-zero
        // non-LUKS2 bytes at offset 0 could be a corrupted primary header
        // crafted to make `cryptsetup` fall back to a forged secondary header.
        if !binary.iter().all(|&b| b == 0) {
            return Err(
                "boot verify: non-zero non-LUKS2 data at offset 0 (corrupted primary header \
                 or fallback-header attack); refusing to serve"
                    .into(),
            );
        }
        let pin_len = std::cmp::min(expected, LUKS2_DEFAULT_PIN_LEN as u64) as usize;
        // Read the remainder of `[0, pin_len)` ONCE so both the secondary-header
        // check and the pinned bytes come from the exact same read (no TOCTOU
        // where a host serves zeroes to a 16 KiB probe and a `SKUL` header in a
        // separate tail read).
        let mut pinned = binary;
        if pin_len > pinned.len() {
            let tail = nbd_read_range(
                stream,
                BOOT_HDR_READ_HANDLE,
                pinned.len() as u64,
                (pin_len - pinned.len()) as u32,
            )
            .await?;
            pinned.extend_from_slice(&tail);
        } else {
            pinned.truncate(pin_len);
        }
        // Check standard secondary header offsets below `expected` to ensure no
        // lurking secondary LUKS2 header exists on an ostensibly blank volume.
        // Offsets inside `[0, pinned.len())` are checked directly in `pinned`;
        // offsets beyond `pinned.len()` are probed over NBD.
        for &sec_off in LUKS2_SECONDARY_OFFSETS {
            if sec_off.saturating_add(LUKS2_BINARY_HEADER_LEN) > expected {
                break;
            }
            let magic_matches = if sec_off.saturating_add(6) <= pinned.len() as u64 {
                let off = sec_off as usize;
                let magic = &pinned[off..off + 6];
                magic == LUKS2_MAGIC || magic == LUKS2_SECONDARY_MAGIC
            } else {
                let probe = nbd_read_range(
                    stream,
                    BOOT_HDR_READ_HANDLE,
                    sec_off,
                    LUKS2_BINARY_HEADER_LEN as u32,
                )
                .await?;
                probe[0..6] == LUKS2_MAGIC || probe[0..6] == LUKS2_SECONDARY_MAGIC
            };
            if magic_matches {
                return Err(format!(
                    "boot verify: unexpected LUKS2 header at secondary offset {sec_off} on an \
                     unformatted device (fallback-header attack); refusing to serve"
                )
                .into());
            }
        }
        info!(
            pin_len = pinned.len(),
            "boot verify: fresh unformatted volume; pinning boot-read LUKS2 header window until luksFormat"
        );
        return Ok(LuksHeaderPin::new(expected, pinned));
    }
    let hdr_size = u64::from_be_bytes(binary[8..16].try_into().unwrap());
    if !(LUKS2_BINARY_HEADER_LEN..=LUKS2_MAX_HDR_SIZE).contains(&hdr_size) {
        return Err(format!("boot verify: LUKS2 hdr_size {hdr_size} out of sane range").into());
    }
    let mut header = binary;
    if hdr_size > LUKS2_BINARY_HEADER_LEN {
        let json = nbd_read_range(
            stream,
            BOOT_HDR_READ_HANDLE,
            LUKS2_BINARY_HEADER_LEN,
            (hdr_size - LUKS2_BINARY_HEADER_LEN) as u32,
        )
        .await?;
        header.extend_from_slice(&json);
    }
    let actual = parse_luks2_data_offset(&header)?
        .ok_or("boot verify: device lost its LUKS2 header mid-read")?;
    if actual != expected {
        return Err(format!(
            "boot verify: LUKS2 header data offset {actual} does not match the configured \
             LUKS_DATA_OFFSET {expected}: the anti-rollback watch would cover the wrong \
             superblock region (silent rollback hole); refusing to serve"
        )
        .into());
    }

    // Also read and verify the secondary header slot at `[hdr_size, 2 * hdr_size)`
    // when it fits below `expected`, and include it in the pinned byte span so
    // neither primary nor secondary header can be swapped at runtime.
    let mut pinned = header;
    if hdr_size.saturating_mul(2) <= expected {
        let secondary = nbd_read_range(
            stream,
            BOOT_HDR_READ_HANDLE,
            hdr_size,
            hdr_size as u32,
        )
        .await?;
        if secondary[0..6] == LUKS2_SECONDARY_MAGIC {
            let sec_actual =
                parse_luks2_data_offset_with_magic(&secondary, LUKS2_SECONDARY_MAGIC)?
                    .ok_or("boot verify: secondary LUKS2 header lost magic mid-read")?;
            if sec_actual != expected {
                return Err(format!(
                    "boot verify: LUKS2 secondary header data offset {sec_actual} does not match \
                     configured LUKS_DATA_OFFSET {expected}; refusing to serve"
                )
                .into());
            }
        } else if !secondary.iter().all(|&b| b == 0) {
            return Err(
                "boot verify: corrupted non-zero data in LUKS2 secondary header slot; \
                 refusing to serve"
                    .into(),
            );
        }
        pinned.extend_from_slice(&secondary);
    }

    // A non-standard `hdr_size` can hide a fallen-back secondary header inside
    // the primary header's padding (which is part of the pinned span), so scan
    // every standard secondary offset below `expected` even when it lies
    // inside `pinned`. Only the already-validated slot at `hdr_size` may carry
    // LUKS/SKUL magic.
    for &sec_off in LUKS2_SECONDARY_OFFSETS {
        if sec_off.saturating_add(LUKS2_BINARY_HEADER_LEN) > expected {
            break;
        }
        if sec_off == hdr_size {
            continue;
        }
        let magic_matches = if sec_off.saturating_add(6) <= pinned.len() as u64 {
            let off = sec_off as usize;
            let magic = &pinned[off..off + 6];
            magic == LUKS2_MAGIC || magic == LUKS2_SECONDARY_MAGIC
        } else {
            let probe = nbd_read_range(
                stream,
                BOOT_HDR_READ_HANDLE,
                sec_off,
                LUKS2_BINARY_HEADER_LEN as u32,
            )
            .await?;
            probe[0..6] == LUKS2_MAGIC || probe[0..6] == LUKS2_SECONDARY_MAGIC
        };
        if magic_matches {
            return Err(format!(
                "boot verify: unexpected LUKS2 header at secondary offset {sec_off} inside the \
                 formatted volume's header area (fallback-header attack); refusing to serve"
            )
            .into());
        }
    }

    info!(
        data_offset = expected,
        pinned_bytes = pinned.len(),
        "boot verify: LUKS2 header data offset matches and header is pinned for runtime verification"
    );
    Ok(LuksHeaderPin::new(expected, pinned))
}

// ---------------------------------------------------------------------------
// Session setup (config, NSM, vsock dial)
// ---------------------------------------------------------------------------

/// Subset of `/etc/enclavia/config.json` we need: the #47 control
/// pubkey (the same field enclavia-server reads) plus the synchronizer
/// trust anchors (#208).
#[derive(serde::Deserialize, Default)]
struct RawConfig {
    control_public_key: Option<String>,
    synchronizer: Option<RawSynchronizerSection>,
}

/// The `synchronizer` object inside the enclave config: the expected
/// oracle measurements and the attestation-verification mode. Baked
/// into the measured EIF, see the module docs' trust-anchor contract.
///
/// Unknown keys are refused: a misspelled key would otherwise read as its
/// default, and for `upgrade_target` that default is the genesis role, the
/// one that may register a blank volume.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSynchronizerSection {
    /// Whether the init starts the anti-rollback wiring at all (read by the
    /// init and chain-init; nbd-client only runs when it is set). Declared so
    /// that the builder's real section parses under `deny_unknown_fields`.
    #[serde(default)]
    #[allow(dead_code)]
    enabled: bool,
    /// Hex PCR triples (`{"PCR0": "...", "PCR1": "...", "PCR2": "..."}`,
    /// the same shape the chain endpoints use) the synchronizer cluster
    /// is allowed to present. Normally one entry; MUST be non-empty.
    expected_pcrs: Vec<enclavia_protocol::chain::PcrsHex>,
    /// `true` selects the skip-cert-chain verification path for the
    /// server's document (QEMU's self-signing NSM in dev clusters);
    /// `false` (the default, and the production value) requires the
    /// full AWS Nitro CA chain. Part of the trust decision, hence read
    /// from the measured config and never from the environment.
    #[serde(default)]
    debug_attestation: bool,
    /// `true` when the builder built this image as the target of an
    /// upgrade ([`ImageRole::UpgradeTarget`]): it never registers. Absent
    /// or `false` for an enclave's first image. Measured, like the rest of
    /// the section.
    #[serde(default)]
    upgrade_target: bool,
}

/// The synchronizer trust anchors loaded from the MEASURED enclave
/// config: everything the session setup needs that the host must not be
/// able to influence.
#[derive(Debug)]
pub struct SynchronizerTrust {
    /// 65-byte uncompressed SEC1 P-256 control pubkey (#47), sent as the
    /// attestation document's `user_data`.
    pub control_pubkey: [u8; 65],
    /// Expected synchronizer PCR policy the server's attestation is
    /// checked against (#208).
    pub server_policy: ServerPcrPolicy,
    /// Verification mode for the server's document (see
    /// [`RawSynchronizerSection::debug_attestation`]).
    pub debug_attestation: bool,
    /// What the boot decision may do with a key the oracle does not know
    /// (see [`RawSynchronizerSection::upgrade_target`]).
    pub role: ImageRole,
}

/// Load the 65-byte uncompressed SEC1 P-256 control pubkey from the
/// enclave config, the value the synchronizer freezes and later uses to
/// verify a PCR `Transition` for this key.
///
/// Two valid outcomes:
///
/// - `control_public_key` present: an upgradable enclave (#47 chain).
///   Decode it; a malformed value is fatal (a real key was intended, so
///   a broken one is a misconfiguration, not a non-upgradable signal).
/// - `control_public_key` absent: a non-upgradable enclave. Register
///   with the canonical provably-un-signable
///   [`NON_UPGRADABLE_CONTROL_KEY`] instead of failing. No private key
///   for it exists, so no `Transition` can ever be authorized and the
///   pinned storage history is permanently bound to this one image,
///   which is the correct semantic for an enclave with no upgrade path.
///   Storage pinning itself is unaffected (`Pin`/`Get` are gated by the
///   attested PCR key, not by this pubkey). The choice is logged so the
///   non-upgradable posture is observable; a chain-enabled enclave whose
///   key went missing therefore fails SAFE (it can never transition,
///   never an unauthorised one).
pub fn load_control_pubkey(path: &Path) -> Result<[u8; 65], FatalError> {
    use base64::Engine;
    let bytes = std::fs::read(path)
        .map_err(|e| format!("cannot read enclave config {}: {e}", path.display()))?;
    let raw: RawConfig = serde_json::from_slice(&bytes)
        .map_err(|e| format!("cannot parse enclave config {}: {e}", path.display()))?;
    let Some(b64) = raw.control_public_key else {
        warn!(
            "enclave config has no control_public_key: treating this enclave as NON-UPGRADABLE \
             and pinning storage under the canonical un-signable control key (no PCR Transition \
             will ever be possible for it)"
        );
        return Ok(enclavia_protocol::attestation::NON_UPGRADABLE_CONTROL_KEY);
    };
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| format!("control_public_key is not valid base64: {e}"))?;
    if decoded.len() != 65 || decoded[0] != 0x04 {
        return Err("control_public_key must be 65-byte uncompressed SEC1 (0x04 || X || Y)".into());
    }
    let mut out = [0u8; 65];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Whether this binary contains the path that checks the oracle's
/// attestation without the AWS Nitro certificate chain. Debug (QEMU) images
/// are built with it, production images without it.
pub const SKIPS_CERTIFICATE_CHAIN: bool = cfg!(feature = "dangerous-skip-chain");

/// Load every synchronizer trust anchor from the enclave config: the
/// control pubkey, the expected oracle PCRs, and the verification mode.
///
/// Fail-stop on a missing `synchronizer` section, an EMPTY
/// `expected_pcrs` list, any malformed PCR entry, or a `debug_attestation`
/// other than [`SKIPS_CERTIFICATE_CHAIN`]: with
/// `SYNCHRONIZER_ENABLED=1` the oracle MUST be verifiable, and serving
/// with an unauthenticated oracle would reopen the host-impersonation
/// rollback hole (#208). The config file is baked into the measured EIF,
/// so the host cannot supply or alter any of these values.
pub fn load_synchronizer_trust(path: &Path) -> Result<SynchronizerTrust, FatalError> {
    let control_pubkey = load_control_pubkey(path)?;

    let bytes = std::fs::read(path)
        .map_err(|e| format!("cannot read enclave config {}: {e}", path.display()))?;
    let raw: RawConfig = serde_json::from_slice(&bytes)
        .map_err(|e| format!("cannot parse enclave config {}: {e}", path.display()))?;
    let section = raw.synchronizer.ok_or(
        "enclave config has no `synchronizer` section; the synchronizer wiring requires the \
         expected oracle PCRs (synchronizer.expected_pcrs) to authenticate the oracle (#208)",
    )?;
    if section.expected_pcrs.is_empty() {
        return Err(
            "enclave config `synchronizer.expected_pcrs` is empty; refusing to start with an \
             unverifiable oracle (fail-stop)"
                .into(),
        );
    }
    let mut expected = Vec::with_capacity(section.expected_pcrs.len());
    for (i, hex_triple) in section.expected_pcrs.iter().enumerate() {
        let pcrs = hex_triple.to_pcrs().map_err(|e| {
            format!("enclave config `synchronizer.expected_pcrs[{i}]` is malformed: {e}")
        })?;
        expected.push(pcrs);
    }
    // How the oracle's attestation is checked is measured (the builder
    // writes `debug_attestation` from its `--debug`) and compiled: the
    // skip-chain path exists only in the debug build of this binary, which
    // only debug images carry. The two must agree, or the image was assembled
    // from the wrong build.
    if section.debug_attestation != SKIPS_CERTIFICATE_CHAIN {
        return Err(format!(
            "enclave config has synchronizer.debug_attestation = {}, but this nbd-client is \
             the {} build; the image carries the wrong build (fail-stop)",
            section.debug_attestation,
            if SKIPS_CERTIFICATE_CHAIN { "debug (skip-chain)" } else { "production" },
        )
        .into());
    }

    Ok(SynchronizerTrust {
        control_pubkey,
        server_policy: ServerPcrPolicy::Expected(expected),
        debug_attestation: section.debug_attestation,
        role: if section.upgrade_target {
            ImageRole::UpgradeTarget
        } else {
            ImageRole::Genesis
        },
    })
}

/// Request one attestation document from this enclave's own `/dev/nsm`
/// with `nonce = handshake_hash` (channel binding) and `user_data =
/// control_pubkey` (#47). BLOCKING: call through `spawn_blocking`.
fn request_nsm_attestation(
    nonce: Vec<u8>,
    user_data: Vec<u8>,
) -> Result<ValidatedAttestation, FatalError> {
    ValidatedAttestation::request_local(Some(&nonce), Some(&user_data), None)
        .map_err(|e| -> FatalError { format!("own NSM attestation: {e}").into() })
}

/// An authenticated synchronizer session plus the PCR key it is bound
/// to (derived from our own attestation document, exactly as the server
/// derives it on its side).
pub struct SyncSession {
    /// RPC-ready client over the vsock relay.
    pub client: Client<tokio_vsock::VsockStream>,
    /// This enclave's pin-identity key (PCR0-2 plus user PCRs 16-31, see
    /// `enclavia_protocol::pin_identity`).
    pub key: PcrKey,
    /// This image's role from the measured config.
    pub role: ImageRole,
}

/// Dial the host-side relay (CID 2, vsock port
/// `SYNCHRONIZER_CUSTOMER_RELAY_PORT`), run the Noise handshake, mint a
/// real NSM document bound to it, and MUTUALLY authenticate: this
/// enclave attests to the oracle, and the oracle's answering attestation
/// is verified against the expected-PCR policy from the measured config
/// (#208). Every step is under an explicit timeout; any failure,
/// including the oracle failing to prove its identity, is fatal
/// (fail-stop, no retries).
pub async fn connect_and_authenticate() -> Result<SyncSession, FatalError> {
    // Trust anchors come only from the measured config at the fixed
    // CONFIG_PATH — never from a host-influenceable location (see the
    // CONFIG_PATH doc comment). No env-var override.
    let trust = load_synchronizer_trust(Path::new(CONFIG_PATH))?;

    let port = enclavia_protocol::mesh::SYNCHRONIZER_CUSTOMER_RELAY_PORT;
    info!(port, "connecting to the synchronizer relay over vsock");
    let cid = enclavia_vsock::host_cid().await;
    let stream = tokio::time::timeout(
        SYNC_CONNECT_TIMEOUT,
        tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(cid, port)),
    )
    .await
    .map_err(|_| {
        format!("synchronizer relay connect timed out after {SYNC_CONNECT_TIMEOUT:?} (fail-stop)")
    })??;

    tokio::time::timeout(SYNC_RPC_TIMEOUT, async move {
        let hs = Handshake::start(stream).await?;
        let nonce = hs.handshake_hash().to_vec();
        let user_data = trust.control_pubkey.to_vec();
        let doc = tokio::task::spawn_blocking(move || request_nsm_attestation(nonce, user_data))
            .await
            .map_err(|e| format!("NSM attestation task panicked: {e}"))??;
        // Derive our own PcrKey from the document we just minted; the
        // listener derives the session key the same way on its side, so
        // RPC `key` fields match the session binding. Any user PCR a boot
        // feature uses must already be extended and locked here: it is part
        // of the key from this first contact on.
        let key = PcrKey(doc.identity().key());
        // Mutual auth: send our document, then verify the oracle's
        // answering attestation (nonce-bound to this session) against
        // the measured-config policy. A server that cannot prove it is
        // the expected synchronizer is fail-stop.
        let client = hs
            .authenticate(doc.into_bytes(), &trust.server_policy, trust.debug_attestation)
            .await?;
        info!("synchronizer session mutually authenticated (oracle PCRs verified)");
        Ok::<_, FatalError>(SyncSession {
            client,
            key,
            role: trust.role,
        })
    })
    .await
    .map_err(|_| {
        format!("synchronizer session setup timed out after {SYNC_RPC_TIMEOUT:?} (fail-stop)")
    })?
}

/// The result of a successful boot verification: the live session plus
/// the runtime-wiring seeds.
pub struct BootResult {
    /// RPC-ready, mutually-authenticated session (handed to the pinner).
    pub session: SyncSession,
    /// The boot-verified region commitment (seeds the [`RegionWatch`]).
    pub commitment: [u8; 32],
    /// The boot-verified LUKS2 header snapshot (seeds runtime LUKS2 header
    /// verification in [`RegionWatch`]).
    pub luks_pin: LuksHeaderPin,
    /// The key's current per-key version (the runtime pinner's first CAS
    /// `expected_version`).
    pub version: Version,
}

/// Full boot sequence for the anti-rollback wiring: connect +
/// authenticate, cross-check and pin the configured LUKS data offset against
/// the device's LUKS2 header, read the device's current superblock region off
/// the host stream, and run the decision table. Returns the
/// [`BootResult`] only if the device may be served.
pub async fn boot<H>(host: &mut H, data_offset: u64) -> Result<BootResult, FatalError>
where
    H: AsyncRead + AsyncWrite + Unpin,
{
    let sb_device_offset = data_offset
        .checked_add(SB_PRIMARY_FS_OFFSET)
        .filter(|s| s.checked_add(SB_REGION_LEN as u64).is_some())
        .ok_or_else(|| {
            format!("boot verify: invalid LUKS_DATA_OFFSET {data_offset}: superblock offset overflows u64")
        })?;
    let mut session = connect_and_authenticate().await?;
    // The watched region is derived from the configured data offset; prove
    // it matches the device's actual LUKS2 header and pin the header bytes
    // before trusting any classification derived from it.
    let luks_pin = verify_luks_data_offset(host, data_offset).await?;
    let region = nbd_read_region(host, sb_device_offset).await?;
    // The chain-host fetch future is lazy: it dials only if the verify
    // path reaches the transition branch (#46). The Transition itself
    // runs on `session.client`, i.e. strictly after the oracle's PCRs
    // were verified by `connect_and_authenticate`.
    let version = verify_or_register(
        &mut session.client,
        session.key,
        session.role,
        &region,
        fetch_latest_upgrade_link(),
    )
    .await?;
    // In every serve branch (Serve / RegisterThenServe / a successful
    // Transition re-verify) the pinned commitment equals the hash of the
    // region we just read, so that hash is the watch's seed.
    Ok(BootResult {
        session,
        commitment: commitment_of_region(&region),
        luks_pin,
        version,
    })
}

/// Turn a [`BootResult`] into the production [`Pinner`] for the actor,
/// with session re-establishment wired to a full
/// [`connect_and_authenticate`]: a fresh dial (the relay fails over to a
/// healthy cluster node), a fresh Noise handshake, and fresh MUTUAL
/// attestation. Boot verification is deliberately NOT re-run on
/// reconnect: the device has been live and gated the whole time, so the
/// pinned state cannot have moved under us; the key-continuity check in
/// [`SyncPinner`] guards the only thing that could change. An oracle
/// that does not know our key (another cluster, or one that lost its state)
/// answers the next Pin `NotFound`, which is fatal: the client registers
/// only from the boot decision, never after. The CAS version likewise
/// survives reconnects (same enclave, same state).
pub fn into_pinner(boot: BootResult) -> SyncPinner<tokio_vsock::VsockStream> {
    SyncPinner {
        client: boot.session.client,
        key: boot.session.key,
        expected: boot.version,
        reconnect: Some(Box::new(|| {
            Box::pin(async {
                let session = connect_and_authenticate()
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((session.client, session.key))
            })
        })),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use tokio::io::duplex;
    use tokio::sync::mpsc::{channel, unbounded_channel};
    use tokio::time::timeout;

    const DATA_OFFSET: u64 = 16 * 1024 * 1024; // LUKS2 default (16 MiB)
    const REGION_START: u64 = DATA_OFFSET + SB_PRIMARY_FS_OFFSET;

    // --- SYNCHRONIZER_ENABLED parsing (enclavia#99) --------------------

    /// `1`/`true` arm the wiring; unset, empty, `0`, `false` leave it
    /// off (the measured "no rollback protection" choice).
    #[test]
    fn synchronizer_flag_recognized_values() {
        for (v, expect) in [
            (Some("1"), true),
            (Some("true"), true),
            (Some("TRUE"), true),
            (None, false),
            (Some(""), false),
            (Some("0"), false),
            (Some("false"), false),
            (Some("False"), false),
        ] {
            assert_eq!(parse_synchronizer_flag(v).unwrap(), expect, "value {v:?}");
        }
    }

    /// Anything else is fail-stop, never silently "off": a typo like
    /// `yes` must not boot an unprotected enclave the operator believes
    /// is protected.
    #[test]
    fn synchronizer_flag_unrecognized_is_an_error() {
        for v in ["yes", "on", "enabled", "ture", "2"] {
            let err = parse_synchronizer_flag(Some(v)).unwrap_err();
            assert!(err.contains("unrecognized"), "value {v:?}: {err}");
        }
    }

    // --- primary_sb_overlap -------------------------------------------

    #[test]
    fn overlap_none_before_region() {
        assert_eq!(
            primary_sb_overlap(REGION_START - 8192, 8192, DATA_OFFSET),
            SbOverlap::None
        );
    }

    #[test]
    fn overlap_none_after_region() {
        assert_eq!(
            primary_sb_overlap(REGION_START + SB_REGION_LEN as u64, 4096, DATA_OFFSET),
            SbOverlap::None
        );
    }

    #[test]
    fn overlap_none_inside_luks_header() {
        // A write below the data offset can never reach the region.
        assert_eq!(primary_sb_overlap(0, 4096, DATA_OFFSET), SbOverlap::None);
    }

    #[test]
    fn overlap_full_exact() {
        assert_eq!(
            primary_sb_overlap(REGION_START, SB_REGION_LEN as u32, DATA_OFFSET),
            SbOverlap::Full { payload_offset: 0 }
        );
    }

    #[test]
    fn overlap_full_straddling_write() {
        // A 64 KiB write starting 4 KiB before the region covers it
        // entirely; the region sits 4 KiB into the payload.
        assert_eq!(
            primary_sb_overlap(REGION_START - 4096, 64 * 1024, DATA_OFFSET),
            SbOverlap::Full {
                payload_offset: 4096
            }
        );
    }

    #[test]
    fn overlap_partial_front() {
        // Write covers only the first half of the region.
        assert_eq!(
            primary_sb_overlap(REGION_START - 2048, 4096, DATA_OFFSET),
            SbOverlap::Partial
        );
    }

    #[test]
    fn overlap_partial_back() {
        // Write starts mid-region.
        assert_eq!(
            primary_sb_overlap(REGION_START + 2048, 4096, DATA_OFFSET),
            SbOverlap::Partial
        );
    }

    #[test]
    fn overlap_partial_sub_block_write_inside_region() {
        // A 512-byte write inside the region does not cover all of it.
        assert_eq!(
            primary_sb_overlap(REGION_START + 512, 512, DATA_OFFSET),
            SbOverlap::Partial
        );
    }

    #[test]
    fn overlap_edges_are_exclusive() {
        // Write ending exactly at region start, and starting exactly at
        // region end: neither overlaps.
        assert_eq!(
            primary_sb_overlap(REGION_START - 4096, 4096, DATA_OFFSET),
            SbOverlap::None
        );
        assert_eq!(
            primary_sb_overlap(REGION_START + SB_REGION_LEN as u64, 4096, DATA_OFFSET),
            SbOverlap::None
        );
    }

    // --- commitment + blankness ---------------------------------------

    #[test]
    fn commitment_is_sha256_of_region() {
        let region = vec![0xabu8; SB_REGION_LEN];
        let expected: [u8; 32] = Sha256::digest(&region).into();
        assert_eq!(commitment_of_region(&region), expected);
    }

    #[test]
    fn blankness_detection() {
        assert!(region_is_blank(&vec![0u8; SB_REGION_LEN]));
        let mut region = vec![0u8; SB_REGION_LEN];
        region[SB_REGION_LEN - 1] = 1;
        assert!(!region_is_blank(&region));
    }

    // --- boot decision table (exhaustive) ------------------------------

    fn region_with_data() -> Vec<u8> {
        let mut r = vec![0u8; SB_REGION_LEN];
        r[64] = 0x5f; // arbitrary non-zero content
        r[65] = 0x42;
        r
    }

    #[test]
    fn decision_found_matching_serves() {
        let region = region_with_data();
        let outcome = GetOutcome::Found {
            commitment: commitment_of_region(&region),
            version: Version(0),
        };
        assert_eq!(boot_decision(&region, &outcome, ImageRole::Genesis), BootDecision::Serve);
    }

    #[test]
    fn decision_found_mismatching_fail_stops() {
        let region = region_with_data();
        let outcome = GetOutcome::Found {
            commitment: [0x11; 32],
            version: Version(0),
        };
        assert!(matches!(
            boot_decision(&region, &outcome, ImageRole::Genesis),
            BootDecision::FailStop(_)
        ));
    }

    #[test]
    fn decision_blank_not_found_registers() {
        let region = vec![0u8; SB_REGION_LEN];
        assert_eq!(
            boot_decision(&region, &GetOutcome::NotFound, ImageRole::Genesis),
            BootDecision::RegisterThenServe
        );
    }

    /// An upgrade target never registers: a blank volume its key has no pin
    /// for goes to the Transition branch, like a written one. A pinned key
    /// is judged by the hash compare, whatever the role.
    #[test]
    fn decision_upgrade_target_never_registers() {
        let blank = vec![0u8; SB_REGION_LEN];
        assert!(matches!(
            boot_decision(&blank, &GetOutcome::NotFound, ImageRole::UpgradeTarget),
            BootDecision::TransitionOrFailStop(_)
        ));
        let region = region_with_data();
        assert!(matches!(
            boot_decision(&region, &GetOutcome::NotFound, ImageRole::UpgradeTarget),
            BootDecision::TransitionOrFailStop(_)
        ));
        let pinned = GetOutcome::Found {
            commitment: commitment_of_region(&blank),
            version: Version(0),
        };
        assert_eq!(
            boot_decision(&blank, &pinned, ImageRole::UpgradeTarget),
            BootDecision::Serve
        );
        assert!(matches!(
            boot_decision(&region, &pinned, ImageRole::UpgradeTarget),
            BootDecision::FailStop(_)
        ));
    }

    #[test]
    fn decision_present_not_found_transitions_or_fail_stops() {
        // The rollback-evidence case: device has data, oracle has no pin.
        // Since #46 this is the transition branch; WITHOUT a verified
        // upgrade link it still fail-stops (see the transition tests).
        let region = region_with_data();
        assert!(matches!(
            boot_decision(&region, &GetOutcome::NotFound, ImageRole::Genesis),
            BootDecision::TransitionOrFailStop(_)
        ));
    }

    #[test]
    fn decision_blank_found_blank_hash_serves() {
        // Registered at first boot, crashed before any write: pinned
        // commitment is the blank hash, device still blank.
        let region = vec![0u8; SB_REGION_LEN];
        let outcome = GetOutcome::Found {
            commitment: commitment_of_region(&region),
            version: Version(0),
        };
        assert_eq!(boot_decision(&region, &outcome, ImageRole::Genesis), BootDecision::Serve);
    }

    #[test]
    fn decision_blank_found_data_hash_fail_stops() {
        // Oracle pinned real data; device was wiped: rollback.
        let region = vec![0u8; SB_REGION_LEN];
        let outcome = GetOutcome::Found {
            commitment: commitment_of_region(&region_with_data()),
            version: Version(0),
        };
        assert!(matches!(
            boot_decision(&region, &outcome, ImageRole::Genesis),
            BootDecision::FailStop(_)
        ));
    }

    #[test]
    fn decision_even_one_flipped_bit_fail_stops() {
        let region = region_with_data();
        let mut tampered = region.clone();
        tampered[64] ^= 0x01;
        let outcome = GetOutcome::Found {
            commitment: commitment_of_region(&tampered),
            version: Version(0),
        };
        assert!(matches!(
            boot_decision(&region, &outcome, ImageRole::Genesis),
            BootDecision::FailStop(_)
        ));
    }

    // --- get_outcome mapping -------------------------------------------

    #[test]
    fn get_outcome_found() {
        let out = get_outcome(Ok((Commitment([0xaa; 32]), Version(3)))).unwrap();
        assert_eq!(
            out,
            GetOutcome::Found {
                commitment: [0xaa; 32],
                version: Version(3),
            }
        );
    }

    #[test]
    fn get_outcome_not_found_is_survivable() {
        let out = get_outcome(Err(ClientError::Rpc(RpcError::NotFound))).unwrap();
        assert_eq!(out, GetOutcome::NotFound);
    }

    #[test]
    fn get_outcome_other_errors_are_fatal() {
        for err in [
            ClientError::Rpc(RpcError::Unavailable),
            ClientError::Rpc(RpcError::Unauthorized),
            ClientError::Rpc(RpcError::OperationRejected),
            ClientError::Rpc(RpcError::VersionConflict),
            ClientError::ConnectionClosed,
        ] {
            assert!(get_outcome(Err(err)).is_err());
        }
    }

    // --- #46 transition path (verify_or_register) -----------------------

    /// Scripted [`BootOracle`]: pops pre-programmed RPC results in order
    /// and records every Transition link. `expect` panics double as the
    /// "this RPC must never be issued on this path" assertions (e.g. no
    /// Register on a written region; boot never pins at all).
    pub(super) struct ScriptedOracle {
        gets: std::collections::VecDeque<Result<(Commitment, Version), ClientError>>,
        registers: std::collections::VecDeque<Result<(), ClientError>>,
        transitions: std::collections::VecDeque<Result<Version, ClientError>>,
        pub(super) seen_transitions: Vec<ChainLink>,
        /// The commitment each Transition presented, in order.
        pub(super) seen_commitments: Vec<Commitment>,
    }

    impl ScriptedOracle {
        pub(super) fn new(
            gets: Vec<Result<(Commitment, Version), ClientError>>,
            registers: Vec<Result<(), ClientError>>,
            transitions: Vec<Result<Version, ClientError>>,
        ) -> Self {
            Self {
                gets: gets.into_iter().collect(),
                registers: registers.into_iter().collect(),
                transitions: transitions.into_iter().collect(),
                seen_transitions: Vec::new(),
                seen_commitments: Vec::new(),
            }
        }
    }

    impl BootOracle for ScriptedOracle {
        async fn get(&mut self, _key: PcrKey) -> Result<(Commitment, Version), ClientError> {
            self.gets.pop_front().expect("unexpected Get")
        }
        async fn register(
            &mut self,
            _key: PcrKey,
            _commitment: Commitment,
        ) -> Result<(), ClientError> {
            self.registers.pop_front().expect("unexpected Register")
        }
        async fn pin(
            &mut self,
            _key: PcrKey,
            _expected_version: Version,
            _commitment: Commitment,
        ) -> Result<Version, ClientError> {
            panic!("boot verification never pins")
        }
        async fn transition(
            &mut self,
            link: ChainLink,
            commitment: Commitment,
        ) -> Result<Version, ClientError> {
            self.seen_transitions.push(link);
            self.seen_commitments.push(commitment);
            self.transitions.pop_front().expect("unexpected Transition")
        }
    }

    /// This enclave's identity in the boot tests.
    fn test_identity() -> enclavia_protocol::pin_identity::PinIdentity {
        enclavia_protocol::pin_identity::PinIdentity::new(
            [[0x42; 48], [0x43; 48], [0x44; 48]],
            enclavia_protocol::pin_identity::ZERO_USER_PCRS,
        )
    }

    pub(super) fn test_key() -> PcrKey {
        PcrKey(test_identity().key())
    }

    pub(super) fn not_found() -> Result<(Commitment, Version), ClientError> {
        Err(ClientError::Rpc(RpcError::NotFound))
    }

    /// A #47 upgrade link to `to`. The signature and attestation are
    /// opaque to the client (the ORACLE verifies them), so dummy bytes are
    /// exactly as good as real ones here; the client only checks that the
    /// payload is a canonical upgrade payload naming its own identity.
    fn upgrade_link_to(
        sequence: u64,
        to: enclavia_protocol::pin_identity::PinIdentity,
    ) -> ChainLink {
        use chrono::TimeZone as _;
        let payload = UpgradePayload {
            enclave_id: uuid::Uuid::from_u128(0xe1),
            from: enclavia_protocol::pin_identity::PinIdentity::new(
                [[0x52; 48], [0x53; 48], [0x54; 48]],
                enclavia_protocol::pin_identity::ZERO_USER_PCRS,
            ),
            to,
            image_digest: "sha256:next".into(),
            valid_from: chrono::Utc.with_ymd_and_hms(2026, 10, 1, 0, 0, 0).unwrap(),
            valid_until: (chrono::Utc.with_ymd_and_hms(2026, 10, 1, 0, 0, 0).unwrap()) + chrono::Duration::days(7),
            issued_at: chrono::Utc.with_ymd_and_hms(2026, 9, 24, 0, 0, 0).unwrap(),
            nonce: vec![0x5c; 32],
        };
        ChainLink {
            id: None,
            sequence: Some(sequence),
            kind: ChainLinkKind::Upgrade,
            payload: enclavia_protocol::signing::encode(&payload),
            attestation: vec![0x04, 0x05],
            signature: Some(vec![0xab; 64]),
        }
    }

    /// An upgrade link to this enclave.
    fn test_upgrade_link(sequence: u64) -> ChainLink {
        upgrade_link_to(sequence, test_identity())
    }

    /// The staged-upgrade happy path: written region, Get says NotFound,
    /// chain-host serves an upgrade link, the oracle accepts the
    /// Transition, and the re-issued Get returns the migrated pin whose
    /// commitment matches the disk. The device is served.
    #[tokio::test]
    async fn transition_success_serves() {
        let region = region_with_data();
        let migrated = Commitment(commitment_of_region(&region));
        let mut oracle = ScriptedOracle::new(
            vec![not_found(), Ok((migrated, Version(7)))],
            vec![],
            vec![Ok(Version(7))],
        );

        verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &region, async {
            Some(test_upgrade_link(3))
        })
        .await
        .expect("transitioned device must be served");

        assert_eq!(oracle.seen_transitions.len(), 1);
        assert_eq!(oracle.seen_transitions[0].sequence, Some(3));
        // The Transition carries this device's commitment, the precondition
        // the oracle checks against the predecessor's latest pin.
        assert_eq!(oracle.seen_commitments, vec![migrated]);
    }

    /// The oracle refusing the Transition because this volume is not the
    /// predecessor's latest state is fail-stop, and the message says the
    /// predecessor keeps its pin.
    #[tokio::test]
    async fn transition_commitment_mismatch_fail_stops_and_keeps_the_predecessor() {
        let region = region_with_data();
        let mut oracle = ScriptedOracle::new(
            vec![not_found()],
            vec![],
            vec![Err(ClientError::Rpc(RpcError::TransitionCommitmentMismatch))],
        );
        let err = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &region, async {
            Some(test_upgrade_link(3))
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("predecessor keeps its pin"), "{err}");
        assert_eq!(
            oracle.seen_commitments,
            vec![Commitment(commitment_of_region(&region))]
        );
    }

    /// `Unavailable` on the Transition is an unknown outcome, not a refusal:
    /// the message says it may have committed.
    #[tokio::test]
    async fn transition_unavailable_reports_an_unknown_outcome() {
        let region = region_with_data();
        let mut oracle = ScriptedOracle::new(
            vec![not_found()],
            vec![],
            vec![Err(ClientError::Rpc(RpcError::Unavailable))],
        );
        let err = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &region, async {
            Some(test_upgrade_link(3))
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("may have committed"), "{err}");
        assert!(!err.to_string().contains("rejected"), "{err}");
    }

    /// No upgrade link available: the written-but-unpinned device
    /// fail-stops exactly as before #46. No Transition, no Register.
    #[tokio::test]
    async fn transition_without_link_still_fail_stops() {
        let region = region_with_data();
        let mut oracle = ScriptedOracle::new(vec![not_found()], vec![], vec![]);

        let err = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &region, async { None })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("rollback evidence"), "{err}");
        assert!(err.to_string().contains("no upgrade link"), "{err}");
        assert!(oracle.seen_transitions.is_empty());
    }

    /// The oracle rejecting the Transition is fail-stop, with the
    /// rejection reason in the fatal message.
    #[tokio::test]
    async fn transition_rejected_fail_stops() {
        let region = region_with_data();
        let mut oracle = ScriptedOracle::new(
            vec![not_found()],
            vec![],
            vec![Err(ClientError::Rpc(RpcError::TransitionRejected))],
        );

        let err = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &region, async {
            Some(test_upgrade_link(3))
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("rollback evidence"), "{err}");
        assert!(err.to_string().contains("transition rejected"), "{err}");
    }

    /// A migrated pin whose commitment does NOT match the disk hits the
    /// existing mismatch fail-stop: the transition migrates state, it
    /// never weakens the compare.
    #[tokio::test]
    async fn transition_then_commitment_mismatch_fail_stops() {
        let region = region_with_data();
        let mut oracle = ScriptedOracle::new(
            vec![not_found(), Ok((Commitment([0x11; 32]), Version(7)))],
            vec![],
            vec![Ok(Version(7))],
        );

        let err = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &region, async {
            Some(test_upgrade_link(3))
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("mismatch"), "{err}");
    }

    /// NotFound again right after TransitionOk is oracle inconsistency:
    /// fail-stop, never a second transition and never a Register (the
    /// scripted deques would panic on either).
    #[tokio::test]
    async fn transition_then_not_found_fail_stops() {
        let region = region_with_data();
        let mut oracle =
            ScriptedOracle::new(vec![not_found(), not_found()], vec![], vec![Ok(Version(7))]);

        let err = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &region, async {
            Some(test_upgrade_link(3))
        })
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("inconsistent oracle state"),
            "{err}"
        );
        assert_eq!(oracle.seen_transitions.len(), 1);
    }

    /// A link of the wrong kind (chain-host misbehaving) is treated as
    /// no link: fail-stop without ever submitting a Transition.
    #[tokio::test]
    async fn transition_with_non_upgrade_link_fail_stops() {
        let region = region_with_data();
        let mut oracle = ScriptedOracle::new(vec![not_found()], vec![], vec![]);

        let mut link = test_upgrade_link(3);
        link.kind = ChainLinkKind::Boot;
        let err = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &region, async { Some(link) })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("rollback evidence"), "{err}");
        assert!(oracle.seen_transitions.is_empty());
    }

    /// The squatting the role closes: an upgrade target booted on a blank
    /// disk before its predecessor transitioned. Without a link it fail-stops
    /// (and never registers: the scripted Register deque is empty); with the
    /// link it adopts the predecessor's pin and serves only if the volume is
    /// what that pin holds.
    #[tokio::test]
    async fn upgrade_target_on_a_blank_disk_never_registers() {
        let blank = vec![0u8; SB_REGION_LEN];
        let mut oracle = ScriptedOracle::new(vec![not_found()], vec![], vec![]);
        let err = verify_or_register(
            &mut oracle,
            test_key(),
            ImageRole::UpgradeTarget,
            &blank,
            async { None },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("upgrade target"), "{err}");
        assert!(oracle.seen_transitions.is_empty());

        // The predecessor holds written data: the Transition presents the
        // blank disk's commitment, the oracle refuses it (the predecessor
        // keeps its pin), fail-stop.
        let mut oracle = ScriptedOracle::new(
            vec![not_found()],
            vec![],
            vec![Err(ClientError::Rpc(RpcError::TransitionCommitmentMismatch))],
        );
        let err = verify_or_register(
            &mut oracle,
            test_key(),
            ImageRole::UpgradeTarget,
            &blank,
            async { Some(test_upgrade_link(4)) },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("predecessor keeps its pin"), "{err}");
        assert_eq!(
            oracle.seen_commitments,
            vec![Commitment(commitment_of_region(&blank))]
        );

        // The predecessor never wrote: its blank pin moves over and serves.
        let mut oracle = ScriptedOracle::new(
            vec![
                not_found(),
                Ok((Commitment(commitment_of_region(&blank)), Version(0))),
            ],
            vec![],
            vec![Ok(Version(0))],
        );
        let v = verify_or_register(
            &mut oracle,
            test_key(),
            ImageRole::UpgradeTarget,
            &blank,
            async { Some(test_upgrade_link(4)) },
        )
        .await
        .expect("the predecessor's blank pin, transitioned, serves");
        assert_eq!(v, Version(0));
        assert_eq!(oracle.seen_transitions.len(), 1);
    }

    /// A link that moves another identity's pin, or whose payload is not
    /// the canonical encoding of an upgrade payload, is never submitted.
    #[tokio::test]
    async fn transition_with_foreign_or_malformed_link_fail_stops() {
        let region = region_with_data();

        let other = enclavia_protocol::pin_identity::PinIdentity::new(
            [[0x62; 48], [0x63; 48], [0x64; 48]],
            enclavia_protocol::pin_identity::ZERO_USER_PCRS,
        );
        let mut oracle = ScriptedOracle::new(vec![not_found()], vec![], vec![]);
        let foreign = upgrade_link_to(3, other);
        let err = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &region, async { Some(foreign) })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not this enclave"), "{err}");
        assert!(oracle.seen_transitions.is_empty());

        let mut oracle = ScriptedOracle::new(vec![not_found()], vec![], vec![]);
        let mut trailing = test_upgrade_link(3);
        trailing.payload.push(0x00);
        let err = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &region, async { Some(trailing) })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("canonical"), "{err}");
        assert!(oracle.seen_transitions.is_empty());
    }

    /// Untouched branches: a matching pin still serves, a fresh device
    /// still registers, and neither ever awaits the (lazy) link fetch:
    /// the fetch future panics if polled.
    #[tokio::test]
    async fn non_transition_branches_never_fetch_the_link() {
        let region = region_with_data();
        let mut oracle = ScriptedOracle::new(
            vec![Ok((Commitment(commitment_of_region(&region)), Version(1)))],
            vec![],
            vec![],
        );
        verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &region, async {
            panic!("matching pin must not fetch the upgrade link")
        })
        .await
        .expect("matching pin must serve");

        let blank = vec![0u8; SB_REGION_LEN];
        let mut oracle = ScriptedOracle::new(vec![not_found()], vec![Ok(())], vec![]);
        verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &blank, async {
            panic!("fresh device must not fetch the upgrade link")
        })
        .await
        .expect("fresh device must register and serve");
    }

    /// The boot outcome surfaces the per-key version for the runtime
    /// pinner's first CAS input: the Found version on a plain serve,
    /// `Version(0)` after a registration, the carried-forward version
    /// after a transition.
    #[tokio::test]
    async fn boot_returns_the_version_for_the_first_cas_pin() {
        let region = region_with_data();
        // Plain serve: the Found version (7) is returned.
        let mut oracle = ScriptedOracle::new(
            vec![Ok((Commitment(commitment_of_region(&region)), Version(7)))],
            vec![],
            vec![],
        );
        let v = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &region, async {
            panic!("matching pin must not fetch the upgrade link")
        })
        .await
        .unwrap();
        assert_eq!(v, Version(7));

        // Register: exactly Version(0).
        let blank = vec![0u8; SB_REGION_LEN];
        let mut oracle = ScriptedOracle::new(vec![not_found()], vec![Ok(())], vec![]);
        let v = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &blank, async { None })
            .await
            .unwrap();
        assert_eq!(v, Version(0));

        // Transition: the post-transition Get's version (the carried one).
        let mut oracle = ScriptedOracle::new(
            vec![
                not_found(),
                Ok((Commitment(commitment_of_region(&region)), Version(3))),
            ],
            vec![],
            vec![Ok(Version(3))],
        );
        let v = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &region, async {
            Some(test_upgrade_link(9))
        })
        .await
        .unwrap();
        assert_eq!(v, Version(3));
    }

    // --- #46 chain-host fetch framing -----------------------------------

    /// Round trip: the request is one zero-length frame, the response is
    /// a length-prefixed CBOR ChainLink, decoded intact.
    #[tokio::test]
    async fn fetch_round_trip_returns_link() {
        let (mut host, mut guest) = duplex(64 * 1024);
        let link = test_upgrade_link(5);
        let expected = link.clone();
        let server = tokio::spawn(async move {
            let mut req = [0xffu8; 4];
            host.read_exact(&mut req).await.unwrap();
            assert_eq!(req, [0u8; 4], "fetch verb must be a zero-length frame");
            let mut body = Vec::new();
            ciborium::into_writer(&link, &mut body).unwrap();
            host.write_all(&(body.len() as u32).to_be_bytes())
                .await
                .unwrap();
            host.write_all(&body).await.unwrap();
            host.flush().await.unwrap();
        });

        let got = fetch_link_over(&mut guest).await.expect("link expected");
        assert_eq!(got, expected);
        server.await.unwrap();
    }

    /// A zero-length response frame means "no upgrade link exists".
    #[tokio::test]
    async fn fetch_zero_length_response_is_no_link() {
        let (mut host, mut guest) = duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut req = [0u8; 4];
            host.read_exact(&mut req).await.unwrap();
            host.write_all(&0u32.to_be_bytes()).await.unwrap();
            host.flush().await.unwrap();
        });

        assert_eq!(fetch_link_over(&mut guest).await, None);
        server.await.unwrap();
    }

    /// A response body that is not a CBOR ChainLink degrades to no-link
    /// (the fetch channel is untrusted; broken == withheld).
    #[tokio::test]
    async fn fetch_malformed_response_is_no_link() {
        let (mut host, mut guest) = duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut req = [0u8; 4];
            host.read_exact(&mut req).await.unwrap();
            host.write_all(&3u32.to_be_bytes()).await.unwrap();
            host.write_all(&[0xde, 0xad, 0xbe]).await.unwrap();
            host.flush().await.unwrap();
        });

        assert_eq!(fetch_link_over(&mut guest).await, None);
        server.await.unwrap();
    }

    /// A claimed frame length above the 256 KiB cap is rejected without
    /// reading the body: no-link.
    #[tokio::test]
    async fn fetch_oversized_frame_is_no_link() {
        let (mut host, mut guest) = duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut req = [0u8; 4];
            host.read_exact(&mut req).await.unwrap();
            host.write_all(&(CHAIN_FETCH_MAX_FRAME + 1).to_be_bytes())
                .await
                .unwrap();
            host.flush().await.unwrap();
        });

        assert_eq!(fetch_link_over(&mut guest).await, None);
        server.await.unwrap();
    }

    /// The daemon closing mid-frame (truncated length or body) is
    /// no-link, never a panic.
    #[tokio::test]
    async fn fetch_truncated_stream_is_no_link() {
        let (mut host, mut guest) = duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut req = [0u8; 4];
            host.read_exact(&mut req).await.unwrap();
            host.write_all(&64u32.to_be_bytes()).await.unwrap();
            host.write_all(&[0x01; 10]).await.unwrap();
            host.flush().await.unwrap();
            // Drop: only 10 of the claimed 64 body bytes ever arrive.
        });

        assert_eq!(fetch_link_over(&mut guest).await, None);
        server.await.unwrap();
    }

    // --- forward_bytes_extract ------------------------------------------

    #[tokio::test]
    async fn extract_within_single_chunk() {
        let payload: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        let mut src = Cursor::new(payload.clone());
        let mut dst = Vec::new();
        let region = forward_bytes_extract(&mut src, &mut dst, 8192, 1024, 4096, |_| {})
            .await
            .unwrap();
        assert_eq!(dst, payload, "payload must be forwarded unmodified");
        assert_eq!(region, payload[1024..1024 + 4096].to_vec());
    }

    #[tokio::test]
    async fn extract_across_chunk_boundary() {
        // Payload bigger than the 32 KiB streaming buffer, with the
        // window straddling the boundary.
        let payload: Vec<u8> = (0..(64 * 1024u32)).map(|i| (i % 241) as u8).collect();
        let off = 32 * 1024 - 2048;
        let mut src = Cursor::new(payload.clone());
        let mut dst = Vec::new();
        let region =
            forward_bytes_extract(&mut src, &mut dst, payload.len() as u64, off, 4096, |_| {})
                .await
                .unwrap();
        assert_eq!(dst, payload);
        assert_eq!(region, payload[off..off + 4096].to_vec());
    }

    #[tokio::test]
    async fn extract_window_beyond_payload_is_rejected() {
        let payload = vec![0u8; 1024];
        let mut src = Cursor::new(payload);
        let mut dst = Vec::new();
        assert!(
            forward_bytes_extract(&mut src, &mut dst, 1024, 512, 4096, |_| {})
                .await
                .is_err()
        );
    }

    /// The ordering contract the region watch relies on: the window
    /// callback fires the moment the window closes, BEFORE the chunk
    /// carrying its last bytes is written to `dst` — so anything the
    /// callback registers is registered before the host sees the content.
    #[tokio::test]
    async fn window_callback_fires_before_the_window_bytes_are_forwarded() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        /// A writer that reports how many bytes it has accepted so far.
        struct CountWriter {
            buf: Vec<u8>,
            count: Arc<AtomicUsize>,
        }
        impl tokio::io::AsyncWrite for CountWriter {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                self.buf.extend_from_slice(buf);
                self.count.store(self.buf.len(), Ordering::SeqCst);
                std::task::Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }

        // 96 KiB payload; window [32 KiB, 36 KiB) closes inside the second
        // 32 KiB chunk. At callback time only the first chunk (32 KiB) may
        // have been written to dst.
        let payload: Vec<u8> = (0..(96 * 1024u32)).map(|i| (i % 239) as u8).collect();
        let off = 32 * 1024;
        let mut src = Cursor::new(payload.clone());
        let written = Arc::new(AtomicUsize::new(0));
        let mut dst = CountWriter {
            buf: Vec::new(),
            count: written.clone(),
        };
        let dst_len_at_callback = std::cell::Cell::new(usize::MAX);
        let region_at_callback = std::cell::RefCell::new(Vec::new());
        let region = forward_bytes_extract(
            &mut src,
            &mut dst,
            payload.len() as u64,
            off,
            4096,
            |region| {
                dst_len_at_callback.set(written.load(Ordering::SeqCst));
                region_at_callback.replace(region.to_vec());
            },
        )
        .await
        .unwrap();
        assert_eq!(
            dst_len_at_callback.get(),
            32 * 1024,
            "the callback must fire before the window's chunk is forwarded"
        );
        assert_eq!(region_at_callback.into_inner(), region);
        assert_eq!(dst.buf, payload);
    }

    // --- PinGate ----------------------------------------------------------

    #[test]
    fn gate_lifecycle() {
        let gate = PinGate::new();
        assert_eq!(gate.check(1), GateCheck::NotGated);
        gate.begin(1);
        assert_eq!(gate.check(1), GateCheck::Hold);
        gate.finish_ok(1);
        assert_eq!(gate.check(1), GateCheck::Pass);
        // Pass consumed the entry.
        assert_eq!(gate.check(1), GateCheck::NotGated);

        gate.begin(2);
        gate.finish_err(2, "boom".into());
        assert!(matches!(gate.check(2), GateCheck::Fail(r) if r == "boom"));
        // Failure is sticky (not consumed).
        assert!(matches!(gate.check(2), GateCheck::Fail(_)));
    }

    // --- gated reply pump ---------------------------------------------

    pub(crate) fn reply_header(error: u32, handle: u64) -> [u8; 16] {
        let mut h = [0u8; 16];
        h[0..4].copy_from_slice(&nbd::NBD_SIMPLE_REPLY_MAGIC.to_be_bytes());
        h[4..8].copy_from_slice(&error.to_be_bytes());
        h[8..16].copy_from_slice(&handle.to_be_bytes());
        h
    }

    pub(crate) struct PumpHarness {
        pub(crate) host: tokio::io::DuplexStream,
        pub(crate) kernel: tokio::io::DuplexStream,
        pub(crate) inflight: Arc<Mutex<HashMap<u64, u32>>>,
        #[allow(dead_code)]
        pub(crate) gate: Arc<PinGate>,
        pub(crate) watch: Arc<RegionWatch>,
        #[allow(dead_code)]
        pub(crate) nudge_tx: mpsc::UnboundedSender<()>,
        pub(crate) task: tokio::task::JoinHandle<Result<(), FatalError>>,
    }

    fn spawn_pump() -> PumpHarness {
        spawn_pump_with_watch(RegionWatch::new([0xbb; 32]))
    }

    pub(crate) fn spawn_pump_with_watch(watch: RegionWatch) -> PumpHarness {
        let (host, host_side) = duplex(256 * 1024);
        let (kernel_side, kernel) = duplex(256 * 1024);
        let inflight = Arc::new(Mutex::new(HashMap::new()));
        let gate = Arc::new(PinGate::new());
        let watch = Arc::new(watch);
        let (nudge_tx, nudge_rx) = unbounded_channel();
        let task = tokio::spawn(gated_reply_proxy(
            host_side,
            kernel_side,
            inflight.clone(),
            gate.clone(),
            watch.clone(),
            nudge_rx,
        ));
        PumpHarness {
            host,
            kernel,
            inflight,
            gate,
            watch,
            nudge_tx,
            task,
        }
    }

    /// The core gating semantics: a gated write reply is HELD until the
    /// pin actor reports the durable PinOk, then released byte-for-byte.
    #[tokio::test]
    async fn gated_reply_held_until_pin_ok_then_released() {
        let mut h = spawn_pump();
        h.gate.begin(7);

        h.host.write_all(&reply_header(0, 7)).await.unwrap();
        h.host.flush().await.unwrap();

        // The reply must NOT reach the kernel while the pin is pending.
        let mut buf = [0u8; 16];
        assert!(
            timeout(Duration::from_millis(200), h.kernel.read_exact(&mut buf))
                .await
                .is_err(),
            "gated reply leaked to the kernel before PinOk"
        );

        // Durable ack arrives: the reply is released.
        h.gate.finish_ok(7);
        h.nudge_tx.send(()).unwrap();
        timeout(Duration::from_secs(2), h.kernel.read_exact(&mut buf))
            .await
            .expect("released reply must reach the kernel")
            .unwrap();
        assert_eq!(buf, reply_header(0, 7));

        drop(h.host);
        h.task.await.unwrap().unwrap();
    }

    /// Unrelated replies keep flowing while a gated reply is parked:
    /// the gate stalls exactly one handle, nothing else.
    #[tokio::test]
    async fn unrelated_replies_flow_while_gated_reply_is_held() {
        let mut h = spawn_pump();
        h.gate.begin(7);
        // Handle 9 is a read with an 8-byte payload.
        h.inflight.lock().unwrap().insert(9, 8);

        // Gated write reply first, then an unrelated write reply, then a
        // read reply with payload.
        h.host.write_all(&reply_header(0, 7)).await.unwrap();
        h.host.write_all(&reply_header(0, 8)).await.unwrap();
        h.host.write_all(&reply_header(0, 9)).await.unwrap();
        h.host.write_all(&[0xee; 8]).await.unwrap();
        h.host.flush().await.unwrap();

        // The kernel sees handle 8 and handle 9 (+payload), NOT handle 7.
        let mut buf = [0u8; 16];
        timeout(Duration::from_secs(2), h.kernel.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buf, reply_header(0, 8), "ungated write reply must pass");
        timeout(Duration::from_secs(2), h.kernel.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buf, reply_header(0, 9), "read reply must pass");
        let mut payload = [0u8; 8];
        timeout(Duration::from_secs(2), h.kernel.read_exact(&mut payload))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(payload, [0xee; 8]);

        // Now release the gated one.
        h.gate.finish_ok(7);
        h.nudge_tx.send(()).unwrap();
        timeout(Duration::from_secs(2), h.kernel.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buf, reply_header(0, 7));

        drop(h.host);
        h.task.await.unwrap().unwrap();
    }

    /// PinOk arriving BEFORE the host reply: the reply passes straight
    /// through when it shows up (no deadlock on ordering).
    #[tokio::test]
    async fn pin_ok_before_reply_passes_immediately() {
        let mut h = spawn_pump();
        h.gate.begin(7);
        h.gate.finish_ok(7);
        h.nudge_tx.send(()).unwrap();

        h.host.write_all(&reply_header(0, 7)).await.unwrap();
        h.host.flush().await.unwrap();

        let mut buf = [0u8; 16];
        timeout(Duration::from_secs(2), h.kernel.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buf, reply_header(0, 7));

        drop(h.host);
        h.task.await.unwrap().unwrap();
    }

    /// A failed pin is fail-stop: the pump errors out instead of ever
    /// releasing the reply.
    #[tokio::test]
    async fn pin_failure_is_fatal() {
        let mut h = spawn_pump();
        h.gate.begin(7);

        h.host.write_all(&reply_header(0, 7)).await.unwrap();
        h.host.flush().await.unwrap();
        // Let the pump park the reply, then fail the pin.
        tokio::time::sleep(Duration::from_millis(50)).await;
        h.gate.finish_err(7, "cluster unavailable".into());
        h.nudge_tx.send(()).unwrap();

        let result = timeout(Duration::from_secs(2), h.task).await.unwrap();
        let err = result.unwrap().unwrap_err();
        assert!(err.to_string().contains("cluster unavailable"), "{err}");
    }

    /// The host failing a gated superblock write (NBD error) is fatal:
    /// device and pinned state have diverged.
    #[tokio::test]
    async fn host_error_on_gated_write_is_fatal() {
        let mut h = spawn_pump();
        h.gate.begin(7);

        h.host.write_all(&reply_header(5, 7)).await.unwrap();
        h.host.flush().await.unwrap();

        let result = timeout(Duration::from_secs(2), h.task).await.unwrap();
        assert!(result.unwrap().is_err());
    }

    /// Host EOF with a gated reply still parked is an error, never a
    /// silent success.
    #[tokio::test]
    async fn eof_with_parked_reply_is_fatal() {
        let mut h = spawn_pump();
        h.gate.begin(7);
        h.host.write_all(&reply_header(0, 7)).await.unwrap();
        h.host.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(h.host);

        let result = timeout(Duration::from_secs(2), h.task).await.unwrap();
        assert!(result.unwrap().is_err());
    }

    /// Clean EOF with nothing parked mirrors reply_proxy: Ok.
    #[tokio::test]
    async fn clean_eof_is_ok() {
        let h = spawn_pump();
        drop(h.host);
        let result = timeout(Duration::from_secs(2), h.task).await.unwrap();
        result.unwrap().unwrap();
    }

    // --- pin actor ------------------------------------------------------

    /// Scripted pinner: pops pre-programmed results.
    struct ScriptedPinner {
        results: std::collections::VecDeque<Result<(), String>>,
        seen: Vec<[u8; 32]>,
    }

    impl Pinner for ScriptedPinner {
        async fn pin(&mut self, commitment: [u8; 32]) -> Result<(), String> {
            self.seen.push(commitment);
            self.results.pop_front().expect("unexpected pin call")
        }
    }

    #[tokio::test]
    async fn pin_actor_resolves_gate_and_nudges() {
        let gate = Arc::new(PinGate::new());
        let (pin_tx, pin_rx) = channel(8);
        let (nudge_tx, mut nudge_rx) = unbounded_channel();
        gate.begin(7);

        let pinner = ScriptedPinner {
            results: [Ok(())].into_iter().collect(),
            seen: Vec::new(),
        };
        let actor = tokio::spawn(pin_actor(
            pinner,
            gate.clone(),
            Arc::new(RegionWatch::new([0x00; 32])),
            pin_rx,
            nudge_tx,
        ));

        pin_tx
            .send(PinJob {
                handle: 7,
                commitment: [0xaa; 32],
            })
            .await
            .unwrap();
        timeout(Duration::from_secs(2), nudge_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(gate.check(7), GateCheck::Pass);

        drop(pin_tx);
        actor.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn pin_actor_failure_marks_gate_and_returns_error() {
        let gate = Arc::new(PinGate::new());
        let (pin_tx, pin_rx) = channel(8);
        let (nudge_tx, mut nudge_rx) = unbounded_channel();
        gate.begin(9);

        let pinner = ScriptedPinner {
            results: [Err("no quorum".to_string())].into_iter().collect(),
            seen: Vec::new(),
        };
        let actor = tokio::spawn(pin_actor(
            pinner,
            gate.clone(),
            Arc::new(RegionWatch::new([0x00; 32])),
            pin_rx,
            nudge_tx,
        ));

        pin_tx
            .send(PinJob {
                handle: 9,
                commitment: [0xbb; 32],
            })
            .await
            .unwrap();
        timeout(Duration::from_secs(2), nudge_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(gate.check(9), GateCheck::Fail(_)));
        let err = actor.await.unwrap().unwrap_err();
        assert!(err.to_string().contains("no quorum"), "{err}");
    }

    // --- nbd_read_region -------------------------------------------------

    /// Mock host: answer the boot read with a canned region and assert
    /// the request shape.
    #[tokio::test]
    async fn boot_read_round_trip() {
        let (mut host, mut client_side) = duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut req = [0u8; 28];
            host.read_exact(&mut req).await.unwrap();
            assert_eq!(
                u32::from_be_bytes(req[0..4].try_into().unwrap()),
                nbd::NBD_REQUEST_MAGIC
            );
            assert_eq!(
                u16::from_be_bytes(req[6..8].try_into().unwrap()),
                nbd::NBD_CMD_READ
            );
            let handle = u64::from_be_bytes(req[8..16].try_into().unwrap());
            assert_eq!(
                u64::from_be_bytes(req[16..24].try_into().unwrap()),
                REGION_START
            );
            assert_eq!(
                u32::from_be_bytes(req[24..28].try_into().unwrap()),
                SB_REGION_LEN as u32
            );
            host.write_all(&reply_header(0, handle)).await.unwrap();
            host.write_all(&vec![0x5a; SB_REGION_LEN]).await.unwrap();
            host.flush().await.unwrap();
        });

        let region = nbd_read_region(&mut client_side, REGION_START)
            .await
            .unwrap();
        assert_eq!(region, vec![0x5a; SB_REGION_LEN]);
        server.await.unwrap();
    }

    // --- load_synchronizer_trust (#208 trust anchors) -------------------

    /// Write `contents` to a unique temp config file and return its path.
    fn write_config(name: &str, contents: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "nbd-sync-trust-{}-{}.json",
            std::process::id(),
            name
        ));
        std::fs::write(&path, contents).unwrap();
        path
    }

    /// A valid 65-byte SEC1 control pubkey, base64-encoded, for config
    /// fixtures.
    fn control_pubkey_b64() -> String {
        use base64::Engine;
        let mut pk = [0x11u8; 65];
        pk[0] = 0x04;
        base64::engine::general_purpose::STANDARD.encode(pk)
    }

    fn hex48(byte: u8) -> String {
        hex_encode(&[byte; 48])
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    /// Happy path: control pubkey + one expected PCR triple + explicit
    /// debug flag all load; the policy admits exactly the listed triple.
    #[test]
    fn trust_loads_with_expected_pcrs() {
        let config = format!(
            r#"{{
                "control_public_key": "{}",
                "synchronizer": {{
                    "expected_pcrs": [
                        {{"PCR0": "{}", "PCR1": "{}", "PCR2": "{}"}}
                    ],
                    "debug_attestation": {SKIPS_CERTIFICATE_CHAIN}
                }}
            }}"#,
            control_pubkey_b64(),
            hex48(0xa5),
            hex48(0xa6),
            hex48(0xa7),
        );
        let path = write_config("happy", &config);
        let trust = load_synchronizer_trust(&path).expect("load");
        std::fs::remove_file(&path).ok();

        assert_eq!(trust.control_pubkey[0], 0x04);
        assert_eq!(trust.debug_attestation, SKIPS_CERTIFICATE_CHAIN);
        let listed = enclavia_protocol::attestation::Pcrs {
            pcr0: vec![0xa5; 48],
            pcr1: vec![0xa6; 48],
            pcr2: vec![0xa7; 48],
        };
        let other = enclavia_protocol::attestation::Pcrs {
            pcr0: vec![0x01; 48],
            pcr1: vec![0x02; 48],
            pcr2: vec![0x03; 48],
        };
        assert!(trust.server_policy.admits(&listed));
        assert!(!trust.server_policy.admits(&other));
    }

    /// The section accepts exactly the keys the builder writes and refuses any
    /// other, so a misspelled `upgrade_target` cannot silently select the
    /// genesis role.
    #[test]
    fn synchronizer_section_refuses_unknown_keys() {
        let builder_shape = r#"{"enabled": true, "expected_pcrs": [], "debug_attestation": false, "upgrade_target": true}"#;
        let section: RawSynchronizerSection =
            serde_json::from_str(builder_shape).expect("the builder's section parses");
        assert!(section.upgrade_target);

        let misspelled = r#"{"enabled": true, "expected_pcrs": [], "upgrade_targte": true}"#;
        let err = serde_json::from_str::<RawSynchronizerSection>(misspelled)
            .err()
            .expect("an unknown key is refused");
        assert!(err.to_string().contains("unknown field"), "{err}");
    }

    /// `synchronizer.upgrade_target` selects the upgrade-target role; absent
    /// (an enclave's first image) it is genesis.
    #[test]
    fn trust_reads_the_image_role() {
        for (flag, role) in [
            ("", ImageRole::Genesis),
            (r#","upgrade_target": false"#, ImageRole::Genesis),
            (r#","upgrade_target": true"#, ImageRole::UpgradeTarget),
        ] {
            let config = format!(
                r#"{{"control_public_key": "{}", "synchronizer": {{"debug_attestation": {SKIPS_CERTIFICATE_CHAIN}, "expected_pcrs": [{{"PCR0": "{}", "PCR1": "{}", "PCR2": "{}"}}]{flag}}}}}"#,
                control_pubkey_b64(),
                hex48(0xa5),
                hex48(0xa6),
                hex48(0xa7),
            );
            let path = write_config(&format!("role-{}", flag.len()), &config);
            let trust = load_synchronizer_trust(&path).expect("load");
            std::fs::remove_file(&path).ok();
            assert_eq!(trust.role, role, "config {config}");
        }
    }

    /// A measured `debug_attestation` that disagrees with how this binary
    /// was built is fail-stop: a production build never runs with the flag
    /// set, a debug build never without it.
    #[test]
    fn trust_debug_attestation_must_match_the_build() {
        let config = format!(
            r#"{{
                "control_public_key": "{}",
                "synchronizer": {{
                    "expected_pcrs": [
                        {{"PCR0": "{}", "PCR1": "{}", "PCR2": "{}"}}
                    ],
                    "debug_attestation": {}
                }}
            }}"#,
            control_pubkey_b64(),
            hex48(0x10),
            hex48(0x11),
            hex48(0x12),
            !SKIPS_CERTIFICATE_CHAIN,
        );
        let path = write_config("wrong-build", &config);
        let err = load_synchronizer_trust(&path).unwrap_err();
        std::fs::remove_file(&path).ok();
        assert!(err.to_string().contains("wrong build"), "{err}");
    }

    /// `debug_attestation` defaults to FALSE (production full-chain
    /// verification) when omitted: forgetting the flag can only make
    /// verification stricter, never weaker. (A debug build then refuses the
    /// config as built for production.)
    #[test]
    fn trust_debug_attestation_defaults_to_false() {
        let config = format!(
            r#"{{
                "control_public_key": "{}",
                "synchronizer": {{
                    "expected_pcrs": [
                        {{"PCR0": "{}", "PCR1": "{}", "PCR2": "{}"}}
                    ]
                }}
            }}"#,
            control_pubkey_b64(),
            hex48(0x10),
            hex48(0x11),
            hex48(0x12),
        );
        let path = write_config("default-debug", &config);
        let loaded = load_synchronizer_trust(&path);
        std::fs::remove_file(&path).ok();
        if SKIPS_CERTIFICATE_CHAIN {
            assert!(loaded.is_err());
        } else {
            assert!(!loaded.expect("load").debug_attestation);
        }
    }

    /// The decision the wiring hinges on: SYNCHRONIZER_ENABLED=1 with NO
    /// `synchronizer` section in the measured config is fail-stop, never
    /// an unauthenticated-oracle fallback.
    #[test]
    fn trust_missing_synchronizer_section_is_fatal() {
        let config = format!(r#"{{"control_public_key": "{}"}}"#, control_pubkey_b64());
        let path = write_config("no-section", &config);
        let err = load_synchronizer_trust(&path).unwrap_err();
        std::fs::remove_file(&path).ok();
        assert!(
            err.to_string().contains("expected_pcrs"),
            "error must name the missing trust anchor: {err}"
        );
    }

    /// An EMPTY expected_pcrs list is fail-stop: it would admit no oracle
    /// (the policy is fail-safe), so refuse at load time with a clear
    /// message instead of failing every connection cryptically.
    #[test]
    fn trust_empty_expected_pcrs_is_fatal() {
        let config = format!(
            r#"{{
                "control_public_key": "{}",
                "synchronizer": {{ "expected_pcrs": [] }}
            }}"#,
            control_pubkey_b64()
        );
        let path = write_config("empty-pcrs", &config);
        let err = load_synchronizer_trust(&path).unwrap_err();
        std::fs::remove_file(&path).ok();
        assert!(err.to_string().contains("empty"), "{err}");
    }

    /// A malformed PCR entry (bad hex) is fail-stop.
    #[test]
    fn trust_malformed_pcr_hex_is_fatal() {
        let config = format!(
            r#"{{
                "control_public_key": "{}",
                "synchronizer": {{
                    "expected_pcrs": [
                        {{"PCR0": "not-hex", "PCR1": "{}", "PCR2": "{}"}}
                    ]
                }}
            }}"#,
            control_pubkey_b64(),
            hex48(0x21),
            hex48(0x22),
        );
        let path = write_config("bad-hex", &config);
        let err = load_synchronizer_trust(&path).unwrap_err();
        std::fs::remove_file(&path).ok();
        assert!(err.to_string().contains("expected_pcrs[0]"), "{err}");
    }

    /// A missing control pubkey is NOT fatal through the trust loader: a
    /// non-upgradable enclave registers under the canonical un-signable
    /// control key (#41), so as long as the #208 oracle-authentication
    /// anchor (`expected_pcrs`) is present, the trust loads. Only a
    /// missing `synchronizer` section / empty `expected_pcrs` are fatal
    /// (covered by the tests below).
    #[test]
    fn trust_missing_control_pubkey_uses_non_upgradable_key() {
        let config = format!(
            r#"{{
                "synchronizer": {{
                    "debug_attestation": {SKIPS_CERTIFICATE_CHAIN},
                    "expected_pcrs": [
                        {{"PCR0": "{}", "PCR1": "{}", "PCR2": "{}"}}
                    ]
                }}
            }}"#,
            hex48(0x31),
            hex48(0x32),
            hex48(0x33),
        );
        let path = write_config("no-control-key", &config);
        let trust = load_synchronizer_trust(&path).expect("missing control key must not be fatal");
        std::fs::remove_file(&path).ok();
        assert_eq!(
            trust.control_pubkey,
            enclavia_protocol::attestation::NON_UPGRADABLE_CONTROL_KEY,
            "a non-upgradable enclave must load the un-signable control key"
        );
    }

    /// A missing config file is fatal.
    #[test]
    fn trust_missing_config_file_is_fatal() {
        let path = std::env::temp_dir().join("nbd-sync-trust-does-not-exist.json");
        assert!(load_synchronizer_trust(&path).is_err());
    }

    /// An NBD error on the boot read is fatal (fail-stop).
    #[tokio::test]
    async fn boot_read_error_is_fatal() {
        let (mut host, mut client_side) = duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut req = [0u8; 28];
            host.read_exact(&mut req).await.unwrap();
            let handle = u64::from_be_bytes(req[8..16].try_into().unwrap());
            host.write_all(&reply_header(22, handle)).await.unwrap();
            host.flush().await.unwrap();
        });

        assert!(
            nbd_read_region(&mut client_side, REGION_START)
                .await
                .is_err()
        );
        server.await.unwrap();
    }

    // --- load_control_pubkey -----------------------------------------

    /// Write `contents` to a unique temp config file; returns its path.
    fn temp_config(tag: &str, contents: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("nbd-cpk-{tag}.json"));
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn control_pubkey_absent_uses_non_upgradable_key() {
        // No control_public_key field: a non-upgradable enclave. The
        // loader must fall back to the canonical un-signable key, not
        // fail-stop.
        let path = temp_config("absent", r#"{"other_field": 1}"#);
        let got = load_control_pubkey(&path).expect("absent key must not be fatal");
        assert_eq!(
            got,
            enclavia_protocol::attestation::NON_UPGRADABLE_CONTROL_KEY
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn control_pubkey_present_valid_is_used_verbatim() {
        use base64::Engine;
        // A real (test) uncompressed SEC1 key round-trips unchanged.
        let mut key = [0u8; 65];
        key[0] = 0x04;
        key[1] = 0xAB;
        let b64 = base64::engine::general_purpose::STANDARD.encode(key);
        let path = temp_config("valid", &format!(r#"{{"control_public_key": "{b64}"}}"#));
        let got = load_control_pubkey(&path).expect("valid key must load");
        assert_eq!(got, key);
        // And it must NOT be the un-signable fallback.
        assert_ne!(
            got,
            enclavia_protocol::attestation::NON_UPGRADABLE_CONTROL_KEY
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn control_pubkey_present_but_malformed_is_fatal() {
        // A present-but-broken key is a misconfiguration of an
        // upgradable enclave, not a non-upgradable signal: stay fatal.
        let path = temp_config("malformed", r#"{"control_public_key": "not-base64!!!"}"#);
        assert!(load_control_pubkey(&path).is_err());
        let _ = std::fs::remove_file(&path);

        let path = temp_config("shortkey", r#"{"control_public_key": "BAAB"}"#);
        assert!(load_control_pubkey(&path).is_err());
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(test)]
mod reconnect_tests {
    use super::*;

    /// Dropped-connection signatures trigger reconnection; protocol
    /// answers stay immediately fatal.
    #[test]
    fn retryable_classification() {
        use std::io::{Error, ErrorKind};
        assert!(pin_error_is_retryable(&ClientError::Io(Error::new(
            ErrorKind::BrokenPipe,
            "pipe"
        ))));
        assert!(pin_error_is_retryable(&ClientError::ConnectionClosed));
        assert!(!pin_error_is_retryable(&ClientError::Rpc(
            synchronizer::wire::RpcError::Unauthorized
        )));
        assert!(!pin_error_is_retryable(&ClientError::Cbor("x".into())));
        assert!(!pin_error_is_retryable(&ClientError::UnexpectedResponse(
            "x"
        )));
        assert!(!pin_error_is_retryable(&ClientError::Crypto("x".into())));
    }
}

#[cfg(test)]
mod region_watch_tests {
    use super::tests::{reply_header, spawn_pump_with_watch};
    use super::*;
    use tokio::time::timeout;

    fn region(b: u8) -> Vec<u8> {
        vec![b; SB_REGION_LEN]
    }

    // --- RegionWatch freshness semantics --------------------------------

    #[test]
    fn boot_commitment_is_accepted() {
        let w = RegionWatch::new(commitment_of_region(&region(0xaa)));
        w.watch_read(7, 0);
        assert_eq!(w.read_payload_offset(7), Some(0));
        w.verify_read(7, &region(0xaa)).unwrap();
    }

    #[test]
    fn rolled_back_content_is_rejected() {
        // The boot-TOCTOU scenario: the watch was seeded with the CURRENT
        // superblock, but the host serves an old snapshot's region to a
        // later read (e.g. the mount-time superblock read). Fatal.
        let w = RegionWatch::new(commitment_of_region(&region(0xaa)));
        w.watch_read(7, 0);
        let err = w.verify_read(7, &region(0x11)).unwrap_err();
        assert!(err.contains("rollback"), "{err}");
    }

    #[test]
    fn content_never_pinned_is_rejected() {
        let w = RegionWatch::new(commitment_of_region(&region(0xaa)));
        w.watch_read(7, 0);
        assert!(w.verify_read(7, &region(0xee)).is_err());
    }

    #[test]
    fn pending_write_content_is_accepted() {
        // A read racing a gated write can legitimately observe the new
        // content before the pin completes.
        let w = RegionWatch::new(commitment_of_region(&region(0xaa)));
        w.begin_pending(9, commitment_of_region(&region(0xbb)));
        w.watch_read(7, 0);
        w.verify_read(7, &region(0xbb)).unwrap();
        // And the pre-write content is still acceptable for this read.
        w.watch_read(8, 0);
        w.verify_read(8, &region(0xaa)).unwrap();
    }

    #[test]
    fn committed_write_becomes_the_fresh_floor() {
        // After the pin lands, a NEW read answered with the pre-pin
        // content is stale (rollback of one commit) and must fail.
        let w = RegionWatch::new(commitment_of_region(&region(0xaa)));
        w.begin_pending(9, commitment_of_region(&region(0xbb)));
        w.commit(9);
        w.watch_read(7, 0);
        assert!(w.verify_read(7, &region(0xaa)).is_err());
        w.watch_read(8, 0);
        w.verify_read(8, &region(0xbb)).unwrap();
    }

    #[test]
    fn read_issued_before_a_write_still_accepts_the_old_content() {
        // Out-of-order honesty: the read was issued while 0xaa was
        // current, so a delayed reply with 0xaa is fine even after a
        // newer pin landed.
        let w = RegionWatch::new(commitment_of_region(&region(0xaa)));
        w.watch_read(7, 0); // issued now, accept_from = seq of 0xaa
        w.begin_pending(9, commitment_of_region(&region(0xbb)));
        w.commit(9);
        w.verify_read(7, &region(0xaa)).unwrap();
        // ...and the newer content is fine for it too.
        w.watch_read(8, 0);
        w.verify_read(8, &region(0xbb)).unwrap();
    }

    #[test]
    fn unwatched_handles_pass_and_drop_works() {
        let w = RegionWatch::new(commitment_of_region(&region(0xaa)));
        // No watch_read: anything goes (not our business).
        w.verify_read(99, &region(0x00)).unwrap();
        w.watch_read(7, 0);
        w.drop_read(7);
        assert_eq!(w.read_payload_offset(7), None);
        w.verify_read(7, &region(0x00)).unwrap();
    }

    // --- reply-pump integration ------------------------------------------

    /// A region-covering read whose payload matches the pinned history
    /// streams through untouched.
    #[tokio::test]
    async fn pump_passes_a_verified_region_read() {
        let content = region(0x5a);
        let mut h = spawn_pump_with_watch(RegionWatch::new(commitment_of_region(&content)));
        h.watch.watch_read(9, 0);
        h.inflight.lock().unwrap().insert(9, SB_REGION_LEN as u32);

        h.host.write_all(&reply_header(0, 9)).await.unwrap();
        h.host.write_all(&content).await.unwrap();
        h.host.flush().await.unwrap();

        let mut hdr = [0u8; 16];
        timeout(Duration::from_secs(2), h.kernel.read_exact(&mut hdr))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hdr, reply_header(0, 9));
        let mut payload = vec![0u8; SB_REGION_LEN];
        timeout(Duration::from_secs(2), h.kernel.read_exact(&mut payload))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(payload, content);

        drop(h.host);
        h.task.await.unwrap().unwrap();
    }

    /// The boot-TOCTOU regression test: the host answered the pre-attach
    /// boot read with the current superblock (verify passed), then serves
    /// a rolled-back region to the mount-time read through the proxy.
    /// The pump must fail-stop.
    #[tokio::test]
    async fn pump_fail_stops_a_rolled_back_region_read() {
        let mut h = spawn_pump_with_watch(RegionWatch::new(commitment_of_region(&region(0x5a))));
        h.watch.watch_read(9, 0);
        h.inflight.lock().unwrap().insert(9, SB_REGION_LEN as u32);

        h.host.write_all(&reply_header(0, 9)).await.unwrap();
        h.host.write_all(&region(0x11)).await.unwrap(); // rolled-back content
        h.host.flush().await.unwrap();

        let result = timeout(Duration::from_secs(2), h.task).await.unwrap();
        let err = result.unwrap().unwrap_err();
        assert!(err.to_string().contains("rollback"), "{err}");
    }

    /// A read racing a gated write: the reply carrying the just-written
    /// content is accepted while the pin is still in flight.
    #[tokio::test]
    async fn pump_accepts_pending_write_content_for_a_racing_read() {
        let new_content = region(0x77);
        let mut h = spawn_pump_with_watch(RegionWatch::new(commitment_of_region(&region(0x5a))));
        h.watch
            .begin_pending(42, commitment_of_region(&new_content));
        h.watch.watch_read(9, 0);
        h.inflight.lock().unwrap().insert(9, SB_REGION_LEN as u32);

        h.host.write_all(&reply_header(0, 9)).await.unwrap();
        h.host.write_all(&new_content).await.unwrap();
        h.host.flush().await.unwrap();

        let mut payload = vec![0u8; SB_REGION_LEN + 16];
        timeout(Duration::from_secs(2), h.kernel.read_exact(&mut payload))
            .await
            .unwrap()
            .unwrap();
        drop(h.host);
        h.task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn pump_fail_stops_on_watched_superblock_read_error() {
        let content = region(0x5a);
        let mut h = spawn_pump_with_watch(RegionWatch::new(commitment_of_region(&content)));
        h.watch.watch_read(9, 0);
        h.inflight.lock().unwrap().insert(9, SB_REGION_LEN as u32);

        // Malicious storage host injects EIO on the watched primary superblock
        // read to coax btrfs into falling back to an unwatched backup copy.
        h.host.write_all(&reply_header(5, 9)).await.unwrap();
        h.host.flush().await.unwrap();

        let err = timeout(Duration::from_secs(2), h.task)
            .await
            .expect("pump must terminate promptly")
            .expect("task join")
            .expect_err("watched superblock read error must fail-stop");
        assert!(
            err.to_string().contains("watched superblock read"),
            "{err}"
        );
    }

    #[test]
    fn region_watch_history_enforces_hard_cap_under_stalled_read() {
        let w = RegionWatch::new(commitment_of_region(&region(0x01)));
        // Stall one watched read forever.
        w.watch_read(1, 0);
        for seq in 0..(MAX_SB_HISTORY as u64 + 16) {
            let handle = 100 + seq;
            w.begin_pending(handle, [(seq & 0xff) as u8; 32]);
            w.commit(handle);
        }
        let len = w.inner.lock().unwrap().history.len();
        assert!(
            len <= MAX_SB_HISTORY,
            "history length {len} exceeded hard cap {MAX_SB_HISTORY}"
        );
    }

    // --- LUKS2 header parsing --------------------------------------------

    /// Build a minimal LUKS2 header: 4 KiB binary header + JSON metadata.
    /// If `pad_to` is given, the JSON area is zero-padded so hdr_size
    /// reaches it — exactly what cryptsetup writes on disk (the default
    /// 16 KiB metadata area).
    fn luks2_header_padded(offset: u64, pad_to: Option<usize>) -> Vec<u8> {
        let json = format!(
            r#"{{"segments":{{"0":{{"type":"crypt","offset":"{offset}","size":"dynamic","iv_tweak":"0"}}}},"digests":{{}}}}"#
        );
        let hdr_size = pad_to
            .unwrap_or(LUKS2_BINARY_HEADER_LEN as usize + json.len())
            .max(LUKS2_BINARY_HEADER_LEN as usize + json.len());
        let mut h = vec![0u8; hdr_size];
        h[0..6].copy_from_slice(&LUKS2_MAGIC);
        h[6..8].copy_from_slice(&2u16.to_be_bytes());
        h[8..16].copy_from_slice(&(hdr_size as u64).to_be_bytes());
        h[LUKS2_BINARY_HEADER_LEN as usize..LUKS2_BINARY_HEADER_LEN as usize + json.len()]
            .copy_from_slice(json.as_bytes());
        h
    }

    fn luks2_header(offset: u64) -> Vec<u8> {
        luks2_header_padded(offset, None)
    }

    #[test]
    fn parses_the_crypt_segment_offset() {
        let h = luks2_header(16 * 1024 * 1024);
        assert_eq!(parse_luks2_data_offset(&h).unwrap(), Some(16 * 1024 * 1024));
        let h = luks2_header(8 * 1024 * 1024);
        assert_eq!(parse_luks2_data_offset(&h).unwrap(), Some(8 * 1024 * 1024));
    }

    /// Regression: real cryptsetup headers zero-pad the JSON area to
    /// hdr_size (16 KiB by default); parsing must stop at the first NUL,
    /// or every existing formatted volume fails the boot check.
    #[test]
    fn parses_a_zero_padded_cryptsetup_header() {
        let h = luks2_header_padded(16 * 1024 * 1024, Some(16384));
        assert_eq!(h.len(), 16384);
        assert_eq!(parse_luks2_data_offset(&h).unwrap(), Some(16 * 1024 * 1024));
    }

    #[test]
    fn no_magic_is_none_not_an_error() {
        // A fresh (never-formatted) device: blank or garbage, never fatal.
        assert_eq!(parse_luks2_data_offset(&vec![0u8; 4096]).unwrap(), None);
        assert_eq!(parse_luks2_data_offset(&[1, 2, 3]).unwrap(), None);
    }

    #[test]
    fn truncated_or_malformed_header_is_an_error() {
        let mut h = luks2_header(16 * 1024 * 1024);
        h.truncate(4100); // JSON cut short
        assert!(parse_luks2_data_offset(&h).is_err());
        let mut h = luks2_header(16 * 1024 * 1024);
        h[7] = 3; // version 3
        assert!(parse_luks2_data_offset(&h).is_err());
    }

    #[test]
    fn missing_crypt_segment_is_an_error() {
        let json = r#"{"segments":{"0":{"type":"other","offset":"16777216"}}}"#;
        let hdr_size = LUKS2_BINARY_HEADER_LEN as usize + json.len();
        let mut h = vec![0u8; hdr_size];
        h[0..6].copy_from_slice(&LUKS2_MAGIC);
        h[6..8].copy_from_slice(&2u16.to_be_bytes());
        h[8..16].copy_from_slice(&(hdr_size as u64).to_be_bytes());
        h[LUKS2_BINARY_HEADER_LEN as usize..].copy_from_slice(json.as_bytes());
        assert!(parse_luks2_data_offset(&h).is_err());
    }
}

/// The pin retry policy: which oracle answers are re-tried, on what
/// budget, and which stay fail-stop on the first answer.
#[cfg(test)]
mod retry_budget_tests {
    use super::*;

    #[test]
    fn classify_pin_error_separates_the_three_responses() {
        assert_eq!(
            classify_pin_error(&ClientError::Rpc(RpcError::Unavailable)),
            PinFailure::Unavailable
        );
        assert_eq!(
            classify_pin_error(&ClientError::ConnectionClosed),
            PinFailure::Session
        );
        assert_eq!(
            classify_pin_error(&ClientError::Io(std::io::Error::other("x"))),
            PinFailure::Session
        );
        // Every other structured refusal stays fail-stop.
        for e in [
            ClientError::Rpc(RpcError::Unauthorized),
            ClientError::Rpc(RpcError::NotFound),
            ClientError::Rpc(RpcError::OperationRejected),
            ClientError::Rpc(RpcError::VersionConflict),
            ClientError::Cbor("x".into()),
            ClientError::Crypto("x".into()),
        ] {
            assert_eq!(classify_pin_error(&e), PinFailure::Fatal, "{e}");
        }
    }

    /// Scripted [`PinAttempt`]: pops pre-programmed attempt results and
    /// falls back to `tail` once the script runs out, so a
    /// "never recovers" scenario needs no 150-entry deque.
    struct ScriptedAttempt {
        results: std::collections::VecDeque<Result<(), (PinFailure, String)>>,
        tail: Result<(), (PinFailure, String)>,
        attempts: usize,
        reconnects: usize,
        can_reconnect: bool,
        reconnect_result: Result<(), (PinFailure, String)>,
    }

    impl ScriptedAttempt {
        fn new(results: Vec<Result<(), (PinFailure, String)>>) -> Self {
            Self {
                results: results.into_iter().collect(),
                tail: Err((PinFailure::Fatal, "script exhausted".to_string())),
                attempts: 0,
                reconnects: 0,
                can_reconnect: true,
                reconnect_result: Ok(()),
            }
        }

        fn with_tail(mut self, tail: Result<(), (PinFailure, String)>) -> Self {
            self.tail = tail;
            self
        }
    }

    impl PinAttempt for ScriptedAttempt {
        async fn pin_once(&mut self, _commitment: [u8; 32]) -> Result<(), (PinFailure, String)> {
            self.attempts += 1;
            self.results
                .pop_front()
                .unwrap_or_else(|| self.tail.clone())
        }
        fn can_reconnect(&self) -> bool {
            self.can_reconnect
        }
        async fn reconnect_session(&mut self) -> Result<(), (PinFailure, String)> {
            self.reconnects += 1;
            self.reconnect_result.clone()
        }
    }

    fn unavailable() -> Result<(), (PinFailure, String)> {
        Err((
            PinFailure::Unavailable,
            "pin rpc failed: no durable quorum".to_string(),
        ))
    }

    /// The Sep 2/3 runtime symptom: a rejoining oracle node answers
    /// `Unavailable` for a while, then the quorum comes back. The pin
    /// must ride it out on the SAME session (no reconnect churn) and
    /// succeed.
    #[tokio::test(start_paused = true)]
    async fn unavailable_is_retried_then_succeeds() {
        let mut session =
            ScriptedAttempt::new(vec![unavailable(), unavailable(), unavailable(), Ok(())]);
        pin_with_retries(&mut session, [0xaa; 32])
            .await
            .expect("a transient no-quorum window must not fail-stop the device");
        assert_eq!(session.attempts, 4);
        // Unavailable is an ANSWER, not a dead session: never reconnect.
        assert_eq!(session.reconnects, 0);
    }

    /// The tolerance is bounded: an oracle that never regains quorum
    /// fail-stops once the wall-clock budget expires, and it does so
    /// within the budget (deadline-based, not attempt-counted).
    #[tokio::test(start_paused = true)]
    async fn unavailable_budget_exhausted_fail_stops() {
        let start = tokio::time::Instant::now();
        let mut session = ScriptedAttempt::new(vec![]).with_tail(unavailable());
        let err = pin_with_retries(&mut session, [0xaa; 32])
            .await
            .expect_err("an oracle that never recovers must still fail-stop");
        assert!(err.contains("no-quorum budget"), "{err}");
        let elapsed = tokio::time::Instant::now() - start;
        assert!(elapsed <= SYNC_UNAVAILABLE_BUDGET, "{elapsed:?}");
        assert!(
            elapsed >= SYNC_UNAVAILABLE_BUDGET - 2 * SYNC_UNAVAILABLE_BACKOFF,
            "budget must actually be spent, not short-circuited: {elapsed:?}"
        );
        assert_eq!(session.reconnects, 0);
    }

    /// Regression: a definitive refusal is still fatal on the FIRST
    /// answer — no budget, no reconnect.
    #[tokio::test(start_paused = true)]
    async fn fatal_pin_error_is_never_retried() {
        let mut session = ScriptedAttempt::new(vec![Err((
            PinFailure::Fatal,
            "pin rpc failed: unauthorized".to_string(),
        ))]);
        let err = pin_with_retries(&mut session, [0xaa; 32])
            .await
            .unwrap_err();
        assert!(err.contains("unauthorized"), "{err}");
        assert_eq!(session.attempts, 1);
        assert_eq!(session.reconnects, 0);
    }

    /// Regression: the pre-existing dropped-session budget is unchanged
    /// — [`SYNC_RECONNECT_ATTEMPTS`] re-establishments, then fail-stop.
    #[tokio::test(start_paused = true)]
    async fn session_failures_still_bounded_by_reconnect_attempts() {
        let mut session = ScriptedAttempt::new(vec![])
            .with_tail(Err((PinFailure::Session, "connection closed".to_string())));
        let err = pin_with_retries(&mut session, [0xaa; 32])
            .await
            .unwrap_err();
        assert!(err.contains("session re-establishments"), "{err}");
        assert_eq!(session.reconnects, SYNC_RECONNECT_ATTEMPTS as usize);
    }

    /// A dropped session and a no-quorum window in the same pin: both
    /// budgets apply independently and the pin still succeeds.
    #[tokio::test(start_paused = true)]
    async fn session_drop_then_unavailable_then_success() {
        let mut session = ScriptedAttempt::new(vec![
            Err((PinFailure::Session, "connection closed".to_string())),
            unavailable(),
            unavailable(),
            Ok(()),
        ]);
        pin_with_retries(&mut session, [0xaa; 32]).await.unwrap();
        assert_eq!(session.reconnects, 1);
        assert_eq!(session.attempts, 4);
    }

    /// A CAS oracle model. `lost_acks` pins commit (the CAS is applied) but
    /// are answered `Unavailable`, the synchronizer's answer when its commit
    /// wait times out and the entry commits afterwards.
    struct CasOracle {
        commitment: Commitment,
        version: Version,
        lost_acks: usize,
        pins: usize,
    }

    impl BootOracle for CasOracle {
        async fn get(&mut self, _key: PcrKey) -> Result<(Commitment, Version), ClientError> {
            Ok((self.commitment, self.version))
        }
        async fn register(
            &mut self,
            _key: PcrKey,
            _commitment: Commitment,
        ) -> Result<(), ClientError> {
            unreachable!("no registration on the pin path")
        }
        async fn pin(
            &mut self,
            _key: PcrKey,
            expected_version: Version,
            commitment: Commitment,
        ) -> Result<Version, ClientError> {
            self.pins += 1;
            if expected_version != self.version {
                return Err(ClientError::Rpc(RpcError::VersionConflict));
            }
            self.commitment = commitment;
            self.version = Version(self.version.0 + 1);
            if self.lost_acks > 0 {
                self.lost_acks -= 1;
                return Err(ClientError::Rpc(RpcError::Unavailable));
            }
            Ok(self.version)
        }
        async fn transition(
            &mut self,
            _link: ChainLink,
            _commitment: Commitment,
        ) -> Result<Version, ClientError> {
            unreachable!("no transition on the pin path")
        }
    }

    /// The production pin attempt ([`pin_once_on`]) over the model.
    struct ModelPinner {
        oracle: CasOracle,
        expected: Version,
    }

    impl PinAttempt for ModelPinner {
        async fn pin_once(&mut self, commitment: [u8; 32]) -> Result<(), (PinFailure, String)> {
            pin_once_on(
                &mut self.oracle,
                super::tests::test_key(),
                &mut self.expected,
                commitment,
            )
            .await
        }
        fn can_reconnect(&self) -> bool {
            false
        }
        async fn reconnect_session(&mut self) -> Result<(), (PinFailure, String)> {
            unreachable!("no reconnect in this model")
        }
    }

    /// "Timed out but committed": the oracle answers a pin `Unavailable`
    /// although the pin committed. The retry names the same CAS version,
    /// hits `VersionConflict`, the `Get` finds our own commitment, and the
    /// pinner continues from the committed version, so the NEXT pin's CAS
    /// is right and succeeds.
    #[tokio::test(start_paused = true)]
    async fn unavailable_but_committed_pin_resolves_and_next_cas_succeeds() {
        let mut pinner = ModelPinner {
            oracle: CasOracle {
                commitment: Commitment([0x01; 32]),
                version: Version(4),
                lost_acks: 1,
                pins: 0,
            },
            expected: Version(4),
        };
        pin_with_retries(&mut pinner, [0x02; 32])
            .await
            .expect("our own committed pin must resolve, not fail-stop");
        assert_eq!(pinner.expected, Version(5));
        assert_eq!(pinner.oracle.pins, 2);

        pin_with_retries(&mut pinner, [0x03; 32]).await.unwrap();
        assert_eq!(pinner.expected, Version(6));
        assert_eq!(pinner.oracle.commitment, Commitment([0x03; 32]));
    }

    /// An oracle that answers one pin with a fixed result.
    struct OneAnswer(Option<Result<Version, ClientError>>);

    impl BootOracle for OneAnswer {
        async fn get(&mut self, _key: PcrKey) -> Result<(Commitment, Version), ClientError> {
            unreachable!("no Get on these paths")
        }
        async fn register(
            &mut self,
            _key: PcrKey,
            _commitment: Commitment,
        ) -> Result<(), ClientError> {
            unreachable!("a running enclave never registers")
        }
        async fn pin(
            &mut self,
            _key: PcrKey,
            _expected_version: Version,
            _commitment: Commitment,
        ) -> Result<Version, ClientError> {
            self.0.take().expect("one pin only")
        }
        async fn transition(
            &mut self,
            _link: ChainLink,
            _commitment: Commitment,
        ) -> Result<Version, ClientError> {
            unreachable!("no transition on the pin path")
        }
    }

    /// After boot the client never treats an unknown key as success: a
    /// runtime pin answered `NotFound` (an oracle that lost our state, or
    /// another cluster the host routed us to) is fatal at once, and so is
    /// any `PinOk` that is not `expected + 1` (say, version 0 from an oracle
    /// that registered the key afresh). Neither moves `expected`.
    #[tokio::test]
    async fn runtime_pin_never_accepts_an_unknown_key() {
        let key = PcrKey([0x42; 32]);
        let mut expected = Version(3);
        let not_found = Err(ClientError::Rpc(RpcError::NotFound));
        let (failure, msg) = pin_once_on(&mut OneAnswer(Some(not_found)), key, &mut expected, [1; 32])
            .await
            .unwrap_err();
        assert_eq!(failure, PinFailure::Fatal);
        assert!(msg.contains("NotFound"), "{msg}");
        assert_eq!(expected, Version(3));

        for answered in [0, 3, 5] {
            let (failure, msg) =
                pin_once_on(&mut OneAnswer(Some(Ok(Version(answered)))), key, &mut expected, [1; 32])
                    .await
                    .unwrap_err();
            assert_eq!(failure, PinFailure::Fatal);
            assert!(msg.contains("not the compare-and-swap"), "{msg}");
            assert_eq!(expected, Version(3));
        }

        pin_once_on(&mut OneAnswer(Some(Ok(Version(4)))), key, &mut expected, [1; 32])
            .await
            .unwrap();
        assert_eq!(expected, Version(4));
    }

    /// The same unknown outcome, but another writer's pin is what landed:
    /// the retry's CAS fails, the `Get` shows a foreign commitment, and the
    /// pin fail-stops as a fork.
    #[tokio::test(start_paused = true)]
    async fn unavailable_then_foreign_commit_is_a_fork() {
        let mut pinner = ModelPinner {
            oracle: CasOracle {
                commitment: Commitment([0x01; 32]),
                version: Version(4),
                lost_acks: 0,
                pins: 0,
            },
            expected: Version(4),
        };
        // Another writer pinned in between.
        pinner.oracle.commitment = Commitment([0x77; 32]);
        pinner.oracle.version = Version(5);
        let err = pin_with_retries(&mut pinner, [0x02; 32])
            .await
            .unwrap_err();
        assert!(err.contains("fork"), "{err}");
    }
}

/// The boot registration path's `AlreadyRegistered` handling: our own
/// already-committed registration must serve, anything else fail-stops.
#[cfg(test)]
mod boot_conflict_tests {
    use super::tests::{ScriptedOracle, not_found, test_key};
    use super::*;

    fn conflict() -> Result<(), ClientError> {
        Err(ClientError::Rpc(RpcError::AlreadyRegistered))
    }

    /// The boot brick: on a fresh device the Register is answered
    /// `Unavailable`, the oracle re-submits it, the re-submission
    /// commits, and the next attempt sees `AlreadyRegistered`. The disambiguating `Get` returns OUR OWN
    /// commitment, so the registration did land: serve.
    #[tokio::test]
    async fn boot_registration_conflict_with_own_commitment_serves() {
        let blank = vec![0u8; SB_REGION_LEN];
        let ours = Commitment(commitment_of_region(&blank));
        let mut oracle = ScriptedOracle::new(
            vec![not_found(), Ok((ours, Version(0)))],
            vec![conflict()],
            vec![],
        );

        let v = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &blank, async { None })
            .await
            .expect("our own already-committed registration must not brick the boot");
        assert_eq!(v, Version(0));
        assert!(oracle.seen_transitions.is_empty());
    }

    /// Same conflict, but the cluster holds SOMEONE ELSE's commitment:
    /// two live writers for one key. Fail-stop, exactly as before.
    #[tokio::test]
    async fn boot_registration_conflict_with_other_commitment_fail_stops() {
        let blank = vec![0u8; SB_REGION_LEN];
        let mut oracle = ScriptedOracle::new(
            vec![not_found(), Ok((Commitment([0x77; 32]), Version(4)))],
            vec![conflict()],
            vec![],
        );

        let err = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &blank, async { None })
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("Register found the key registered"), "{msg}");
        assert!(msg.contains("DIFFERENT commitment"), "{msg}");
    }

    /// A conflict whose disambiguating `Get` cannot be completed stays
    /// fail-stop too: we never serve on an unresolved conflict.
    #[tokio::test]
    async fn boot_registration_conflict_with_unreadable_oracle_fail_stops() {
        let blank = vec![0u8; SB_REGION_LEN];
        let mut oracle = ScriptedOracle::new(
            vec![not_found(), Err(ClientError::ConnectionClosed)],
            vec![conflict()],
            vec![],
        );

        let err = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &blank, async { None })
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("conflict-disambiguation Get failed"),
            "{err}"
        );
    }

    /// A Register refused for any OTHER reason keeps failing on
    /// the first answer, with no Get issued (the scripted deque holds
    /// only the boot Get, so a second one would panic).
    #[tokio::test]
    async fn boot_registration_other_error_still_fail_stops() {
        let blank = vec![0u8; SB_REGION_LEN];
        let mut oracle = ScriptedOracle::new(
            vec![not_found()],
            vec![Err(ClientError::Rpc(RpcError::Unauthorized))],
            vec![],
        );

        let err = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &blank, async { None })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Register failed"), "{err}");
    }

    /// The conflict tolerance does NOT weaken the registration-race
    /// check: our commitment coming back at a non-zero version still
    /// means another session owns the key.
    #[tokio::test]
    async fn boot_registration_conflict_at_nonzero_version_fail_stops() {
        let blank = vec![0u8; SB_REGION_LEN];
        let ours = Commitment(commitment_of_region(&blank));
        let mut oracle = ScriptedOracle::new(
            vec![not_found(), Ok((ours, Version(9)))],
            vec![conflict()],
            vec![],
        );

        let err = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &blank, async { None })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("registration raced"), "{err}");
    }

    #[tokio::test(start_paused = true)]
    async fn boot_verify_retries_unavailable_get_and_register() {
        let blank = vec![0u8; SB_REGION_LEN];
        let mut oracle = ScriptedOracle::new(
            vec![
                Err(ClientError::Rpc(RpcError::Unavailable)),
                Err(ClientError::Rpc(RpcError::Unavailable)),
                not_found(),
            ],
            vec![
                Err(ClientError::Rpc(RpcError::Unavailable)),
                Ok(()),
            ],
            vec![],
        );

        let v = verify_or_register(&mut oracle, test_key(), ImageRole::Genesis, &blank, async { None })
            .await
            .expect("transient Unavailable during boot leader election must retry and succeed");
        assert_eq!(v, Version(0));
    }

    #[tokio::test]
    async fn disambiguate_conflict_rejects_matching_commitment_at_wrong_version() {
        let commitment = [0x42; 32];
        let mut oracle = ScriptedOracle::new(
            vec![Ok((Commitment(commitment), Version(9)))],
            vec![],
            vec![],
        );

        let (kind, msg) = disambiguate_conflict(&mut oracle, test_key(), commitment, Version(5))
            .await
            .unwrap_err();
        assert_eq!(kind, PinFailure::Fatal);
        assert!(msg.contains("expected 5"), "{msg}");
    }
}

#[cfg(test)]
mod luks_header_pin_tests {
    use super::*;
    use tokio::io::duplex;
    use tokio::sync::mpsc::unbounded_channel;

    const DATA_OFFSET: u64 = 16 * 1024 * 1024;

    fn make_luks2_header(magic: [u8; 6], hdr_size: u64, crypt_offset: u64) -> Vec<u8> {
        let mut hdr = vec![0u8; hdr_size as usize];
        hdr[0..6].copy_from_slice(&magic);
        hdr[6..8].copy_from_slice(&2u16.to_be_bytes());
        hdr[8..16].copy_from_slice(&hdr_size.to_be_bytes());
        let json = format!(
            r#"{{"segments":{{"0":{{"type":"crypt","offset":"{crypt_offset}"}}}}}}"#
        );
        hdr[LUKS2_BINARY_HEADER_LEN as usize..LUKS2_BINARY_HEADER_LEN as usize + json.len()]
            .copy_from_slice(json.as_bytes());
        hdr
    }

    #[test]
    fn primary_sb_overlap_does_not_overflow_on_extreme_data_offset() {
        assert_eq!(primary_sb_overlap(0, 4096, u64::MAX), SbOverlap::Partial);
        assert_eq!(
            primary_sb_overlap(0, 4096, u64::MAX - SB_PRIMARY_FS_OFFSET + 1),
            SbOverlap::Partial
        );
        assert_eq!(
            primary_sb_overlap(0, 4096, u64::MAX - SB_PRIMARY_FS_OFFSET),
            SbOverlap::Partial
        );
    }

    #[test]
    fn runtime_luks_header_swap_fails_closed() {
        let good_primary = make_luks2_header(LUKS2_MAGIC, 16384, DATA_OFFSET);
        let good_secondary = make_luks2_header(LUKS2_SECONDARY_MAGIC, 16384, DATA_OFFSET);
        let mut pinned = good_primary.clone();
        pinned.extend_from_slice(&good_secondary);

        let watch = RegionWatch::new_with_luks([0x11; 32], LuksHeaderPin::new(DATA_OFFSET, pinned));

        // Legitimate read of primary header succeeds.
        watch.watch_luks_read(1, 0, 16384);
        assert!(watch.verify_luks_read(1, &good_primary).is_ok());

        // Host swaps primary header to a forged one with different data_offset
        // (e.g., 32 MiB) between boot check and `cryptsetup luksOpen`: fatal!
        let swapped = make_luks2_header(LUKS2_MAGIC, 16384, 32 * 1024 * 1024);
        watch.watch_luks_read(2, 0, 16384);
        let err = watch.verify_luks_read(2, &swapped).unwrap_err();
        assert!(err.contains("swapped or tampered"), "{err}");

        // Sub-block (4 KiB) read of a swapped secondary header also fails.
        let mut bad_sec = good_secondary.clone();
        bad_sec[4096] ^= 0xff;
        watch.watch_luks_read(3, 16384 + 4096, 4096);
        let err = watch
            .verify_luks_read(3, &bad_sec[4096..8192])
            .unwrap_err();
        assert!(err.contains("swapped or tampered"), "{err}");
    }

    #[test]
    fn enclave_luks_format_and_keyslot_update_keeps_pin_in_sync() {
        // Fresh unformatted volume pinned to all zeroes.
        let watch = RegionWatch::new_with_luks(
            [0x22; 32],
            LuksHeaderPin::new(DATA_OFFSET, vec![0u8; LUKS2_DEFAULT_PIN_LEN]),
        );

        // Enclave runs `luksFormat`: writes binary header first, then JSON.
        let formatted_primary = make_luks2_header(LUKS2_MAGIC, 16384, DATA_OFFSET);
        let formatted_secondary = make_luks2_header(LUKS2_SECONDARY_MAGIC, 16384, DATA_OFFSET);
        watch.apply_luks_write(0, &formatted_primary[..4096]).unwrap();
        watch
            .apply_luks_write(4096, &formatted_primary[4096..])
            .unwrap();
        watch.apply_luks_write(16384, &formatted_secondary).unwrap();

        // Subsequent `cryptsetup luksOpen` reads succeed against updated pin.
        watch.watch_luks_read(10, 0, 16384);
        assert!(watch.verify_luks_read(10, &formatted_primary).is_ok());
        watch.watch_luks_read(11, 16384, 16384);
        assert!(watch.verify_luks_read(11, &formatted_secondary).is_ok());

        // Writing a LUKS2 header with a mismatched offset fails immediately.
        let bad_offset = make_luks2_header(LUKS2_MAGIC, 16384, 32 * 1024 * 1024);
        let err = watch.apply_luks_write(0, &bad_offset).unwrap_err();
        assert!(err.contains("expected LUKS_DATA_OFFSET"), "{err}");
    }

    #[tokio::test]
    async fn gated_reply_proxy_blocks_swapped_luks_header_before_kernel() {
        let good_primary = make_luks2_header(LUKS2_MAGIC, 16384, DATA_OFFSET);
        let swapped = make_luks2_header(LUKS2_MAGIC, 16384, 32 * 1024 * 1024);

        let watch = Arc::new(RegionWatch::new_with_luks(
            [0x33; 32],
            LuksHeaderPin::new(DATA_OFFSET, good_primary),
        ));
        let gate = Arc::new(PinGate::new());
        let inflight = Arc::new(Mutex::new(HashMap::new()));
        inflight.lock().unwrap().insert(77u64, 16384u32);
        watch.watch_luks_read(77, 0, 16384);

        let (mut host_tx, host_rx) = duplex(64 * 1024);
        let (kernel_tx, mut kernel_rx) = duplex(64 * 1024);
        let (_nudge_tx, nudge_rx) = unbounded_channel();

        // Host replies with the swapped LUKS2 header.
        let mut reply_hdr = [0u8; 16];
        reply_hdr[0..4].copy_from_slice(&nbd::NBD_SIMPLE_REPLY_MAGIC.to_be_bytes());
        reply_hdr[8..16].copy_from_slice(&77u64.to_be_bytes());
        host_tx.write_all(&reply_hdr).await.unwrap();
        host_tx.write_all(&swapped).await.unwrap();
        drop(host_tx);

        let err = gated_reply_proxy(host_rx, kernel_tx, inflight, gate, watch, nudge_rx)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("swapped or tampered"), "{err}");

        // Kernel must have received ZERO bytes of the forged header.
        let mut leaked = Vec::new();
        kernel_rx.read_to_end(&mut leaked).await.unwrap();
        assert!(leaked.is_empty(), "swapped LUKS2 header leaked to kernel!");
    }

    #[tokio::test]
    async fn verify_luks_data_offset_rejects_corrupt_primary_header_fallback_attack() {
        let (mut client, mut host) = duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut req = [0u8; 28];
            host.read_exact(&mut req).await.unwrap();
            let handle = u64::from_be_bytes(req[8..16].try_into().unwrap());
            let mut reply = [0u8; 16];
            reply[0..4].copy_from_slice(&nbd::NBD_SIMPLE_REPLY_MAGIC.to_be_bytes());
            reply[8..16].copy_from_slice(&handle.to_be_bytes());
            host.write_all(&reply).await.unwrap();
            // Non-zero garbage at offset 0 (not LUKS2 magic, not blank).
            let mut corrupt = vec![0u8; LUKS2_BINARY_HEADER_LEN as usize];
            corrupt[0] = 0xde;
            host.write_all(&corrupt).await.unwrap();
        });

        let err = verify_luks_data_offset(&mut client, DATA_OFFSET)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("non-zero non-LUKS2"), "{err}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn verify_luks_data_offset_rejects_secondary_header_hidden_in_primary_padding() {
        // Crafted primary header with hdr_size=32 KiB whose JSON terminates
        // early, hiding a SKUL header at the standard 16 KiB fallback offset
        // inside the primary padding. Boot must reject it even though the
        // bytes are inside the span it is about to pin.
        let mut disk = vec![0u8; 64 * 1024];
        let primary = make_luks2_header(LUKS2_MAGIC, 32768, DATA_OFFSET);
        disk[..32768].copy_from_slice(&primary);
        let hidden = make_luks2_header(LUKS2_SECONDARY_MAGIC, 16384, 32 * 1024 * 1024);
        disk[16384..32768].copy_from_slice(&hidden);

        let (mut client, mut host) = duplex(128 * 1024);
        let server = tokio::spawn(async move {
            loop {
                let mut req = [0u8; 28];
                if host.read_exact(&mut req).await.is_err() {
                    break;
                }
                let handle = u64::from_be_bytes(req[8..16].try_into().unwrap());
                let offset = u64::from_be_bytes(req[16..24].try_into().unwrap()) as usize;
                let len = u32::from_be_bytes(req[24..28].try_into().unwrap()) as usize;
                let mut reply = [0u8; 16];
                reply[0..4].copy_from_slice(&nbd::NBD_SIMPLE_REPLY_MAGIC.to_be_bytes());
                reply[8..16].copy_from_slice(&handle.to_be_bytes());
                host.write_all(&reply).await.unwrap();
                let mut slice = vec![0u8; len];
                if offset < disk.len() {
                    let avail = std::cmp::min(len, disk.len() - offset);
                    slice[..avail].copy_from_slice(&disk[offset..offset + avail]);
                }
                host.write_all(&slice).await.unwrap();
            }
        });

        let err = verify_luks_data_offset(&mut client, DATA_OFFSET)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unexpected LUKS2 header"), "{err}");
        server.abort();
    }

    #[tokio::test]
    async fn verify_luks_data_offset_pins_actual_bytes_on_fresh_volume_with_nonzero_tail() {
        // Fresh volume: 0..4096 is all zero, secondary offsets have no LUKS2
        // magic, but offset 8192 holds non-zero non-LUKS bytes (e.g. a device
        // wiped with `dd bs=4k count=1`). Boot verify must read and pin the
        // actual 32 KiB window so `cryptsetup isLuks` / `luksFormat` succeeds.
        let mut disk = vec![0u8; 64 * 1024];
        disk[8192..8200].copy_from_slice(b"OLDGARBG");
        let disk_server = disk.clone();

        let (mut client, mut host) = duplex(128 * 1024);
        let server = tokio::spawn(async move {
            loop {
                let mut req = [0u8; 28];
                if host.read_exact(&mut req).await.is_err() {
                    break;
                }
                let handle = u64::from_be_bytes(req[8..16].try_into().unwrap());
                let offset = u64::from_be_bytes(req[16..24].try_into().unwrap()) as usize;
                let len = u32::from_be_bytes(req[24..28].try_into().unwrap()) as usize;
                let mut reply = [0u8; 16];
                reply[0..4].copy_from_slice(&nbd::NBD_SIMPLE_REPLY_MAGIC.to_be_bytes());
                reply[8..16].copy_from_slice(&handle.to_be_bytes());
                host.write_all(&reply).await.unwrap();
                let mut slice = vec![0u8; len];
                if offset < disk_server.len() {
                    let avail = std::cmp::min(len, disk_server.len() - offset);
                    slice[..avail].copy_from_slice(&disk_server[offset..offset + avail]);
                }
                host.write_all(&slice).await.unwrap();
            }
        });

        let pin = verify_luks_data_offset(&mut client, DATA_OFFSET)
            .await
            .expect("blank volume with non-zero non-LUKS tail must boot");
        drop(client);
        server.await.unwrap();

        let watch = RegionWatch::new_with_luks([0x44; 32], pin);
        watch.watch_luks_read(1, 0, LUKS2_DEFAULT_PIN_LEN as u32);
        watch
            .verify_luks_read(1, &disk[..LUKS2_DEFAULT_PIN_LEN])
            .expect("boot-read bytes accepted");

        // Subsequent tampering at offset 8192 is still caught.
        let mut tampered = disk[..LUKS2_DEFAULT_PIN_LEN].to_vec();
        tampered[8192] ^= 0xff;
        watch.watch_luks_read(2, 0, LUKS2_DEFAULT_PIN_LEN as u32);
        assert!(watch.verify_luks_read(2, &tampered).is_err());
    }

    #[tokio::test]
    async fn verify_luks_data_offset_rejects_secondary_header_in_fresh_volume_tail() {
        // Host serves all zeroes at offset 0 and sneaks a secondary LUKS2
        // header (`SKUL\xba\xbe`) at offset 16384 in the `[4096, 32768)` read.
        // Because `[0, pin_len)` is read once and scanned in-memory before
        // pinning, this fallback-header attack must be rejected at boot.
        let mut disk = vec![0u8; 64 * 1024];
        let forged_sec = make_luks2_header(LUKS2_SECONDARY_MAGIC, 16384, 32 * 1024 * 1024);
        disk[16384..32768].copy_from_slice(&forged_sec);

        let (mut client, mut host) = duplex(128 * 1024);
        let server = tokio::spawn(async move {
            loop {
                let mut req = [0u8; 28];
                if host.read_exact(&mut req).await.is_err() {
                    break;
                }
                let handle = u64::from_be_bytes(req[8..16].try_into().unwrap());
                let offset = u64::from_be_bytes(req[16..24].try_into().unwrap()) as usize;
                let len = u32::from_be_bytes(req[24..28].try_into().unwrap()) as usize;
                let mut reply = [0u8; 16];
                reply[0..4].copy_from_slice(&nbd::NBD_SIMPLE_REPLY_MAGIC.to_be_bytes());
                reply[8..16].copy_from_slice(&handle.to_be_bytes());
                host.write_all(&reply).await.unwrap();
                let mut slice = vec![0u8; len];
                if offset < disk.len() {
                    let avail = std::cmp::min(len, disk.len() - offset);
                    slice[..avail].copy_from_slice(&disk[offset..offset + avail]);
                }
                host.write_all(&slice).await.unwrap();
            }
        });

        let err = verify_luks_data_offset(&mut client, DATA_OFFSET)
            .await
            .expect_err("secondary LUKS2 header at 16 KiB in fresh tail must be rejected");
        assert!(err.to_string().contains("fallback-header attack"), "{err}");
        drop(client);
        server.await.unwrap();
    }

    #[test]
    fn luks_read_in_flight_across_header_write_accepts_pre_or_post_but_rejects_rollback() {
        let v0_primary = make_luks2_header(LUKS2_MAGIC, 16384, DATA_OFFSET);
        let mut v1_primary = v0_primary.clone();
        v1_primary[500] ^= 0x55; // e.g. keyslot metadata update in luksAddKey

        let watch = RegionWatch::new_with_luks(
            [0x55; 32],
            LuksHeaderPin::new(DATA_OFFSET, v0_primary.clone()),
        );

        // Read #1 is issued BEFORE the enclave writes v1.
        watch.watch_luks_read(1, 0, 16384);
        // Enclave issues header write v1 while read #1 is still in flight.
        watch.apply_luks_write(0, &v1_primary).unwrap();
        // Read #2 is issued AFTER v1.
        watch.watch_luks_read(2, 0, 16384);

        // Read #1 legitimately returns pre-write v0 bytes -> accepted.
        watch
            .verify_luks_read(1, &v0_primary)
            .expect("in-flight read spanning write must accept pre-write bytes");

        // Read #2 returning stale v0 bytes is a rollback -> rejected!
        let err = watch
            .verify_luks_read(2, &v0_primary)
            .expect_err("read issued after v1 must reject stale v0 bytes");
        assert!(err.contains("swapped or tampered"), "{err}");

        // Read #3 issued after v1 returning v1 bytes -> accepted.
        watch.watch_luks_read(3, 0, 16384);
        watch
            .verify_luks_read(3, &v1_primary)
            .expect("post-write bytes accepted");
    }
}
