//! Pre-D-163 `CHAIN_MANIFEST` history (seam-runtime#1921, 0.118.0). Runtime 0.115-0.116 sealed manifests
//! under `seam.audit.chain-manifest.v1` (fields 1-8, no `tenant_len`/`tenant_head`); 0.117.0 (D-163) signs
//! the tenant head each manifest follows. The format check stays: a v1 manifest recomputes under the v1
//! preimage. The walk over a stream of them is gone with the old chain signing (seam-runtime#2817): a
//! `CHAIN_MANIFEST` event is refused (`tests/removed_outbox_tags.rs`).
//!
//! `conformance/chain/chain_manifest_v1_event.json` is copied byte for byte from seam-runtime
//! `crates/seam-verify/tests/fixtures/chain_manifest_v1_event.json` @ `253f4995`: the 0.115.0 vector's
//! manifest, signed under the v1 domain, as a 0.117+ export renders it (`tenant_len` 0, `tenant_head` "").

use seam_verify::manifest::{
    entry_digest, is_v1, signed_preimage, verify_signature, CHAIN_MANIFEST_DOMAIN,
};
use seam_verify::wire::Event;
use sha2::{Digest, Sha256};

fn fixture() -> Event {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../conformance/chain/chain_manifest_v1_event.json");
    let raw = std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("{}: {e} — this test refuses to skip", p.display()));
    Event::parse(raw.trim()).unwrap()
}

/// The runtime's real v1 manifest: its entry digest and signature recompute under the v1 preimage, and
/// under the v2 preimage they do not (why seam-verify 0.7.0 refused it as ENTRY REWRITE).
#[test]
fn a_real_v1_manifest_recomputes_as_it_was_sealed() {
    let e = fixture();
    let m = e.manifest.as_ref().unwrap();
    assert!(is_v1(m));
    assert!(signed_preimage(m).starts_with(&{
        let d = b"seam.audit.chain-manifest.v1";
        let mut v = (d.len() as u32).to_le_bytes().to_vec();
        v.extend_from_slice(d);
        v
    }));
    assert_eq!(entry_digest(m).as_slice(), e.digest.as_deref().unwrap());
    verify_signature(&m.issuer_aid, m).unwrap();

    // Forced through the v2 framing (domain v2, `P(le64 0) ‖ P("")` appended) — what seam-verify 0.7.0
    // did to every manifest — the entry digest no longer matches the one the chain links.
    let pre = signed_preimage(m);
    let body = &pre[4 + b"seam.audit.chain-manifest.v1".len()..];
    let mut v2 = (CHAIN_MANIFEST_DOMAIN.len() as u32).to_le_bytes().to_vec();
    v2.extend_from_slice(CHAIN_MANIFEST_DOMAIN);
    v2.extend_from_slice(body);
    v2.extend_from_slice(&8u32.to_le_bytes());
    v2.extend_from_slice(&0u64.to_le_bytes());
    v2.extend_from_slice(&0u32.to_le_bytes());
    let mut h = Sha256::new();
    for part in [
        b"seam.audit.chain-manifest-entry.v1".as_slice(),
        v2.as_slice(),
        m.signature.as_slice(),
    ] {
        h.update((part.len() as u32).to_le_bytes());
        h.update(part);
    }
    assert_ne!(h.finalize().as_slice(), e.digest.as_deref().unwrap());
}
