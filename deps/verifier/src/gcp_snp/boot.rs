// SPDX-License-Identifier: Apache-2.0
use anyhow::{bail, ensure, Context, Result};
use execution_proof_contract::gcp_snp::wire::QualifiedBoot;
use sha2::{Digest, Sha256};

const PCRS: [u32; 6] = [0, 4, 7, 9, 12, 13];
const EV_NO_ACTION: u32 = 3;
const SHA256: u16 = 0x000b;

fn le16(input: &mut &[u8]) -> Result<u16> {
    let (bytes, rest) = input.split_first_chunk().context("TCG u16")?;
    *input = rest;
    Ok(u16::from_le_bytes(*bytes))
}

fn le32(input: &mut &[u8]) -> Result<u32> {
    let (bytes, rest) = input.split_first_chunk().context("TCG u32")?;
    *input = rest;
    Ok(u32::from_le_bytes(*bytes))
}

fn event_data<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = le32(input)? as usize;
    input.split_off(..len).context("truncated TCG event")
}

fn banks(input: &mut &[u8]) -> Result<Vec<(u16, usize)>> {
    ensure!(
        le32(input)? == 0
            && le32(input)? == EV_NO_ACTION
            && input.split_off(..20) == Some(&[0; 20]),
        "TCG legacy header"
    );
    let mut header = event_data(input)?;
    ensure!(
        header.split_off(..16) == Some(b"Spec ID Event03\0"),
        "TCG spec ID"
    );
    header.split_off(..8).context("TCG spec version")?;
    let count = le32(&mut header)?;
    ensure!((1..=4).contains(&count), "TCG bank count");
    let mut banks = Vec::new();
    for _ in 0..count {
        let alg = le16(&mut header)?;
        let size = usize::from(le16(&mut header)?);
        ensure!(
            matches!((alg, size), (4, 20) | (11, 32) | (12, 48) | (13, 64))
                && !banks.contains(&(alg, size)),
            "TCG algorithm table"
        );
        banks.push((alg, size));
    }
    let vendor_len = *header.split_off_first().context("TCG vendor length")?;
    ensure!(
        header.len() == usize::from(vendor_len) && banks.contains(&(SHA256, 32)),
        "TCG SHA256 header"
    );
    Ok(banks)
}

fn secure_boot_enabled(data: &[u8]) -> Result<Option<bool>> {
    // EFI_GLOBAL_VARIABLE, name length, data length, UTF-16LE name, value.
    const GLOBAL: [u8; 16] = [
        0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0, 0xe0, 0x98, 3, 0x2b, 0x8c,
    ];
    const NAME: &[u8] = b"S\0e\0c\0u\0r\0e\0B\0o\0o\0t\0";
    if data.get(..16) != Some(&GLOBAL) || data.get(32..52) != Some(NAME) {
        return Ok(None);
    }
    ensure!(
        data.len() == 53
            && data[16..24] == 10u64.to_le_bytes()
            && data[24..32] == 1u64.to_le_bytes(),
        "SecureBoot variable layout"
    );
    Ok(Some(data[52] == 1))
}

// Replay the measured digests. The caller compares the result both with a
// separately qualified boot profile and with the digest inside the signed quote.
pub(super) fn replay(mut input: &[u8], profile: &QualifiedBoot) -> Result<[u8; 32]> {
    ensure!(input.len() <= 1024 * 1024, "TCG log exceeds limit");
    let banks = banks(&mut input)?;
    let mut pcrs = [[0u8; 32]; 6];
    let mut pcr0_started = false;
    let mut snp_mode = false;
    let mut secure_boot = false;
    let mut loaded_uki = false;
    let mut boot_inputs = [profile.cmdline_sha256, profile.initrd_sha256].into_iter();
    while !input.is_empty() {
        let pcr = le32(&mut input)?;
        let kind = le32(&mut input)?;
        let count = le32(&mut input)? as usize;
        ensure!(
            pcr < 24 && (1..=banks.len()).contains(&count),
            "TCG PCR or digest count"
        );
        let mut seen = 0u8;
        let mut sha256 = None;
        for _ in 0..count {
            let alg = le16(&mut input)?;
            let index = banks
                .iter()
                .position(|&(a, _)| a == alg)
                .context("unknown TCG algorithm")?;
            ensure!(seen & (1 << index) == 0, "duplicate TCG digest");
            seen |= 1 << index;
            let digest = input
                .split_off(..banks[index].1)
                .context("truncated TCG digest")?;
            if alg == SHA256 {
                sha256 = Some(digest);
            }
        }
        let data = event_data(&mut input)?;
        let Some(index) = PCRS.iter().position(|&n| n == pcr) else {
            continue;
        };
        if kind == EV_NO_ACTION {
            if pcr == 0 && data.starts_with(b"StartupLocality\0") {
                ensure!(
                    !pcr0_started && data.len() == 17 && matches!(data[16], 0 | 3),
                    "TPM startup locality"
                );
                pcrs[0][31] = data[16];
                pcr0_started = true;
            }
            continue;
        }
        let digest = sha256.context("selected PCR has no SHA256 digest")?;
        if pcr == 0 {
            pcr0_started = true;
            if kind == 0x11 {
                ensure!(
                    !snp_mode
                        && data.starts_with(b"GCE NonHostInfo\0\x04")
                        && Sha256::digest(data).as_slice() == digest,
                    "GCE SNP technology event"
                );
                snp_mode = true;
            }
        }
        if pcr == 7 && kind == 0x80000001 {
            ensure!(
                Sha256::digest(data).as_slice() == digest,
                "UEFI variable event digest"
            );
            if let Some(enabled) = secure_boot_enabled(data)? {
                ensure!(!secure_boot && enabled, "Secure Boot disabled or repeated");
                secure_boot = true;
            }
        }
        if pcr == 4 && kind == 0x80000003 {
            ensure!(
                !loaded_uki && digest == profile.uki_pe_sha256,
                "unexpected EFI boot application"
            );
            loaded_uki = true;
        }
        if pcr == 9 {
            ensure!(
                kind == 6
                    && boot_inputs
                        .next()
                        .as_ref()
                        .is_some_and(|expected| expected == digest),
                "unexpected boot command line or initrd"
            );
        }
        pcrs[index] = Sha256::new()
            .chain_update(pcrs[index])
            .chain_update(digest)
            .finalize()
            .into();
    }
    if !snp_mode {
        bail!("missing GCE SNP technology event");
    }
    ensure!(
        secure_boot && loaded_uki && boot_inputs.len() == 0 && pcrs[4..] == [[0u8; 32]; 2],
        "incomplete qualified boot"
    );
    let mut hash = Sha256::new();
    for pcr in pcrs {
        hash.update(pcr);
    }
    let digest: [u8; 32] = hash.finalize().into();
    ensure!(digest == profile.pcr_digest, "boot PCR policy mismatch");
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &[u8] = include_bytes!("../../test_data/gcp-snp/boot-log.bin");
    fn policy() -> QualifiedBoot {
        serde_json::from_str(include_str!("../../test_data/gcp-snp/boot-policy.json")).unwrap()
    }

    #[test]
    fn replays_qualified_boot_and_requires_every_reference() {
        let profile = policy();
        assert_eq!(replay(LOG, &profile).unwrap(), profile.pcr_digest);
        for end in 0..LOG.len() {
            assert!(replay(&LOG[..end], &profile).is_err());
        }
        for field in 0..4 {
            let mut changed = policy();
            let digest = match field {
                0 => &mut changed.pcr_digest,
                1 => &mut changed.uki_pe_sha256,
                2 => &mut changed.cmdline_sha256,
                _ => &mut changed.initrd_sha256,
            };
            digest[0] ^= 1;
            assert!(replay(LOG, &changed).is_err());
        }
    }
}
