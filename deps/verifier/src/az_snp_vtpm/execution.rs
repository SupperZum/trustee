// SPDX-License-Identifier: Apache-2.0
//! Offline appraisal for an independently qualified Azure SNP execution profile.

use super::{
    get_processor_generation, verify_snp_report, verify_tpm_nonce, verify_tpm_pcrs,
    verify_tpm_signature, AttestationReport, HclReport, TpmQuote, Vcek, CERT_CHAINS, HW_ID_OID,
};
use crate::{
    cert_chain::{verify_amd_crl, verify_chain},
    snp::{get_oid_octets, ProcessorGeneration},
};
use anyhow::{ensure, Context, Result};
use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use base64::Engine;
use eventlog::{
    ccel::tcg_enum::{TcgAlgorithm, TcgEventType},
    CcEventLog,
};
use execution_proof_contract::azure_snp::{
    HardwarePolicy as Policy, VmIdentity, MAX_BOOT_LOG_BYTES, MAX_EVIDENCE_JSON_BYTES,
};
use openssl::x509::X509;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tss_esapi::{
    interface_types::algorithm::HashingAlgorithm,
    structures::{Attest, AttestInfo},
    traits::{Marshall, UnMarshall},
};
use x509_parser::prelude::{FromDer, X509Certificate};

mod maa;

pub use crate::cert_chain::AppraisalUnavailable as Unavailable;

const BOOT_PCRS: [usize; 7] = [0, 4, 7, 9, 11, 12, 13];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    version: u32,
    tpm_quote: TpmQuote,
    hcl_report: String,
    vcek: String,
    cc_eventlog: Option<String>,
    firmware_event_log: String,
    #[serde(default)]
    maa_guest_jwt: Option<String>,
}

#[derive(Deserialize)]
struct RuntimeData {
    #[serde(rename = "vm-configuration")]
    configuration: VmConfiguration,
    #[serde(rename = "user-data")]
    user_data: String,
}

#[derive(Deserialize)]
struct VmConfiguration {
    #[serde(rename = "vmUniqueId")]
    vm_unique_id: String,
}

fn verify_selection(quote: &TpmQuote) -> Result<()> {
    let attestation = Attest::unmarshall(&quote.message)?;
    ensure!(
        attestation.marshall()? == quote.message,
        "TPM quote encoding"
    );
    let AttestInfo::Quote { info } = attestation.attested() else {
        anyhow::bail!("TPM attestation is not a quote");
    };
    let [selection] = info.pcr_selection().get_selections() else {
        anyhow::bail!("expected one TPM PCR bank");
    };
    ensure!(
        selection.hashing_algorithm() == HashingAlgorithm::Sha256
            && selection.selected().len() == 24
            && quote.pcrs.len() == 24
            && quote.pcrs.iter().all(|pcr| pcr.len() == 32),
        "TPM quote must cover all SHA-256 PCRs"
    );
    Ok(())
}

fn verify_runtime_data(hcl: &HclReport, vm: &VmIdentity, report_data: &[u8; 48]) -> Result<()> {
    let runtime: RuntimeData =
        serde_json::from_slice(hcl.var_data()).context("HCL runtime data")?;
    ensure!(
        vm.matches_hcl_id(&runtime.configuration.vm_unique_id),
        "HCL VM ID differs from ARM vmId"
    );
    let data = hex::decode(runtime.user_data).context("HCL user-data encoding")?;
    ensure!(
        data.get(..report_data.len()) == Some(report_data.as_slice())
            && (data.len() == report_data.len()
                || (data.len() == 64 && data[report_data.len()..].iter().all(|&b| b == 0))),
        "HCL user-data differs from bootstrap"
    );
    Ok(())
}

fn verify_boot(policy: &Policy, boot: String, quote: &TpmQuote) -> Result<()> {
    let boot = STANDARD
        .decode(boot)
        .context("firmware event log encoding")?;
    ensure!(
        (1..=MAX_BOOT_LOG_BYTES).contains(&boot.len()),
        "firmware event log size"
    );
    if policy.firmware_event_log_sha256.is_empty() {
        ensure!(policy.secure_boot_db_signer_sha256.is_some(), Unavailable);
    } else {
        let expected_log = hex::decode(&policy.firmware_event_log_sha256).context(Unavailable)?;
        ensure!(expected_log.len() == 32, Unavailable);
        ensure!(
            Sha256::digest(&boot).as_slice() == expected_log,
            "firmware event log differs from qualified boot"
        );
    }
    // Both policy modes replay the quoted bank against independently pinned PCRs.
    let log = CcEventLog::parse_with_sha256_event_checks(boot).context("firmware event log")?;
    let mut secure_boot = log.log.iter().filter(|event| {
        event.index == 7
            && event.event_type == TcgEventType::EvEfiVariableDriverConfig
            && event.details.unicode_name.as_deref() == Some("SecureBoot")
            && event.details.variable_name.as_deref()
                == Some("61dfe48b-ca93-d211-aa0d-00e098032b8c")
    });
    let enabled = secure_boot
        .next()
        .context("missing measured Secure Boot state")?;
    ensure!(
        secure_boot.next().is_none()
            && enabled.details.variable_data.as_deref() == Some("AQ==")
            && enabled.digest_matches_event,
        "Secure Boot disabled or inconsistent"
    );
    let uki = hex::decode(&policy.uki_pe_sha256).context(Unavailable)?;
    ensure!(
        uki.len() == 32 && uki.iter().any(|&byte| byte != 0),
        Unavailable
    );
    let mut images = log.log.iter().filter(|event| {
        event.index == 4 && event.event_type == TcgEventType::EvEfiBootServicesApplication
    });
    let image = images.next().context("missing measured boot application")?;
    ensure!(
        images.next().is_none()
            && image
                .digests
                .iter()
                .any(|digest| { digest.alg == TcgAlgorithm::Sha256 && digest.digest == uki }),
        "boot application differs from qualified UKI"
    );
    for (index, expected) in BOOT_PCRS.into_iter().zip(&policy.boot_pcrs_hex) {
        let expected = hex::decode(expected).context(Unavailable)?;
        ensure!(expected.len() == 32, Unavailable);
        let mut value = [0u8; 32];
        let mut pcr0_initialized = false;
        for event in log.log.iter().filter(|e| e.index as usize == index) {
            if event.event_type == TcgEventType::EvNoAction {
                if index == 0 {
                    let data = STANDARD.decode(&event.event)?;
                    if let Some(locality) = data.strip_prefix(b"StartupLocality\0") {
                        ensure!(
                            !pcr0_initialized && matches!(locality, [0] | [3]),
                            "TPM startup locality"
                        );
                        value[31] = locality[0];
                        pcr0_initialized = true;
                    }
                }
                continue;
            }
            let mut bank_digests = event
                .digests
                .iter()
                .filter(|d| d.alg == TcgAlgorithm::Sha256);
            let digest = bank_digests
                .next()
                .context("boot event without SHA-256 digest")?;
            ensure!(
                bank_digests.next().is_none() && digest.digest.len() == 32,
                "boot event SHA-256 digest"
            );
            value = Sha256::new()
                .chain_update(value)
                .chain_update(&digest.digest)
                .finalize()
                .into();
            pcr0_initialized = true;
        }
        ensure!(
            value.as_slice() == expected && value.as_slice() == quote.pcrs[index],
            "boot PCR {index} mismatch"
        );
    }
    if let Some(signer_sha256) = &policy.secure_boot_db_signer_sha256 {
        verify_boot_authority(&log, signer_sha256)?;
    }
    Ok(())
}

fn verify_boot_authority(log: &CcEventLog, signer_sha256: &str) -> Result<()> {
    let expected = hex::decode(signer_sha256).context(Unavailable)?;
    ensure!(expected.len() == 32, Unavailable);
    let mut authorities = log.log.iter().filter(|event| {
        event.index == 7 && event.event_type == TcgEventType::EvEfiVariableAuthority
    });
    let authority = authorities
        .next()
        .context("missing measured UKI authority")?;
    ensure!(
        authorities.next().is_none()
            && authority.digest_matches_event
            && authority.details.unicode_name.as_deref() == Some("db")
            && authority.details.variable_name.as_deref()
                == Some("cbb219d7-3a3d-9645-a3bc-dad00e67656f"),
        "unexpected measured UKI authority"
    );
    let signature = STANDARD.decode(
        authority
            .details
            .variable_data
            .as_deref()
            .context("missing measured UKI authority data")?,
    )?;
    // EFI_SIGNATURE_DATA begins with a 16-byte signature-owner GUID.
    let certificate = signature.get(16..).context("measured UKI signer data")?;
    ensure!(
        Sha256::digest(certificate).as_slice() == expected,
        "measured UKI signer differs from the qualified Secure Boot db certificate"
    );
    Ok(())
}

/// Checks the evidence against trusted ARM readback, policy, AMD CRL, appraisal
/// time and a nonce derived from the authenticated recorder bootstrap.
pub fn verify(
    policy: &Policy,
    evidence_json: &str,
    expected_data: &[u8; 48],
    amd_crl_der: &[u8],
    appraisal_time: i64,
) -> Result<[u8; 32]> {
    policy.vm.validate().context(Unavailable)?;
    let cpu: ProcessorGeneration = policy.cpu.parse().context(Unavailable)?;
    let maa = policy.maa.as_ref().context(Unavailable)?;
    let measurement: Option<[u8; 48]> = if policy.launch_measurement_hex.is_empty() {
        None
    } else {
        let bytes = hex::decode(&policy.launch_measurement_hex).context(Unavailable)?;
        Some(bytes.try_into().ok().context(Unavailable)?)
    };
    ensure!(
        appraisal_time > 0 && policy.minimum_tcb[2] > 0 && measurement != Some([0; 48]),
        Unavailable
    );
    ensure!(
        (1..=MAX_EVIDENCE_JSON_BYTES).contains(&evidence_json.len()),
        "Azure evidence size"
    );
    let evidence: Evidence =
        serde_json::from_str(evidence_json).context("Azure execution evidence")?;
    ensure!(
        evidence.version == 2 && evidence.cc_eventlog.is_none(),
        "expected Azure firmware evidence v2"
    );
    let hcl_bytes = URL_SAFE.decode(evidence.hcl_report)?;
    ensure!((1..=8192).contains(&hcl_bytes.len()), "HCL report size");
    let hcl = HclReport::new(hcl_bytes)?;
    let report: AttestationReport = (&hcl).try_into()?;
    ensure!(
        get_processor_generation(&report)? == cpu
            && measurement.is_none_or(|expected| report.measurement == expected)
            && u64::from(report.policy) == policy.launch_policy
            && !report.policy.debug_allowed()
            && !report.policy.migrate_ma_allowed()
            && report.sig_algo == 1
            && report.key_info.signing_key() == 0,
        "SNP CPU, measurement or launch policy"
    );
    ensure!(
        [
            report.current_tcb,
            report.reported_tcb,
            report.committed_tcb,
            report.launch_tcb
        ]
        .into_iter()
        .all(|tcb| [tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode]
            .into_iter()
            .zip(policy.minimum_tcb)
            .all(|(value, floor)| value >= floor)),
        "SNP TCB below policy"
    );
    let vendor = CERT_CHAINS.get(&cpu).context(Unavailable)?;
    let ark = X509::from(&vendor.ark);
    let ask = X509::from(&vendor.ask);
    verify_amd_crl(amd_crl_der, appraisal_time, &ark, &ask).context(Unavailable)?;
    let vcek_der = URL_SAFE.decode(evidence.vcek)?;
    let vcek = X509::from_der(&vcek_der)?;
    verify_chain(&vcek, ask, ark, appraisal_time).context("AMD VCEK certificate chain")?;
    let (trailing, parsed) = X509Certificate::from_der(&vcek_der)?;
    ensure!(
        trailing.is_empty()
            && report.chip_id != [0; 64]
            && get_oid_octets::<64>(&parsed.tbs_certificate, HW_ID_OID)? == report.chip_id,
        "VCEK chip ID mismatch"
    );
    verify_snp_report(&report, &Vcek(vcek))?;
    // The unsigned HCL header cannot negotiate a different hash function.
    // The Azure SNP profile requires the signed prefix to be SHA-256.
    ensure!(
        Sha256::digest(hcl.var_data()).as_slice() == &report.report_data[..32],
        "HCL runtime data digest mismatch"
    );
    verify_runtime_data(&hcl, &policy.vm, expected_data)?;
    verify_tpm_signature(&evidence.tpm_quote, &hcl)?;
    verify_selection(&evidence.tpm_quote)?;
    verify_tpm_nonce(&evidence.tpm_quote, expected_data)?;
    verify_tpm_pcrs(&evidence.tpm_quote)?;
    verify_boot(policy, evidence.firmware_event_log, &evidence.tpm_quote)?;
    ensure!(report.report_id != [0; 32], "missing SNP report ID");
    maa::verify_guest_token(
        maa,
        evidence
            .maa_guest_jwt
            .as_deref()
            .context("missing MAA AzureGuest token")?,
        &policy.vm,
        &report,
        appraisal_time,
    )?;
    Ok(report.report_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extend(value: &[u8], event: &[u8]) -> Vec<u8> {
        Sha256::new()
            .chain_update(value)
            .chain_update(event)
            .finalize()
            .to_vec()
    }

    fn append_event(log: &mut Vec<u8>, pcr: u32, kind: u32, digest: &[u8], data: &[u8]) {
        for field in [pcr, kind, 1] {
            log.extend(field.to_le_bytes());
        }
        log.extend(0x000bu16.to_le_bytes());
        log.extend(digest);
        log.extend((data.len() as u32).to_le_bytes());
        log.extend(data);
    }

    #[test]
    fn measured_boot_matches_qualified_log_uki_and_signed_registers() {
        let mut header = b"Spec ID Event03\0".to_vec();
        header.extend([0; 8]);
        header.extend(1u32.to_le_bytes());
        header.extend([0x0b, 0, 32, 0, 0]);
        let mut log = Vec::new();
        log.extend(0u32.to_le_bytes());
        log.extend(3u32.to_le_bytes());
        log.extend([0; 20]);
        log.extend((header.len() as u32).to_le_bytes());
        log.extend(header);

        let uki = [0x42; 32];
        append_event(&mut log, 4, 0x80000003, &uki, &[0; 32]);
        let mut secure_boot = hex::decode("61dfe48bca93d211aa0d00e098032b8c").unwrap();
        secure_boot.extend(10u64.to_le_bytes());
        secure_boot.extend(1u64.to_le_bytes());
        secure_boot.extend("SecureBoot".encode_utf16().flat_map(u16::to_le_bytes));
        secure_boot.push(1);
        let secure_boot_hash = Sha256::digest(&secure_boot);
        append_event(&mut log, 7, 0x80000001, &secure_boot_hash, &secure_boot);
        let mut quote = TpmQuote {
            message: vec![],
            signature: vec![],
            pcrs: vec![vec![0; 32]; 24],
        };
        quote.pcrs[4] = extend(&[0; 32], &uki);
        quote.pcrs[7] = extend(&[0; 32], &secure_boot_hash);
        let policy = Policy {
            vm: VmIdentity {
                resource_id: String::new(),
                vm_id: String::new(),
            },
            cpu: "Milan".into(),
            launch_measurement_hex: String::new(),
            launch_policy: 0,
            minimum_tcb: [0; 4],
            firmware_event_log_sha256: hex::encode(Sha256::digest(&log)),
            uki_pe_sha256: hex::encode(uki),
            boot_pcrs_hex: BOOT_PCRS.map(|index| hex::encode(&quote.pcrs[index])),
            secure_boot_db_signer_sha256: None,
            maa: None,
        };
        verify_boot(&policy, STANDARD.encode(&log), &quote).unwrap();

        let mut independent = policy.clone();
        independent.firmware_event_log_sha256.clear();
        assert!(verify_boot(&independent, STANDARD.encode(&log), &quote).is_err());
        let cert = [0x5b; 96];
        let mut authority = hex::decode("cbb219d73a3d9645a3bcdad00e67656f").unwrap();
        authority.extend(2u64.to_le_bytes());
        authority.extend(((16 + cert.len()) as u64).to_le_bytes());
        authority.extend("db".encode_utf16().flat_map(u16::to_le_bytes));
        authority.extend([0; 16]);
        authority.extend(cert);
        let authority_hash = Sha256::digest(&authority);
        let mut independent_log = log.clone();
        let mut independent_quote = quote.clone();
        append_event(
            &mut independent_log,
            7,
            0x800000e0,
            &authority_hash,
            &authority,
        );
        independent_quote.pcrs[7] = extend(&quote.pcrs[7], &authority_hash);
        independent.boot_pcrs_hex[2] = hex::encode(&independent_quote.pcrs[7]);
        independent.secure_boot_db_signer_sha256 = Some(hex::encode(Sha256::digest(cert)));
        verify_boot(
            &independent,
            STANDARD.encode(&independent_log),
            &independent_quote,
        )
        .unwrap();
        independent.secure_boot_db_signer_sha256 = Some(hex::encode(Sha256::digest([0x5c; 96])));
        assert!(verify_boot(
            &independent,
            STANDARD.encode(&independent_log),
            &independent_quote
        )
        .is_err());

        let original_quote = quote.clone();
        quote.pcrs[7][0] ^= 1;
        assert!(verify_boot(&policy, STANDARD.encode(&log), &quote).is_err());
        let offset = log
            .windows(uki.len())
            .position(|window| window == uki)
            .unwrap();
        log[offset] ^= 1;
        quote = original_quote;
        quote.pcrs[4] = extend(&[0; 32], &log[offset..offset + uki.len()]);
        assert!(verify_boot(&policy, STANDARD.encode(&log), &quote).is_err());
    }

    #[test]
    fn fixture_quote_covers_the_full_sha256_bank() {
        let mut quote: TpmQuote = serde_json::from_str(include_str!(
            "../../test_data/az-snp-vtpm/tpm-quote-v1.json"
        ))
        .unwrap();
        verify_selection(&quote).unwrap();
        quote.pcrs.pop();
        assert!(verify_selection(&quote).is_err());
    }
}
