// SPDX-License-Identifier: Apache-2.0

use super::*;
use execution_proof_contract::azure_snp::MaaSigningKey;
use jsonwebtoken::{encode, EncodingKey, Header};
use openssl::rsa::Rsa;
use rstest::rstest;
use serde_json::{json, Value};

const NOW: i64 = 900;
const ISSUER: &str = "https://sharedeus.eus.attest.azure.net";
const VM: &str = "00ab0000-0000-0000-0000-000000000002";

fn rsa() -> (MaaSigningKey, EncodingKey) {
    let rsa = Rsa::generate(2048).unwrap();
    (
        MaaSigningKey {
            kid: "fixture".into(),
            n: URL_SAFE_NO_PAD.encode(rsa.n().to_vec()),
            e: URL_SAFE_NO_PAD.encode(rsa.e().to_vec()),
        },
        EncodingKey::from_rsa_pem(&rsa.private_key_to_pem().unwrap()).unwrap(),
    )
}

fn fixture() -> (MaaPolicy, VmIdentity, AttestationReport, Value, EncodingKey) {
    let (public_key, signer) = rsa();
    let policy = MaaPolicy {
        issuer: ISSUER.into(),
        policy_hash: URL_SAFE_NO_PAD.encode([3; 32]),
        signing_keys: vec![public_key],
    };
    let vm = VmIdentity {
        resource_id: "/subscriptions/00000000-0000-0000-0000-000000000001/resourcegroups/rg/providers/microsoft.compute/virtualmachines/cvm".into(),
        vm_id: VM.into(),
    };
    let mut report = AttestationReport {
        measurement: [4; 48],
        report_data: [5; 64],
        report_id: [6; 32],
        ..Default::default()
    };
    report.reported_tcb.bootloader = 1;
    report.reported_tcb.snp = 2;
    report.reported_tcb.microcode = 3;
    let claims = json!({
        "iss":ISSUER, "iat":NOW-5, "nbf":NOW-5, "exp":NOW+300, "jti":"fixture-jti",
        "x-ms-ver":"1.0", "x-ms-attestation-type":"azurevm",
        "x-ms-policy-hash":policy.policy_hash, "x-ms-azurevm-vmid":VM,
        "x-ms-isolation-tee":{
            "x-ms-attestation-type":"sevsnpvm", "x-ms-compliance-status":"azure-compliant-cvm",
            "x-ms-runtime":{"vm-configuration":{"vmUniqueId": VM.to_uppercase()}},
            "x-ms-sevsnpvm-launchmeasurement":hex::encode(report.measurement),
            "x-ms-sevsnpvm-reportdata":hex::encode(report.report_data),
            "x-ms-sevsnpvm-reportid":hex::encode(report.report_id),
            "x-ms-sevsnpvm-bootloader-svn":1, "x-ms-sevsnpvm-tee-svn":0,
            "x-ms-sevsnpvm-snpfw-svn":2, "x-ms-sevsnpvm-microcode-svn":3,
            "x-ms-sevsnpvm-is-debuggable":false, "x-ms-sevsnpvm-migration-allowed":false,
            "x-ms-sevsnpvm-vmpl":0
        }
    });
    (policy, vm, report, claims, signer)
}

fn signed(claims: &Value, signing_key: &EncodingKey, kid: &str) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.into());
    // A candidate header is never a key source.
    header.jku = Some("https://different.attest.azure.net/certs".into());
    encode(&header, claims, signing_key).unwrap()
}

#[test]
fn accepts_pinned_guest_token_at_recorded_appraisal_time() {
    let (policy, vm, report, claims, signer) = fixture();
    verify_guest_token(
        &policy,
        &signed(&claims, &signer, "fixture"),
        &vm,
        &report,
        NOW,
    )
    .unwrap();
}

#[rstest]
#[case("/iss", json!("https://other.attest.azure.net"), "MAA issuer differs")]
#[case("/x-ms-policy-hash", json!(URL_SAFE_NO_PAD.encode([9; 32])), "MAA policy hash differs")]
#[case("/iat", json!(NOW-121), "MAA token outside appraisal freshness window")]
#[case("/nbf", json!(NOW+1), "MAA token outside appraisal freshness window")]
#[case("/exp", json!(NOW), "MAA token outside appraisal freshness window")]
#[case("/x-ms-attestation-type", json!("sevsnpvm"), "MAA token is not compliant AzureGuest")]
#[case("/x-ms-isolation-tee/x-ms-compliance-status", json!("other"), "MAA token is not compliant AzureGuest")]
#[case("/x-ms-azurevm-vmid", json!("00ab0000-0000-0000-0000-000000000003"), "MAA VM differs")]
#[case("/x-ms-isolation-tee/x-ms-runtime/vm-configuration/vmUniqueId", json!("00ab0000-0000-0000-0000-000000000003"), "MAA VM differs")]
#[case("/x-ms-isolation-tee/x-ms-sevsnpvm-reportdata", json!(hex::encode([7;64])), "MAA token differs from SNP report identity or challenge")]
#[case("/x-ms-isolation-tee/x-ms-sevsnpvm-reportid", json!(hex::encode([7;32])), "MAA token differs from SNP report identity or challenge")]
#[case("/x-ms-isolation-tee/x-ms-sevsnpvm-launchmeasurement", json!(hex::encode([7;48])), "MAA token differs from SNP report identity or challenge")]
#[case("/x-ms-isolation-tee/x-ms-sevsnpvm-snpfw-svn", json!(3), "MAA TCB or SNP policy differs")]
#[case("/x-ms-isolation-tee/x-ms-sevsnpvm-is-debuggable", json!(true), "MAA TCB or SNP policy differs")]
fn rejects_signed_substitutions(#[case] field: &str, #[case] value: Value, #[case] reason: &str) {
    let (policy, vm, report, mut claims, signer) = fixture();
    *claims.pointer_mut(field).unwrap() = value;
    let error = verify_guest_token(
        &policy,
        &signed(&claims, &signer, "fixture"),
        &vm,
        &report,
        NOW,
    )
    .unwrap_err();
    assert!(error.to_string().starts_with(reason), "{error:#}");
}

#[test]
fn rejects_unpinned_kid_and_foreign_signature_under_pinned_kid() {
    let (policy, vm, report, claims, signer) = fixture();
    let (_, foreign) = rsa();
    for (token, reason) in [
        (
            signed(&claims, &signer, "foreign"),
            "MAA signing key is not pinned",
        ),
        (
            signed(&claims, &foreign, "fixture"),
            "MAA token signature or claims",
        ),
    ] {
        assert_eq!(
            verify_guest_token(&policy, &token, &vm, &report, NOW)
                .unwrap_err()
                .to_string(),
            reason,
        );
    }
}
