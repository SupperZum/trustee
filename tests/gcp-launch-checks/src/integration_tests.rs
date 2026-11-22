use super::*;
#[allow(dead_code)]
mod fixture {
    use super::*;
    use execution_proof_contract::{
        gcp_policy_receipt::POLICY_AGGREGATE_PROFILE,
        gcp_session::{operation_signing_bytes, recorder_session_signing_bytes, SessionOperation},
        policy_receipt::ResourcePolicyRequest,
        verify_launch_grant, GrantExpectations, LaunchBinding, LaunchGrant, Signed, ValidityWindow,
        VerifiedLaunchGrant, GRANT_PURPOSE, VERSION,
    };
    use kbs_types::TeePubKey;
    use key_value_storage::{
        memory::MemoryKeyValueStorage, KeyValueStorage, KvStorageProvider, StorageBackendConfig,
        StorageProvider,
    };
    use policy_engine::{rego::Regorus, PolicyEngine};
    use ring::{
        digest,
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use std::sync::{Arc, Mutex};

    pub fn binding() -> execution_proof_contract::gcp_boot_binding::GcpBootBindingV1 {
        execution_proof_contract::gcp_boot_binding::GcpBootBindingV1::new(
            [1; 48], [2; 48], [3; 48], [4; 48],
        )
        .unwrap()
    }
    pub fn boot_policy() -> execution_proof_verifier::gcp_boot_evidence::GcpBootEvidencePolicy {
        use execution_proof_verifier::gcp_boot_evidence::*;
        GcpBootEvidencePolicy{expected_pe_sha384:"c4240c5a835ca1c7b6b9c3dd762477870ba5b7a295ec0f551eb45d442be8926b3d887ea59fa348ff5e8832aaf595c8b4".into(),expected_firmware_mrtd:"f21e6b48743fe14c2d090078ca1197f09ae4c99438677f2c79901ef80e2aeefe2f9a7eb6e3eb3b5047c4f1511731e5d3".into(),expected_instance:GcpInstanceIdentity{instance_id:1159420029374854386,numerical_project_id:876967775446,zone:"us-central1-a".into()},quote_padding:QuotePaddingPolicy::GcpTsmZeroPadded8000}
    }
    pub fn module_policy() -> execution_proof_verifier::gcp_tdx_policy::GcpTdxModulePolicyV1 {
        use execution_proof_verifier::gcp_tdx_policy::*;
        GcpTdxModulePolicyV1 {
            version: GCP_TDX_POLICY_VERSION,
            purpose: GCP_TDX_POLICY_PURPOSE.into(),
            expected_mr_seam: INTEL_TDX_MODULE_1_5_34_MR_SEAM.into(),
            allowed_td_attributes: GCP_TDX_ALLOWED_ATTRIBUTES,
        }
    }
    pub const AS_POLICY:&str="package policy\nimport rego.v1\nlaunch_accepted if { input.profile == \"onb17.gcp-launch-quote.v2\"; input.runtime_data.nonce != \"\" }\ntrust_claims := {}\nextensions := []\n";
    pub const RESOURCE_POLICY:&str="package policy\nimport rego.v1\ndefault allow := false\nallow if { input.profile == \"onb17.gcp-verified-launch-resource-input.v2\"; input.verified_launch.binding.tenant == \"tenant-1\"; data.method == \"GET\"; data.plugin == \"resource\"; data[\"resource-path\"] == [\"tenant-1\",\"image-key\",\"v1\"]; data[\"workflow-id\"] == \"image-decrypt-policy\" }\n";
    pub fn hash(bytes: &[u8]) -> String {
        hex::encode(digest::digest(&digest::SHA384, bytes))
    }
    pub fn key() -> Ed25519KeyPair {
        let encoded = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(encoded.as_ref()).unwrap()
    }
    #[derive(Default)]
    pub struct CountingPolicyStore {
        inner: MemoryKeyValueStorage,
        pub reads: std::sync::atomic::AtomicUsize,
        pub reading: tokio::sync::Notify,
        pub resume: tokio::sync::Notify,
    }
    #[async_trait::async_trait]
    impl KeyValueStorage for CountingPolicyStore {
        async fn get(&self, key: &str) -> key_value_storage::Result<Option<Vec<u8>>> {
            if self
                .reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                == 0
            {
                self.reading.notify_one();
                self.resume.notified().await;
            }
            self.inner.get(key).await
        }
        async fn set(
            &self,
            key: &str,
            value: &[u8],
            params: key_value_storage::SetParameters,
        ) -> key_value_storage::Result<key_value_storage::SetResult> {
            self.inner.set(key, value, params).await
        }
        async fn delete(&self, key: &str) -> key_value_storage::Result<Option<Vec<u8>>> {
            self.inner.delete(key).await
        }
        async fn list(&self) -> key_value_storage::Result<Vec<String>> {
            self.inner.list().await
        }
    }
    pub struct ManualClock(
        pub Mutex<Result<std::time::Duration, gcp_launch_session::SessionError>>,
    );
    impl ManualClock {
        pub fn set(&self, value: Result<u64, gcp_launch_session::SessionError>) {
            *self.0.lock().unwrap() = value.map(std::time::Duration::from_secs);
        }
    }
    impl gcp_launch_session::SessionClock for ManualClock {
        fn now_unix_seconds(&self) -> Result<u64, gcp_launch_session::SessionError> {
            self.now_since_epoch().map(|time| time.as_secs())
        }
        fn now_since_epoch(&self) -> Result<std::time::Duration, gcp_launch_session::SessionError> {
            *self.0.lock().unwrap()
        }
    }
    pub struct Fixture {
        pub sessions: gcp_launch_session::FreshLaunchSessions,
        pub resource: gcp_launch_resource::LaunchResourceService,
        pub clock: Arc<ManualClock>,
        pub recorder: Ed25519KeyPair,
        // Generated in memory for this fixture; never serialized or written.
        pub recorder_pkcs8: Vec<u8>,
        pub authority_public: [u8; 32],
        #[cfg(feature = "launch-gcp-credentials")]
        pub authority_pkcs8: Vec<u8>,
        pub recorder_public: [u8; 32],
        pub proof_public: [u8; 32],
        #[cfg(feature = "launch-gcp-credentials")]
        pub proof_pkcs8: Vec<u8>,
        pub grant: VerifiedLaunchGrant,
        pub grant_statement: LaunchGrant,
        pub grant_wire: Vec<u8>,
        pub keywrap: TeePubKey,
        pub as_engine: PolicyEngine<Regorus>,
        pub resource_engine: PolicyEngine<Regorus>,
        pub provider: Arc<dyn StorageProvider>,
    }
    impl Fixture {
        pub async fn new() -> Self {
            Self::with_as_policy("launch_cpu", AS_POLICY).await
        }
        pub async fn with_as_policy(id: &str, policy: &str) -> Self {
            Self::with_resource_storage_and_keywrap(
                Arc::new(MemoryKeyValueStorage::default()),
                TeePubKey::RSA {
                    alg: "RSA-OAEP-256".into(),
                    k_mod: "AQID".into(),
                    k_exp: "AQAB".into(),
                },
                id,
                policy,
            )
            .await
        }
        pub async fn with_resource_storage_and_keywrap(
            storage: Arc<dyn KeyValueStorage>,
            keywrap: TeePubKey,
            as_policy_id: &str,
            as_policy: &str,
        ) -> Self {
            let authority_pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
            let authority_pkcs8 = authority_pkcs8.as_ref().to_vec();
            let authority = Ed25519KeyPair::from_pkcs8(&authority_pkcs8).unwrap();
            let recorder_pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
            let recorder_pkcs8 = recorder_pkcs8.as_ref().to_vec();
            let recorder = Ed25519KeyPair::from_pkcs8(&recorder_pkcs8).unwrap();
            let proof_pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
            let proof_pkcs8 = proof_pkcs8.as_ref().to_vec();
            let proof = Ed25519KeyPair::from_pkcs8(&proof_pkcs8).unwrap();
            let recorder_public: [u8; 32] = recorder.public_key().as_ref().try_into().unwrap();
            let proof_public: [u8; 32] = proof.public_key().as_ref().try_into().unwrap();
            let authority_public: [u8; 32] = authority.public_key().as_ref().try_into().unwrap();
            let grant_statement = LaunchGrant {
                version: VERSION,
                purpose: GRANT_PURPOSE.into(),
                audience: "launch-http-software-fixture".into(),
                proof_required: true,
                grant_id: "grant-1".into(),
                validity: ValidityWindow {
                    not_before: 900,
                    expires: 1030,
                },
                binding: LaunchBinding {
                    authority: "authority-1".into(),
                    tenant: "tenant-1".into(),
                    workload_id: "workload-1".into(),
                    container_role: "application-init".into(),
                    attempt_id: "attempt-1".into(),
                    boot_id: "boot-1".into(),
                    channel_key_sha384: hash(&recorder_public),
                    bootstrap_context_sha384: "11".repeat(48),
                    selected_manifest_sha256: "12".repeat(32),
                    effective_launch_sha384: "13".repeat(48),
                    profile_sha384: binding().digest_sha384().unwrap(),
                    launch_policy_sha384: hash(as_policy.as_bytes()),
                    image_policy_sha384: "16".repeat(48),
                    challenge_sha384: "17".repeat(48),
                },
            };
            let expectations = || GrantExpectations {
                authority_public_key: authority.public_key().as_ref().try_into().unwrap(),
                audience: grant_statement.audience.clone(),
                authority: grant_statement.binding.authority.clone(),
                tenant: grant_statement.binding.tenant.clone(),
                profile_sha384: grant_statement.binding.profile_sha384.clone(),
                launch_policy_sha384: grant_statement.binding.launch_policy_sha384.clone(),
                image_policy_sha384: grant_statement.binding.image_policy_sha384.clone(),
            };
            let grant_wire = serde_json::to_vec(&Signed {
                statement: grant_statement.clone(),
                signature: hex::encode(
                    authority
                        .sign(&grant_statement.signing_bytes().unwrap())
                        .as_ref(),
                ),
            })
            .unwrap();
            let grant = verify_launch_grant(&grant_wire, &expectations(), 1000).unwrap();
            let clock = Arc::new(ManualClock(Mutex::new(Ok(std::time::Duration::from_secs(
                1000,
            )))));
            let sessions = gcp_launch_session::FreshLaunchSessions::new(
                gcp_launch_session::SessionConfig {
                    grant_expectations: expectations(),
                    boot_binding: binding(),
                    boot_policy: boot_policy(),
                    module_policy: module_policy(),
                    selected_policy_id: as_policy_id.into(),
                    reference_data: None,
                    capacity: 8,
                },
                clock.clone(),
            )
            .unwrap();
            let as_engine = PolicyEngine::new(Arc::new(MemoryKeyValueStorage::default()));
            as_engine
                .set_policy(as_policy_id, as_policy, true)
                .await
                .unwrap();
            let resource_engine = PolicyEngine::new(storage);
            resource_engine
                .set_policy("restricted_resource", RESOURCE_POLICY, true)
                .await
                .unwrap();
            let resource = gcp_launch_resource::LaunchResourceService::new(
                gcp_launch_resource::LaunchResourceConfig {
                    sessions: sessions.clone(),
                    engine: resource_engine.clone(),
                    policy_id: "restricted_resource".into(),
                    policy_sha384: hash(RESOURCE_POLICY.as_bytes()),
                    signer: proof,
                    audience: "policy-auditor".into(),
                    issuer: "kbs-proof-fixture".into(),
                    profile: POLICY_AGGREGATE_PROFILE.into(),
                    capacity: 8,
                },
            )
            .unwrap();
            Self {
                sessions,
                resource,
                clock,
                recorder,
                recorder_pkcs8,
                authority_public,
                #[cfg(feature = "launch-gcp-credentials")]
                authority_pkcs8,
                recorder_public,
                proof_public,
                #[cfg(feature = "launch-gcp-credentials")]
                proof_pkcs8,
                grant,
                grant_statement,
                grant_wire,
                keywrap,
                as_engine,
                resource_engine,
                provider: KvStorageProvider::new(StorageBackendConfig::default()),
            }
        }
        pub fn operation_signature(&self, operation: &SessionOperation) -> String {
            hex::encode(
                self.recorder
                    .sign(&operation_signing_bytes(&self.grant, &binding(), operation).unwrap())
                    .as_ref(),
            )
        }
        pub fn begin_signature(&self) -> String {
            self.operation_signature(&SessionOperation::Begin {
                key_sha384: hash(&serde_json_canonicalizer::to_vec(&self.keywrap).unwrap()),
            })
        }
        pub fn begin(&self) -> gcp_launch_session::FreshChallenge {
            self.sessions
                .begin_authenticated(
                    &self.grant_wire,
                    &self.keywrap,
                    &self.recorder_public,
                    &self.begin_signature(),
                )
                .unwrap()
        }
        pub fn capture_signature(
            &self,
            challenge: &gcp_launch_session::FreshChallenge,
            evidence: &[u8],
        ) -> String {
            let bytes = recorder_session_signing_bytes(
                &self.grant,
                &binding(),
                challenge.expected_quote().nonce(),
                &hash(challenge.expected_quote().canonical_runtime()),
                &hash(evidence),
            )
            .unwrap();
            hex::encode(self.recorder.sign(&bytes).as_ref())
        }
        pub async fn appraise(
            &self,
            challenge: &gcp_launch_session::FreshChallenge,
            evidence: &[u8],
        ) -> gcp_launch_evidence::AppraisedGcpLaunch {
            gcp_launch_evidence::test_support::appraise_software(
                challenge.expected_quote().clone(),
                evidence,
                &self.as_engine,
                "launch_cpu",
                None,
            )
            .await
            .unwrap()
        }
        pub async fn repeat_capture(
            &self,
            id: &str,
            evidence: &[u8],
            signature: &str,
        ) -> Result<gcp_launch_session::CaptureOutcome, gcp_launch_session::SessionError> {
            self.sessions
                .capture(
                    id,
                    evidence,
                    &self.recorder_public,
                    signature,
                    gcp_launch_session::SessionBackend {
                        verifier_config: None,
                        storage: self.provider.clone(),
                        engine: &self.as_engine,
                    },
                )
                .await
        }
        pub async fn capture_software(&self) -> (gcp_launch_session::FreshChallenge, Vec<u8>) {
            let challenge = self.begin();
            let evidence =
                gcp_launch_evidence::test_support::evidence_bytes(challenge.expected_quote());
            let appraisal = self.appraise(&challenge, &evidence).await;
            let outcome = self
                .sessions
                .capture_with_test_appraisal(
                    challenge.session_id(),
                    &evidence,
                    &self.recorder_public,
                    &self.capture_signature(&challenge, &evidence),
                    appraisal,
                )
                .unwrap();
            assert!(matches!(
                outcome,
                gcp_launch_session::CaptureOutcome::Captured(_)
            ));
            (challenge, evidence)
        }
        pub fn resource_challenge_signature(
            &self,
            challenge: &gcp_launch_session::FreshChallenge,
            evidence: &[u8],
        ) -> String {
            self.operation_signature(&SessionOperation::ResourceChallenge {
                session_id: challenge.session_id().into(),
                nonce: challenge.expected_quote().nonce().into(),
                runtime_sha384: hash(challenge.expected_quote().canonical_runtime()),
                evidence_sha384: hash(evidence),
            })
        }
        pub fn resource_challenge(
            &self,
            challenge: &gcp_launch_session::FreshChallenge,
            evidence: &[u8],
        ) -> gcp_launch_resource::ResourceChallenge {
            self.resource
                .challenge(
                    challenge.session_id(),
                    &self.recorder_public,
                    &self.resource_challenge_signature(challenge, evidence),
                )
                .unwrap()
        }
        pub fn request(
            &self,
            challenge: &gcp_launch_resource::ResourceChallenge,
        ) -> ResourcePolicyRequest {
            ResourcePolicyRequest {
                method: "GET".into(),
                plugin: "resource".into(),
                resource_path: ["tenant-1".into(), "image-key".into(), "v1".into()],
                workflow_id: "image-decrypt-policy".into(),
                request_nonce: challenge.nonce().into(),
            }
        }
        pub fn decision_signature(
            &self,
            challenge: &gcp_launch_resource::ResourceChallenge,
            request: &ResourcePolicyRequest,
        ) -> String {
            self.operation_signature(&SessionOperation::ResourceDecision {
                session_id: challenge.session_id().into(),
                nonce: challenge.nonce().into(),
                runtime_sha384: challenge.runtime_sha384().into(),
                evidence_sha384: challenge.evidence_sha384().into(),
                request_sha384: request.digest_sha384().unwrap(),
            })
        }
        pub fn http_service(&self) -> gcp_launch_http::LaunchHttpService {
            gcp_launch_http::LaunchHttpService::new(
                self.sessions.clone(),
                gcp_launch_http::LaunchHttpBackend {
                    verifier_config: None,
                    storage: self.provider.clone(),
                    engine: self.as_engine.clone(),
                },
                self.resource.clone(),
            )
            .unwrap()
        }
    }
}

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use execution_proof_contract::{
    gcp_credential::{verify_credential_delivery, GcpDeliveryExpectations},
    gcp_policy_receipt::{
        verify_policy_aggregate, GcpAggregateExpectations, GcpLaunchPolicyAggregateV2,
    },
    gcp_session::{operation_signing_bytes, SessionOperation},
    Signed,
};
use fixture::*;
use gcp_launch_credential::*;
use openssl::{
    encrypt::Decrypter,
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::{Padding, Rsa},
    symm::{decrypt_aead, Cipher},
};
use std::sync::Arc;

fn recipient(bits: u32) -> (PKey<Private>, kbs_types::TeePubKey) {
    let r = Rsa::generate(bits).unwrap();
    let public = kbs_types::TeePubKey::RSA {
        alg: "RSA-OAEP-256".into(),
        k_mod: URL_SAFE_NO_PAD.encode(r.n().to_vec()),
        k_exp: URL_SAFE_NO_PAD.encode(r.e().to_vec()),
    };
    (PKey::from_rsa(r).unwrap(), public)
}
fn decrypt(private: &PKey<Private>, bundle: &CredentialBundle) -> Vec<u8> {
    let response: kbs_types::Response = serde_json::from_slice(bundle.jwe_json()).unwrap();
    let mut rsa = Decrypter::new(private).unwrap();
    rsa.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
    rsa.set_rsa_oaep_md(MessageDigest::sha256()).unwrap();
    rsa.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
    let mut cek = vec![0; rsa.decrypt_len(&response.encrypted_key).unwrap()];
    let n = rsa.decrypt(&response.encrypted_key, &mut cek).unwrap();
    cek.truncate(n);
    decrypt_aead(
        Cipher::aes_256_gcm(),
        &cek,
        Some(&response.iv),
        &response.protected.generate_aad().unwrap(),
        &response.ciphertext,
        &response.tag,
    )
    .unwrap()
}

#[tokio::test]
async fn lost_decision_response_returns_same_signed_aggregate_without_reevaluation() {
    use actix_web::{http::StatusCode, test, App};
    use execution_proof_client::gcp::{
        GcpResourceDecisionRequestV2, RESOURCE_DECISION_PURPOSE, WIRE_VERSION,
    };
    use gcp_launch_http::{ResourceDecisionResponse, ResourceDecisionState};
    let store = Arc::new(CountingPolicyStore::default());
    let (_, public) = recipient(2048);
    let f =
        Fixture::with_resource_storage_and_keywrap(store.clone(), public, "launch_cpu", AS_POLICY)
            .await;
    let (session, evidence) = f.capture_software().await;
    let challenge = f.resource_challenge(&session, &evidence);
    let request = f.request(&challenge);
    let wire = serde_json::to_vec(&GcpResourceDecisionRequestV2 {
        version: WIRE_VERSION,
        purpose: RESOURCE_DECISION_PURPOSE.into(),
        boot_binding_sha384: binding().digest_sha384().unwrap(),
        session_id: session.session_id().into(),
        recorder_public_key_hex: hex::encode(f.recorder_public),
        signature_hex: f.decision_signature(&challenge, &request),
        request,
    })
    .unwrap();
    let app = test::init_service(
        App::new()
            .app_data(actix_web::web::Data::new(f.http_service()))
            .configure(gcp_launch_http::configure),
    )
    .await;
    let post = async |expected_status: StatusCode| {
        let request = test::TestRequest::post()
            .uri("/kbs/launch/gcp/v2/resource-decision")
            .set_payload(wire.clone())
            .to_request();
        let response = test::call_service(&app, request).await;
        assert_eq!(response.status(), expected_status);
        test::read_body_json::<ResourceDecisionResponse, _>(response).await
    };
    let first = post(StatusCode::OK);
    tokio::pin!(first);
    tokio::select! {
        _ = &mut first => panic!("decision completed before the policy read"),
        _ = store.reading.notified() => {}
    }
    let pending = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        post(StatusCode::ACCEPTED),
    )
    .await
    .unwrap();
    assert_eq!(pending.outcome, ResourceDecisionState::Pending);
    assert!(!pending.historical && pending.signed_aggregate_b64.is_none());
    store.resume.notify_one();
    // Only the test observes the first reply. The retry uses just the original request.
    let first = first.await;
    assert_eq!(
        (first.outcome, first.historical),
        (ResourceDecisionState::Current, false)
    );
    let retry = post(StatusCode::OK).await;
    assert_eq!(
        (retry.outcome, retry.historical),
        (ResourceDecisionState::Historical, true)
    );
    let decode = |r: ResourceDecisionResponse| {
        base64::engine::general_purpose::STANDARD
            .decode(r.signed_aggregate_b64.unwrap())
            .unwrap()
    };
    let bytes = decode(first);
    assert!(!bytes.is_empty());
    assert_eq!(decode(retry), bytes);
    // evaluate_rego_captured reads the KBS policy once per evaluation.
    assert_eq!(store.reads.load(std::sync::atomic::Ordering::Relaxed), 1);
}

#[tokio::test]
async fn gcp_signed_policy_actual_jwe_and_live_cached_retry_then_expiry() {
    signed_policy_credential_flow(false).await;
}

#[tokio::test]
async fn gcp_expired_grant_rejects_first_credential_delivery() {
    signed_policy_credential_flow(true).await;
}

async fn archived_delivery_after_sync_failure(
    f: &Fixture,
    service: &LaunchCredentialService,
    session_id: &str,
    digest: &str,
    signature: &str,
) -> Arc<CredentialBundle> {
    use crate::archive::{Archive, DeliveryScope};
    use actix_web::{dev::Service, http::StatusCode, test, web, App};
    use execution_proof_client::gcp::{
        GcpCredentialRequestV2, GcpCredentialResponseV2, CREDENTIAL_PURPOSE, WIRE_VERSION,
    };
    use std::{
        fs::{self, File},
        os::unix::fs::PermissionsExt,
    };

    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut archive = Archive::open(dir.path()).unwrap();
    archive
        .store(
            &f.resource
                .export_policy_capture(session_id, digest)
                .unwrap(),
        )
        .unwrap();
    let good_dir = archive.swap_sync_directory(File::open("/dev/null").unwrap());
    let archive = Arc::new(tokio::sync::Mutex::new(archive));
    let scope = DeliveryScope {
        public_key: f.proof_public,
        audience: "credential-client".into(),
        issuer: "kbs-proof-fixture".into(),
        boot_binding_sha384: binding().digest_sha384().unwrap(),
    };
    let wire = serde_json::to_vec(&GcpCredentialRequestV2 {
        version: WIRE_VERSION,
        purpose: CREDENTIAL_PURPOSE.into(),
        boot_binding_sha384: scope.boot_binding_sha384.clone(),
        session_id: session_id.into(),
        aggregate_sha384: digest.into(),
        recorder_public_key_hex: hex::encode(f.recorder_public),
        signature_hex: signature.into(),
    })
    .unwrap();
    let http = f
        .http_service()
        .with_credential_service(service.clone())
        .unwrap();
    let resource = f.resource.clone();
    let handler_archive = archive.clone();
    let scope = Arc::new(scope);
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(http))
            .configure(gcp_launch_http::configure)
            .wrap_fn(move |request, service| {
                let future = service.call(request);
                let archive = handler_archive.clone();
                let scope = scope.clone();
                let resource = resource.clone();
                async move {
                    let response = future.await?;
                    let archive = archive.lock().await;
                    crate::archive_http::commit_response(response, &resource, &archive, &scope)
                        .await
                }
            }),
    )
    .await;
    let post = || {
        test::TestRequest::post()
            .uri("/kbs/launch/gcp/v2/credential-delivery")
            .set_payload(wire.clone())
            .to_request()
    };
    let reads =
        crate::prometheus::RESOURCE_READS_TOTAL.with_label_values(&["tenant-1/image-key/v1"]);
    let before = reads.get();
    for _ in 0..2 {
        let error = test::try_call_service(&app, post()).await.unwrap_err();
        assert_eq!(
            error.as_response_error().status_code(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    let bundle = match service
        .deliver(session_id, digest, &f.recorder_public, signature)
        .await
        .unwrap()
    {
        CredentialOutcome::Existing(bundle) => bundle,
        _ => panic!("the failed archive sync must retain the original delivery"),
    };
    let record_path = dir.path().join(format!("{session_id}-{digest}.json"));
    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(record_path).unwrap()).unwrap();
    let visible_receipt = record["credential_receipt_b64"].as_str().unwrap();
    archive.lock().await.swap_sync_directory(good_dir);
    let recovered = test::call_service(&app, post()).await;
    assert_eq!(recovered.status(), StatusCode::OK);
    let bytes = test::read_body(recovered).await;
    assert!((112 << 10..=128 << 10).contains(&bytes.len()));
    let retry = test::call_service(&app, post()).await;
    assert_eq!(retry.status(), StatusCode::OK);
    assert_eq!(test::read_body(retry).await, bytes);
    let delivery: GcpCredentialResponseV2 = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(delivery.signed_delivery_b64, visible_receipt);
    let base64 = base64::engine::general_purpose::STANDARD;
    assert_eq!(
        base64.decode(delivery.signed_delivery_b64).unwrap(),
        bundle.signed_delivery_json()
    );
    assert_eq!(base64.decode(delivery.jwe_b64).unwrap(), bundle.jwe_json());
    assert_eq!(reads.get() - before, 1);
    bundle
}

async fn signed_policy_credential_flow(expire_before_delivery: bool) {
    let (private, public) = recipient(4096);
    let f = Fixture::with_resource_storage_and_keywrap(
        Arc::new(key_value_storage::memory::MemoryKeyValueStorage::default()),
        public,
        "launch_cpu",
        AS_POLICY,
    )
    .await;
    let (session, evidence) = f.capture_software().await;
    let c = f.resource_challenge(&session, &evidence);
    let request = f.request(&c);
    let signature = f.decision_signature(&c, &request);
    let bytes = match f
        .resource
        .decide(
            session.session_id(),
            &request,
            &f.recorder_public,
            &signature,
        )
        .await
        .unwrap()
    {
        gcp_launch_resource::ResourceOutcome::Current(v) => v,
        _ => panic!("expected a new resource policy decision"),
    };
    let signed: Signed<GcpLaunchPolicyAggregateV2> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        signed.statement.boot_binding_sha384,
        binding().digest_sha384().unwrap()
    );
    assert_eq!(signed.statement.grant_sha384, f.grant.grant_digest());
    assert_eq!(
        signed.statement.runtime_sha384,
        hash(session.expected_quote().canonical_runtime())
    );
    assert_eq!(
        signed.statement.as_evaluation.policy_sha384,
        hash(AS_POLICY.as_bytes())
    );
    assert_eq!(
        signed.statement.kbs_evaluation.policy_sha384,
        hash(RESOURCE_POLICY.as_bytes())
    );
    assert!(signed.statement.request == request);
    let captured = f
        .resource
        .export_policy_capture(
            session.session_id(),
            &signed.statement.digest_sha384().unwrap(),
        )
        .unwrap();
    let commitments =
        |policy_id: &str, policy: &str, snapshot: &policy_engine::capture::CapturedEvaluation| {
            execution_proof_contract::policy_receipt::PolicyCommitments {
                policy_id: policy_id.into(),
                policy_sha384: hash(policy.as_bytes()),
                input_sha384: hash(snapshot.input_bytes()),
                data_sha384: snapshot.data_bytes().map(hash),
            }
        };
    let expected = GcpLaunchPolicyAggregateV2 {
        version: 2,
        purpose: execution_proof_contract::gcp_policy_receipt::POLICY_AGGREGATE_PURPOSE.into(),
        profile: execution_proof_contract::gcp_policy_receipt::POLICY_AGGREGATE_PROFILE.into(),
        audience: "policy-auditor".into(),
        issuer: "kbs-proof-fixture".into(),
        grant_sha384: f.grant.grant_digest().into(),
        authority_key_sha384: hash(&f.authority_public),
        session_id: session.session_id().into(),
        nonce: session.expected_quote().nonce().into(),
        runtime_sha384: hash(session.expected_quote().canonical_runtime()),
        boot_binding_sha384: binding().digest_sha384().unwrap(),
        evidence_sha384: hash(&evidence),
        recorder_key_sha384: hash(&f.recorder_public),
        request: request.clone(),
        as_evaluation: commitments("launch_cpu", AS_POLICY, captured.as_capture()),
        kbs_evaluation: commitments(
            "restricted_resource",
            RESOURCE_POLICY,
            captured.kbs_capture(),
        ),
    };
    let roots = || GcpAggregateExpectations {
        kbs_proof_public_key: f.proof_public,
        boot_binding: binding(),
        expected: expected.clone(),
    };
    let aggregate = verify_policy_aggregate(&bytes, &f.grant, &roots()).unwrap();
    let storage = ResourceStorage::new(
        credential_resource_backend::RepositoryConfig::KvStorage,
        f.provider.clone(),
    )
    .await
    .unwrap();
    let path = ["tenant-1", "image-key", "v1"];
    const SECRET: &[u8] = &[b'X'; execution_proof_contract::gcp_credential::MAX_CREDENTIAL_BYTES];
    storage
        .set_secret_resource(
            ResourceDesc {
                repository_name: path[0].into(),
                resource_type: path[1].into(),
                resource_tag: path[2].into(),
            },
            SECRET,
        )
        .await
        .unwrap();
    let service = LaunchCredentialService::new(LaunchCredentialConfig {
        resource: f.resource.clone(),
        storage,
        resource_path: path.map(str::to_owned),
        workflow_id: "image-decrypt-policy".into(),
        signer: ring::signature::Ed25519KeyPair::from_pkcs8(&f.proof_pkcs8).unwrap(),
        audience: "credential-client".into(),
        issuer: "kbs-proof-fixture".into(),
        capacity: 8,
    })
    .unwrap();
    let delivery_pop = f.operation_signature(&SessionOperation::CredentialDelivery {
        session_id: session.session_id().into(),
        nonce: c.nonce().into(),
        runtime_sha384: c.runtime_sha384().into(),
        evidence_sha384: c.evidence_sha384().into(),
        request_sha384: request.digest_sha384().unwrap(),
        aggregate_sha384: aggregate.digest_sha384().into(),
    });
    if expire_before_delivery {
        f.clock.set(Ok(1031));
        assert!(matches!(
            service
                .deliver(
                    session.session_id(),
                    aggregate.digest_sha384(),
                    &f.recorder_public,
                    &delivery_pop
                )
                .await,
            Err(CredentialError::Resource(
                gcp_launch_resource::ResourceError::Session(
                    gcp_launch_session::SessionError::Expired
                )
            ))
        ));
        return;
    }
    let bundle = archived_delivery_after_sync_failure(
        &f,
        &service,
        session.session_id(),
        aggregate.digest_sha384(),
        &delivery_pop,
    )
    .await;
    let expected = GcpDeliveryExpectations {
        aggregate: roots(),
        audience: "credential-client".into(),
        issuer: "kbs-proof-fixture".into(),
        keywrap_sha384: hash(&serde_json_canonicalizer::to_vec(&f.keywrap).unwrap()),
    };
    let verified = verify_credential_delivery(
        bundle.signed_delivery_json(),
        &f.grant,
        &aggregate,
        &expected,
        bundle.jwe_json(),
        1000,
    )
    .unwrap();
    assert_eq!(
        verified.statement().boot_binding_sha384,
        binding().digest_sha384().unwrap()
    );
    assert_eq!(decrypt(&private, &bundle), SECRET);
    assert!(!String::from_utf8_lossy(bundle.signed_delivery_json())
        .contains(std::str::from_utf8(SECRET).unwrap()));
    let retry = match service
        .deliver(
            session.session_id(),
            aggregate.digest_sha384(),
            &f.recorder_public,
            &delivery_pop,
        )
        .await
        .unwrap()
    {
        CredentialOutcome::Existing(v) => v,
        _ => panic!("expected the cached credential delivery"),
    };
    assert!(Arc::ptr_eq(&retry, &bundle));
    let mut wrong = roots();
    wrong.boot_binding.config_sha384 = "ac".repeat(48);
    assert!(verify_policy_aggregate(&bytes, &f.grant, &wrong).is_err());
    f.clock.set(Ok(1031));
    assert!(matches!(
        service
            .deliver(
                session.session_id(),
                aggregate.digest_sha384(),
                &f.recorder_public,
                &delivery_pop
            )
            .await,
        Err(CredentialError::Resource(
            gcp_launch_resource::ResourceError::Session(gcp_launch_session::SessionError::Expired)
        ))
    ));
    assert!(matches!(
        f.resource
            .decide(
                session.session_id(),
                &request,
                &f.recorder_public,
                &signature
            )
            .await
            .unwrap(),
        gcp_launch_resource::ResourceOutcome::Historical(_)
    ));
    // Mutating both policy stores after completion must not replace retained
    // same-evaluation snapshots, including historical inspection after expiry.
    f.resource_engine
        .set_policy(
            "restricted_resource",
            "package policy\nallow := false\n",
            true,
        )
        .await
        .unwrap();
    f.as_engine
        .set_policy(
            "launch_cpu",
            "package policy\nlaunch_accepted := false\n",
            true,
        )
        .await
        .unwrap();
    let export = f
        .resource
        .export_policy_capture(session.session_id(), aggregate.digest_sha384())
        .unwrap();
    assert_eq!(export.as_capture().policy_bytes(), AS_POLICY.as_bytes());
    assert_eq!(
        export.kbs_capture().policy_bytes(),
        RESOURCE_POLICY.as_bytes()
    );
    assert_eq!(
        hash(export.as_capture().input_bytes()),
        signed.statement.as_evaluation.input_sha384
    );
    assert_eq!(
        hash(export.kbs_capture().input_bytes()),
        signed.statement.kbs_evaluation.input_sha384
    );
    assert_eq!(
        export.kbs_capture().data_bytes().map(hash),
        signed.statement.kbs_evaluation.data_sha384
    );
    let kbs_input: serde_json::Value =
        serde_json::from_slice(export.kbs_capture().input_bytes()).unwrap();
    let kbs_data: serde_json::Value =
        serde_json::from_slice(export.kbs_capture().data_bytes().unwrap()).unwrap();
    assert_eq!(
        kbs_input["verified_launch"]["boot_binding_sha384"],
        binding().digest_sha384().unwrap()
    );
    assert_eq!(kbs_data["resource-path"], serde_json::json!(path));
    assert_eq!(export.signed_aggregate_json(), bytes.as_ref());
    assert!(matches!(
        f.resource
            .export_policy_capture(&"ab".repeat(32), aggregate.digest_sha384()),
        Err(gcp_launch_resource::ResourceError::NotFound)
    ));
    assert!(matches!(
        f.resource
            .export_policy_capture(session.session_id(), &"ab".repeat(48)),
        Err(gcp_launch_resource::ResourceError::Conflict)
    ));
    let retry_export = f
        .resource
        .export_policy_capture(session.session_id(), aggregate.digest_sha384())
        .unwrap();
    assert!(std::ptr::eq(
        export.kbs_capture(),
        retry_export.kbs_capture()
    ));
    assert!(std::ptr::eq(export.as_capture(), retry_export.as_capture()));
    assert!(!String::from_utf8_lossy(export.kbs_capture().input_bytes())
        .contains(std::str::from_utf8(SECRET).unwrap()));
}

#[tokio::test]
async fn new_namespace_pop_retry_conflict_and_cancel_keep_attempt_terminal() {
    let f = Fixture::new().await;
    let session = f.begin();
    assert_eq!(f.begin().session_id(), session.session_id());
    let legacy = execution_proof_contract::session::operation_signing_bytes(
        &f.grant,
        &SessionOperation::Begin {
            key_sha384: hash(&serde_json_canonicalizer::to_vec(&f.keywrap).unwrap()),
        },
    )
    .unwrap();
    let wrong = hex::encode(f.recorder.sign(&legacy).as_ref());
    assert!(matches!(
        f.sessions
            .begin_authenticated(&f.grant_wire, &f.keywrap, &f.recorder_public, &wrong),
        Err(gcp_launch_session::SessionError::InvalidPossession)
    ));
    let mut key = f.keywrap.clone();
    if let kbs_types::TeePubKey::RSA { k_mod, .. } = &mut key {
        *k_mod = "BAUG".into();
    }
    let op = SessionOperation::Begin {
        key_sha384: hash(&serde_json_canonicalizer::to_vec(&key).unwrap()),
    };
    let signature = hex::encode(
        f.recorder
            .sign(&operation_signing_bytes(&f.grant, &binding(), &op).unwrap())
            .as_ref(),
    );
    assert!(matches!(
        f.sessions
            .begin_authenticated(&f.grant_wire, &key, &f.recorder_public, &signature),
        Err(gcp_launch_session::SessionError::Conflict)
    ));
    let evidence = gcp_launch_evidence::test_support::evidence_bytes(session.expected_quote());
    let signature = f.capture_signature(&session, &evidence);
    let inflight = f
        .sessions
        .start_test_capture(
            session.session_id(),
            &evidence,
            &f.recorder_public,
            &signature,
        )
        .unwrap();
    let mut verification = Box::pin(inflight.finish(std::future::pending()));
    tokio::select! {
        biased;
        _ = &mut verification => panic!("appraisal should be pending"),
        _ = std::future::ready(()) => {}
    }
    drop(verification);
    assert!(matches!(
        f.sessions.start_test_capture(
            session.session_id(),
            &evidence,
            &f.recorder_public,
            &signature
        ),
        Err(gcp_launch_session::SessionError::Rejected)
    ));
    assert!(matches!(
        f.sessions.begin_authenticated(
            &f.grant_wire,
            &f.keywrap,
            &f.recorder_public,
            &f.begin_signature()
        ),
        Err(gcp_launch_session::SessionError::Rejected)
    ));
}

#[tokio::test(start_paused = true)]
async fn stalled_appraisal_times_out_and_its_exact_retry_is_rejected() {
    use gcp_launch_session::SessionError;
    let f = Fixture::new().await;
    let session = f.begin();
    *f.clock.0.lock().unwrap() = Ok(std::time::Duration::from_millis(1_029_750));
    let id = session.session_id();
    let evidence = gcp_launch_evidence::test_support::evidence_bytes(session.expected_quote());
    let signature = f.capture_signature(&session, &evidence);
    let owner = f
        .sessions
        .start_test_capture(id, &evidence, &f.recorder_public, &signature)
        .unwrap();
    let late = f.appraise(&session, &evidence).await;
    let (entered, running) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let (finished, returned) = tokio::sync::oneshot::channel();
    let verification = tokio::spawn(owner.finish(async move {
        entered.send(()).unwrap();
        blocked
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        finished.send(()).unwrap();
        Ok(late)
    }));
    running.await.unwrap();
    tokio::time::advance(std::time::Duration::from_millis(249)).await;
    assert!(!verification.is_finished());
    tokio::time::advance(std::time::Duration::from_millis(1)).await;
    assert!(matches!(
        verification.await.unwrap(),
        Err(SessionError::Expired)
    ));
    release.send(()).unwrap();
    returned.await.unwrap();
    assert!(matches!(
        f.repeat_capture(id, &evidence, &signature).await,
        Err(SessionError::Rejected)
    ));
}

#[tokio::test]
async fn capture_retry_at_grant_expiry_rejects_the_inflight_appraisal() {
    use gcp_launch_session::SessionError;
    let f = Fixture::new().await;
    let session = f.begin();
    let id = session.session_id();
    let evidence = gcp_launch_evidence::test_support::evidence_bytes(session.expected_quote());
    let signature = f.capture_signature(&session, &evidence);
    let owner = f
        .sessions
        .start_test_capture(id, &evidence, &f.recorder_public, &signature)
        .unwrap();
    let late = f.appraise(&session, &evidence).await;
    f.clock.set(Ok(1030));
    assert!(matches!(
        f.repeat_capture(id, &evidence, &signature).await,
        Err(SessionError::Expired)
    ));
    assert!(matches!(owner.complete(late), Err(SessionError::Conflict)));
    assert!(matches!(
        f.repeat_capture(id, &evidence, &signature).await,
        Err(SessionError::Rejected)
    ));
}

#[tokio::test]
async fn denied_appraisal_keeps_capture_terminal() {
    use gcp_launch_session::SessionError;
    let f =
        Fixture::with_as_policy("launch_cpu", "package policy\nlaunch_accepted := false\n").await;
    let session = f.begin();
    let id = session.session_id();
    let evidence = gcp_launch_evidence::test_support::evidence_bytes(session.expected_quote());
    let signature = f.capture_signature(&session, &evidence);
    let owner = f
        .sessions
        .start_test_capture(id, &evidence, &f.recorder_public, &signature)
        .unwrap();
    let denial = gcp_launch_evidence::test_support::appraise_software(
        session.expected_quote().clone(),
        &evidence,
        &f.as_engine,
        "launch_cpu",
        None,
    )
    .await;
    assert!(matches!(
        denial,
        Err(gcp_launch_evidence::GcpLaunchEvidenceError::PolicyDenied)
    ));
    assert!(matches!(
        owner.finish(std::future::ready(denial)).await,
        Err(SessionError::Appraisal(
            gcp_launch_evidence::GcpLaunchEvidenceError::PolicyDenied
        ))
    ));
    assert!(matches!(
        f.repeat_capture(id, &evidence, &signature).await,
        Err(SessionError::Rejected)
    ));
}

#[tokio::test]
async fn resource_policy_failures_retain_the_cause_and_reject_exact_retries() {
    use gcp_launch_resource::ResourceError;
    for (policy, cause) in [
        (None, ResourceError::PolicyUnavailable),
        (
            Some("malformed policy"),
            ResourceError::PolicyEvaluationFailed,
        ),
        (
            Some("package policy\nallow := false"),
            ResourceError::PolicyDenied,
        ),
    ] {
        let f = Fixture::new().await;
        let (session, evidence) = f.capture_software().await;
        let challenge = f.resource_challenge(&session, &evidence);
        let request = f.request(&challenge);
        let signature = f.decision_signature(&challenge, &request);
        if let Some(policy) = policy {
            f.resource_engine
                .set_policy("restricted_resource", policy, true)
                .await
                .unwrap();
        } else {
            f.resource_engine
                .storage
                .delete("restricted_resource.rego")
                .await
                .unwrap();
        }
        let decide = || {
            f.resource.decide(
                session.session_id(),
                &request,
                &f.recorder_public,
                &signature,
            )
        };
        assert_eq!(decide().await.err(), Some(cause));
        assert_eq!(decide().await.err(), Some(ResourceError::Rejected));
    }
}

#[actix_web::test]
async fn http_as_policy_rejections_publish_no_appraisal_or_resource_decision() {
    use actix_web::{http::StatusCode, test, web, App};
    use base64::engine::general_purpose::STANDARD;
    use execution_proof_client::gcp::{GcpCaptureRequestV2, CAPTURE_PURPOSE, WIRE_VERSION};
    use gcp_launch_evidence::GcpLaunchEvidenceError as Cause;
    use gcp_launch_session::SessionError;

    // Both rule results fit separately. Together they exceed the capture object limit.
    let policy_id = gcp_launch_evidence::SOFTWARE_POLICY_ID;
    let large = format!(
        "package policy\nlaunch_accepted := true\nchunk := \"{}\"\ntrust_claims := [chunk | some i in numbers.range(1, 1024)]\nextensions := trust_claims\n",
        "x".repeat(512)
    );
    for (policy, cause) in [
        (
            "package policy\nlaunch_accepted := false\n",
            Cause::PolicyDenied,
        ),
        (large.as_str(), Cause::PolicyResultTooLarge),
        ("malformed policy", Cause::PolicyEvaluationFailed),
        (AS_POLICY, Cause::PolicyUnavailable),
    ] {
        let f = Fixture::with_as_policy(policy_id, policy).await;
        if cause == Cause::PolicyUnavailable {
            f.as_engine
                .storage
                .delete(&format!("{policy_id}.rego"))
                .await
                .unwrap();
        }
        let session = f.begin();
        let id = session.session_id();
        let evidence = gcp_launch_evidence::test_support::evidence_bytes(session.expected_quote());
        let signature = f.capture_signature(&session, &evidence);
        let wire = serde_json::to_vec(&GcpCaptureRequestV2 {
            version: WIRE_VERSION,
            purpose: CAPTURE_PURPOSE.into(),
            boot_binding_sha384: binding().digest_sha384().unwrap(),
            session_id: id.into(),
            evidence_b64: STANDARD.encode(&evidence),
            recorder_public_key_hex: hex::encode(f.recorder_public),
            signature_hex: signature.clone(),
        })
        .unwrap();
        // Verify the internal cause independently from the public error envelope.
        assert_eq!(
            gcp_launch_evidence::test_support::appraise_software(
                session.expected_quote().clone(),
                &evidence,
                &f.as_engine,
                policy_id,
                None
            )
            .await
            .err(),
            Some(cause)
        );
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(f.http_service()))
                .configure(gcp_launch_http::configure),
        )
        .await;
        for _ in 0..2 {
            let response = test::call_service(
                &app,
                test::TestRequest::post()
                    .uri("/kbs/launch/gcp/v2/capture")
                    .set_payload(wire.clone())
                    .to_request(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert_eq!(
                test::read_body_json::<serde_json::Value, _>(response).await,
                serde_json::json!({"error":"denied"})
            );
        }
        assert!(matches!(
            f.repeat_capture(id, &evidence, &signature).await,
            Err(SessionError::Rejected)
        ));
        assert!(matches!(
            f.resource.challenge(
                id,
                &f.recorder_public,
                &f.resource_challenge_signature(&session, &evidence)
            ),
            Err(gcp_launch_resource::ResourceError::Session(
                SessionError::Rejected
            ))
        ));
    }
}

#[actix_web::test]
async fn http_v2_domain_checks_and_server_nonce_agree_with_actual_client() {
    use actix_web::{http::StatusCode, test, App};
    use execution_proof_client::gcp::*;
    let f = Fixture::new().await;
    let mut client = GcpClientProtocol::new(
        f.grant_wire.clone(),
        &execution_proof_contract::GrantExpectations {
            authority_public_key: f.authority_public,
            audience: f.grant_statement.audience.clone(),
            authority: f.grant_statement.binding.authority.clone(),
            tenant: f.grant_statement.binding.tenant.clone(),
            profile_sha384: f.grant_statement.binding.profile_sha384.clone(),
            launch_policy_sha384: f.grant_statement.binding.launch_policy_sha384.clone(),
            image_policy_sha384: f.grant_statement.binding.image_policy_sha384.clone(),
        },
        1000,
        ring::signature::Ed25519KeyPair::from_pkcs8(&f.recorder_pkcs8).unwrap(),
        f.keywrap.clone(),
        binding(),
    )
    .unwrap();
    let app = test::init_service(
        App::new()
            .app_data(actix_web::web::Data::new(f.http_service()))
            .configure(gcp_launch_http::configure),
    )
    .await;
    let request = client.begin_request().unwrap();
    let post_begin = || {
        test::TestRequest::post()
            .uri("/kbs/launch/gcp/v2/begin")
            .set_payload(request.clone())
            .to_request()
    };
    let first = test::call_service(&app, post_begin()).await;
    assert_eq!(first.status(), StatusCode::OK);
    let lost = test::read_body(first).await;
    let retry = test::call_service(&app, post_begin()).await;
    assert_eq!(retry.status(), StatusCode::OK);
    let body = test::read_body(retry).await;
    assert_eq!(body, lost);
    assert_eq!(f.sessions.session_count(), 1);
    client.accept_begin_response(&body).unwrap();
    assert_eq!(
        client.report_data_full64().unwrap().as_slice(),
        f.begin().expected_quote().report_data()
    );
    let session = f.begin();
    let id = session.session_id();
    let evidence = gcp_launch_evidence::test_support::evidence_bytes(session.expected_quote());
    let capture = client.capture_request(&evidence).unwrap();
    let post_capture = || {
        test::TestRequest::post()
            .uri("/kbs/launch/gcp/v2/capture")
            .set_payload(capture.clone())
            .to_request()
    };
    let signature = f.capture_signature(&session, &evidence);
    let owner = f
        .sessions
        .start_test_capture(id, &evidence, &f.recorder_public, &signature)
        .unwrap();
    let response = test::call_service(&app, post_capture()).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(
        client
            .capture_outcome(202, &test::read_body(response).await, None)
            .unwrap(),
        CaptureState::Pending
    );

    let first = owner
        .complete(f.appraise(&session, &evidence).await)
        .unwrap();
    let response = test::call_service(&app, post_capture()).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        client
            .capture_outcome(200, &test::read_body(response).await, None)
            .unwrap(),
        CaptureState::Historical
    );
    let retry = f.repeat_capture(id, &evidence, &signature).await.unwrap();
    match (first, retry) {
        (
            gcp_launch_session::CaptureOutcome::Captured(first),
            gcp_launch_session::CaptureOutcome::Historical(retry),
        ) => assert!(Arc::ptr_eq(&first, &retry)),
        _ => panic!("exact retry must return the original appraisal"),
    }
    for field in ["version", "purpose", "boot_binding_sha384"] {
        let mut wrong: serde_json::Value = serde_json::from_slice(&request).unwrap();
        wrong[field] = if field == "version" {
            1.into()
        } else {
            "wrong-peer".into()
        };
        let response = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/kbs/launch/gcp/v2/begin")
                .set_json(wrong)
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let missing = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/kbs/launch/v1/begin")
            .set_payload(request)
            .to_request(),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    // Independent session owners cannot be silently combined in an HTTP service.
    let other = Fixture::new().await;
    assert!(gcp_launch_http::LaunchHttpService::new(
        other.sessions,
        gcp_launch_http::LaunchHttpBackend {
            verifier_config: None,
            storage: f.provider.clone(),
            engine: f.as_engine.clone()
        },
        f.resource.clone()
    )
    .is_err());
}
