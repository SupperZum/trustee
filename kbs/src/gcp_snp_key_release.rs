// SPDX-License-Identifier: Apache-2.0

//! Explicit SNP credential route. The independently configured Authority
//! appraises the measured preparation role and authorizes one recipient.
use crate::gcp_launch_credential::oaep256_recipient_sha384;
use actix_web::{web, HttpResponse};
use anyhow::{ensure, Result};
use execution_proof_contract::{
    credential::{MAX_CREDENTIAL_BYTES, MAX_CREDENTIAL_JWE_BYTES},
    gcp_snp::key_release::{
        KeyReleaseAuthorization, KeyReleaseDelivery, KeyReleasePolicy, KeyReleaseRequest,
        KeyReleaseResponse, KEY_RELEASE_HTTP_PATH,
    },
    Signed,
};
use kbs_types::TeePubKey;
use ring::{
    digest::{digest, SHA384},
    signature::{Ed25519KeyPair, KeyPair},
};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

pub struct Config {
    pub authority_key: [u8; 32],
    pub authority: String,
    pub tenant: String,
    pub policy: KeyReleasePolicy,
}

/// The operator installs a fixed key resource for this listener. Only
/// ciphertext is returned, including when the same authorization is retried.
pub struct KeyService {
    config: Config,
    kbs_signer: Ed25519KeyPair,
    secret: Zeroizing<Vec<u8>>,
    wrapping_slots: Arc<Semaphore>,
}

impl KeyService {
    pub fn new(
        config: Config,
        kbs_signer: Ed25519KeyPair,
        secret: Zeroizing<Vec<u8>>,
    ) -> Result<Self> {
        config.policy.validate()?;
        ensure!(
            config.authority_key != [0; 32]
                && config.policy.kbs_proof_public_key != config.authority_key
                && kbs_signer.public_key().as_ref() == config.policy.kbs_proof_public_key
                && !secret.is_empty()
                && secret.len() <= MAX_CREDENTIAL_BYTES,
            "SNP key service configuration rejected"
        );
        Ok(Self {
            config,
            kbs_signer,
            secret,
            wrapping_slots: Arc::new(Semaphore::new(8)),
        })
    }

    fn authorize(&self, request: &KeyReleaseRequest<TeePubKey>, now: u64) -> Result<()> {
        let c = &self.config;
        KeyReleaseAuthorization::verify(
            &request.authorization,
            &c.authority_key,
            &c.authority,
            &c.tenant,
            &c.policy,
            now,
        )?;
        ensure!(
            oaep256_recipient_sha384(&request.recipient)?
                == request.authorization.statement.keywrap_sha384,
            "SNP key recipient rejected"
        );
        Ok(())
    }

    fn wrap(&self, request: KeyReleaseRequest<TeePubKey>) -> Result<KeyReleaseResponse> {
        // The caller verifies the recipient before the secret is copied.
        let jwe = serde_json::to_vec(&crate::jwe::jwe(request.recipient, self.secret.to_vec())?)?;
        ensure!(
            jwe.len() <= MAX_CREDENTIAL_JWE_BYTES,
            "SNP JWE exceeds limit"
        );
        let statement = KeyReleaseDelivery {
            authorization_sha384: request.authorization.statement.digest_sha384()?,
            ciphertext_sha384: hex::encode(digest(&SHA384, &jwe)),
        };
        let signature = hex::encode(self.kbs_signer.sign(&statement.signing_bytes()?).as_ref());
        Ok(KeyReleaseResponse {
            jwe,
            receipt: Signed {
                statement,
                signature,
            },
        })
    }
}

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::resource(KEY_RELEASE_HTTP_PATH)
            .app_data(web::PayloadConfig::new(16 << 10))
            .route(web::post().to(release)),
    );
}

async fn release(service: web::Data<KeyService>, body: web::Bytes) -> HttpResponse {
    let Ok(request) = serde_json::from_slice::<KeyReleaseRequest<TeePubKey>>(&body) else {
        return HttpResponse::BadRequest().finish();
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return HttpResponse::ServiceUnavailable().finish();
    };
    if service.authorize(&request, now.as_secs()).is_err() {
        return HttpResponse::Forbidden().finish();
    }
    let Ok(slot) = service.wrapping_slots.clone().try_acquire_owned() else {
        return HttpResponse::ServiceUnavailable().finish();
    };
    let validity = request.authorization.statement.validity;
    let Ok(Ok(reply)) = web::block(move || {
        let _slot = slot;
        service.wrap(request)
    })
    .await
    else {
        return HttpResponse::ServiceUnavailable().finish();
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return HttpResponse::ServiceUnavailable().finish();
    };
    if validity.check_at(now.as_secs()).is_err() {
        return HttpResponse::Forbidden().finish();
    }
    HttpResponse::Ok().json(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{http::StatusCode, test, App};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use execution_proof_contract::ValidityWindow;
    use openssl::symm::{decrypt_aead, Cipher};
    use rsa::{rand_core::OsRng, traits::PublicKeyParts, Oaep, RsaPrivateKey};
    use sha2::Sha256;

    fn signer(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn grant(
        statement: KeyReleaseAuthorization,
        authority: &Ed25519KeyPair,
    ) -> Signed<KeyReleaseAuthorization> {
        let signature = hex::encode(authority.sign(&statement.signing_bytes().unwrap()).as_ref());
        Signed {
            statement,
            signature,
        }
    }

    fn recipient(key: &RsaPrivateKey) -> TeePubKey {
        TeePubKey::RSA {
            alg: "RSA-OAEP-256".into(),
            k_mod: URL_SAFE_NO_PAD.encode(key.n().to_bytes_be()),
            k_exp: URL_SAFE_NO_PAD.encode(key.e().to_bytes_be()),
        }
    }

    #[actix_web::test]
    async fn releases_only_to_the_recipient_of_an_exact_live_grant() {
        let key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let other_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let recipient = recipient(&key);
        let authority = signer(17);
        let kbs = signer(19);
        let policy = KeyReleasePolicy {
            kbs_audience: "snp-kbs".into(),
            kbs_proof_public_key: kbs.public_key().as_ref().try_into().unwrap(),
            workload_id: "workload".into(),
            manifest_sha256: "30".repeat(32),
            rootfs_sha384: "31".repeat(48),
            resource_path: ["test".into(), "image-key".into(), "version-1".into()],
        };
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let statement = KeyReleaseAuthorization {
            policy: policy.clone(),
            authority: "authority".into(),
            tenant: "tenant".into(),
            attempt_id: "attempt".into(),
            intent_sha384: "02".repeat(48),
            challenge_sha384: "03".repeat(48),
            keywrap_sha384: oaep256_recipient_sha384(&recipient).unwrap(),
            boot_id: "boot".into(),
            report_id: [5; 32],
            preparation_context_sha384: [6; 48],
            validity: ValidityWindow {
                not_before: at - 1,
                expires: at + 60,
            },
            appraised_at: at,
        };
        let secret = b"test OCI decryption options";
        let service = KeyService::new(
            Config {
                authority_key: authority.public_key().as_ref().try_into().unwrap(),
                authority: statement.authority.clone(),
                tenant: statement.tenant.clone(),
                policy: policy.clone(),
            },
            kbs,
            Zeroizing::new(secret.to_vec()),
        )
        .unwrap();
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(service))
                .configure(configure),
        )
        .await;
        let mut wrong_tenant = statement.clone();
        wrong_tenant.tenant = "other-tenant".into();
        let mut wrong_manifest = statement.clone();
        wrong_manifest.policy.manifest_sha256 = "ab".repeat(32);
        let mut wrong_resource = statement.clone();
        wrong_resource.policy.resource_path[2] = "version-2".into();
        let mut expired = statement.clone();
        expired.validity = ValidityWindow {
            not_before: at - 60,
            expires: at - 1,
        };
        expired.appraised_at = at - 2;
        let mut tampered = grant(statement.clone(), &authority);
        tampered.statement.attempt_id = "substitute".into();
        let cases = [
            (grant(wrong_tenant, &authority), recipient.clone()),
            (grant(wrong_manifest, &authority), recipient.clone()),
            (grant(wrong_resource, &authority), recipient.clone()),
            (grant(expired, &authority), recipient.clone()),
            (tampered, recipient.clone()),
            (
                grant(statement.clone(), &authority),
                self::recipient(&other_key),
            ),
        ];
        for (authorization, recipient) in cases {
            let request = test::TestRequest::post()
                .uri(KEY_RELEASE_HTTP_PATH)
                .set_json(KeyReleaseRequest {
                    authorization,
                    recipient,
                })
                .to_request();
            let response = test::call_service(&app, request).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert!(test::read_body(response).await.is_empty());
        }
        for _ in 0..2 {
            let request = test::TestRequest::post()
                .uri(KEY_RELEASE_HTTP_PATH)
                .set_json(KeyReleaseRequest {
                    authorization: grant(statement.clone(), &authority),
                    recipient: recipient.clone(),
                })
                .to_request();
            let response: KeyReleaseResponse = test::call_and_read_body_json(&app, request).await;
            response
                .verify(&statement, &policy.kbs_proof_public_key)
                .unwrap();
            let jwe: kbs_types::Response = serde_json::from_slice(&response.jwe).unwrap();
            let cek = key
                .decrypt(Oaep::new::<Sha256>(), &jwe.encrypted_key)
                .unwrap();
            let aad = jwe.protected.generate_aad().unwrap();
            assert_eq!(
                decrypt_aead(
                    Cipher::aes_256_gcm(),
                    &cek,
                    Some(&jwe.iv),
                    &aad,
                    &jwe.ciphertext,
                    &jwe.tag
                )
                .unwrap(),
                secret
            );
            assert!(other_key
                .decrypt(Oaep::new::<Sha256>(), &jwe.encrypted_key)
                .is_err());
        }
    }
}
