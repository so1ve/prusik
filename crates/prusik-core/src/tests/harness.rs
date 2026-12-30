use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use bytes::Bytes;
use http::{StatusCode, header};
use prusik_atproto::{K256Signer, mint_service_jwt};
use prusik_atrepo::decode_frame;
use prusik_ports::{
    BoxFuture, Clock, FirehoseFrame, FirehoseHub, FirehoseReplay, HttpClient, NotifyRetryJob,
    NotifyRetryQueue, ObjectStore, PortError, RegistryStore, RepoMetaStore,
};
use prusik_social::COLLABORATOR_COLLECTION;
pub(super) use prusik_testutil::git_fixtures::{
    build_receive_pack_body, build_two_commit_pack, compute_object_oid, make_commit, make_tree,
};
pub(super) use prusik_testutil::{
    ManualClock, MemObjectStore as MemObjects, MemRegistry, MemRepoMetaStore as MemMeta,
    MockHttpClient as MockHttp, SeededEntropy, write_pack_from_objects,
};
use prusik_types::{AccountDid, AdmissionPolicy, ObjectFormat, Oid, RepoDid, Tid};
use serde_json::{Value, json};
use url::Url;

use crate::{CoreBody, CoreRequest, CoreResponse, KnotConfig, KnotPorts, KnotService};

#[derive(Default)]
pub(super) struct MemFirehose {
    pub(super) seq: AtomicI64,
    pub(super) frames: Mutex<Vec<FirehoseFrame>>,
    pub(super) seen: Mutex<HashMap<(RepoDid, Tid), i64>>,
    pub(super) oldest_override: Mutex<Option<i64>>,
}

impl MemFirehose {
    pub(super) fn count(&self) -> usize {
        self.frames.lock().unwrap().len()
    }

    pub(super) fn event_types(&self) -> Vec<String> {
        self.frames
            .lock()
            .unwrap()
            .iter()
            .filter_map(|f| decode_frame(&f.bytes).ok().and_then(|d| d.event_type))
            .collect()
    }
}

impl FirehoseHub for MemFirehose {
    fn deliver_public_frame<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
        frame: Bytes,
    ) -> BoxFuture<'a, Result<i64, PortError>> {
        let mut seen = self.seen.lock().unwrap();
        let seq = if let Some(&existing) = seen.get(&(repo.clone(), *rev)) {
            existing
        } else {
            let next = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
            seen.insert((repo.clone(), *rev), next);
            // Store raw unstamped frame bytes verbatim (matching
            // SqliteFirehoseHub) so `subscribe_replay_frames` is tested for
            // stamping `seq` on replay.
            self.frames.lock().unwrap().push(FirehoseFrame {
                seq: next,
                repo_did: repo.clone(),
                rev: *rev,
                bytes: frame,
            });
            next
        };
        drop(seen);
        Box::pin(async move { Ok(seq) })
    }
}

impl FirehoseReplay for MemFirehose {
    fn latest_seq<'a>(&'a self) -> BoxFuture<'a, Result<i64, PortError>> {
        let s = self.seq.load(Ordering::SeqCst);
        Box::pin(async move { Ok(s) })
    }

    fn oldest_seq<'a>(&'a self) -> BoxFuture<'a, Result<Option<i64>, PortError>> {
        let out = self
            .oldest_override
            .lock()
            .unwrap()
            .or_else(|| self.frames.lock().unwrap().first().map(|f| f.seq));
        Box::pin(async move { Ok(out) })
    }

    fn replay_frames<'a>(
        &'a self,
        after_seq: i64,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<FirehoseFrame>, PortError>> {
        let out: Vec<FirehoseFrame> = self
            .frames
            .lock()
            .unwrap()
            .iter()
            .filter(|f| f.seq > after_seq)
            .take(limit as usize)
            .cloned()
            .collect();
        Box::pin(async move { Ok(out) })
    }
}

#[derive(Default)]
pub(super) struct MemNotifyRetryQueue {
    jobs: Mutex<Vec<NotifyRetryJob>>,
}

impl MemNotifyRetryQueue {
    pub(super) fn jobs(&self) -> Vec<NotifyRetryJob> {
        self.jobs.lock().unwrap().clone()
    }

    pub(super) fn clear(&self) {
        self.jobs.lock().unwrap().clear();
    }
}

impl NotifyRetryQueue for MemNotifyRetryQueue {
    fn enqueue<'a>(&'a self, job: NotifyRetryJob) -> BoxFuture<'a, Result<(), PortError>> {
        self.jobs.lock().unwrap().push(job);
        Box::pin(async { Ok(()) })
    }
}

pub(super) fn body_bytes(resp: &CoreResponse) -> &[u8] {
    resp.body
        .as_bytes()
        .expect("expected buffered CoreBody::Bytes response")
}

pub(super) fn json_body(resp: &CoreResponse) -> Value {
    serde_json::from_slice(body_bytes(resp)).expect("expected JSON response body")
}

pub(super) async fn resolve_body(body: &CoreBody, objects: &dyn ObjectStore) -> Bytes {
    match body {
        CoreBody::Bytes(bytes) => bytes.clone(),
        CoreBody::ObjectRange {
            key,
            offset,
            length,
        } => match (*offset, *length) {
            (Some(start), Some(len)) => objects
                .get_range(key, start..start.saturating_add(len))
                .await
                .unwrap(),
            (None, None) => objects.get(key).await.unwrap().unwrap(),
            (Some(start), None) => {
                let meta = objects.head(key).await.unwrap().unwrap();
                objects.get_range(key, start..meta.size).await.unwrap()
            }
            (None, Some(len)) => objects.get_range(key, 0..len).await.unwrap(),
        },
    }
}

pub(super) struct Harness {
    pub(super) service: KnotService,
    pub(super) objects: Arc<MemObjects>,
    pub(super) firehose: Arc<MemFirehose>,
    pub(super) meta: Arc<MemMeta>,
    pub(super) registry: Arc<MemRegistry>,
    pub(super) http: Arc<MockHttp>,
    pub(super) clock: Arc<ManualClock>,
    pub(super) knot_signer: Arc<K256Signer>,
    pub(super) alice: AccountDid,
    pub(super) alice_signer: K256Signer,
    pub(super) bob: AccountDid,
    pub(super) bob_signer: K256Signer,
    pub(super) now_secs: i64,
}

impl Harness {
    pub(super) fn new() -> Self {
        Self::with_config(|_| {})
    }

    pub(super) fn with_config(configure: impl FnOnce(&mut KnotConfig)) -> Self {
        Self::with_objects_and_config(Arc::new(MemObjects::new()), configure)
    }

    pub(super) fn with_objects_and_config(
        objects: Arc<MemObjects>,
        configure: impl FnOnce(&mut KnotConfig),
    ) -> Self {
        let store = Arc::clone(&objects) as Arc<dyn ObjectStore>;
        Self::with_object_store_and_config(objects, store, configure)
    }

    pub(super) fn with_object_store_and_config(
        objects: Arc<MemObjects>,
        object_store: Arc<dyn ObjectStore>,
        configure: impl FnOnce(&mut KnotConfig),
    ) -> Self {
        let alice = AccountDid::new("did:plc:aliceuser1234567890abcd").unwrap();
        let alice_signer = K256Signer::from_slice(&[11u8; 32]).unwrap();
        let bob = AccountDid::new("did:plc:bobuser1234567890abcdef").unwrap();
        let bob_signer = K256Signer::from_slice(&[22u8; 32]).unwrap();
        let knot_signer = Arc::new(K256Signer::from_slice(&[99u8; 32]).unwrap());

        let http = Arc::new(MockHttp::new());
        http.register_did_actor(
            alice.as_str(),
            "alice.example.com",
            &alice_signer.multikey(),
            Some("https://pds.example.com"),
            None,
        );
        http.register_did_actor(
            bob.as_str(),
            "bob.example.com",
            &bob_signer.multikey(),
            Some("https://pds.example.com"),
            None,
        );

        let now_secs = 1_780_309_900i64;
        let clock = Arc::new(ManualClock::new((now_secs as u64) * 1_000_000));
        let entropy = Arc::new(SeededEntropy::new(7));
        let meta = Arc::new(MemMeta::with_clock(Arc::clone(&clock) as Arc<dyn Clock>));
        let registry = Arc::new(MemRegistry::with_clock(Arc::clone(&clock) as Arc<dyn Clock>));
        let firehose = Arc::new(MemFirehose::default());

        let mut config = KnotConfig::new(
            "knot.example.com",
            Url::parse("https://knot.example.com").unwrap(),
        );
        config.plc_url = "local".to_owned();
        config.default_object_format = ObjectFormat::Sha1;
        config.admission = AdmissionPolicy::Open;
        config.admins = vec![alice.clone()];
        config.contact_email = Some("ops@example.com".to_owned());
        configure(&mut config);

        let service = KnotService::new(
            config,
            KnotPorts {
                objects: object_store,
                meta: Arc::clone(&meta) as Arc<dyn RepoMetaStore>,
                registry: Arc::clone(&registry) as Arc<dyn RegistryStore>,
                firehose: Arc::clone(&firehose) as Arc<dyn FirehoseHub>,
                http: Arc::clone(&http) as Arc<dyn HttpClient>,
                clock: Arc::clone(&clock) as Arc<dyn Clock>,
                entropy,
                signer: Arc::clone(&knot_signer) as Arc<dyn prusik_ports::Signer>,
            },
        )
        .unwrap();

        Self {
            service,
            objects,
            firehose,
            meta,
            registry,
            http,
            clock,
            knot_signer,
            alice,
            alice_signer,
            bob,
            bob_signer,
            now_secs,
        }
    }

    pub(super) fn register_actor(&self, did: &str, handle: &str, signer: &K256Signer) {
        self.http.register_did_actor(
            did,
            handle,
            &signer.multikey(),
            Some("https://pds.example.com"),
            None,
        );
    }

    pub(super) fn register_actor_with_pds(
        &self,
        did: &str,
        handle: &str,
        signer: &K256Signer,
        pds_endpoint: &str,
        knot_endpoint: Option<&str>,
    ) {
        self.http.register_did_actor(
            did,
            handle,
            &signer.multikey(),
            Some(pds_endpoint),
            knot_endpoint,
        );
    }

    pub(super) fn register_indexer(&self, did: &str, signer: &K256Signer, with_service: bool) {
        let services = if with_service {
            let host = did
                .strip_prefix("did:web:")
                .unwrap_or("indexer.example.com");
            json!([{
                "id": "#tangled_indexer",
                "type": "TangledIndexer",
                "serviceEndpoint": format!("https://{host}"),
            }])
        } else {
            json!([])
        };
        self.http.register_did_doc(
            did,
            serde_json::to_vec(&json!({
                "id": did,
                "verificationMethod": [{
                    "id": format!("{did}#atproto"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": signer.multikey(),
                }],
                "service": services,
            }))
            .unwrap(),
        );
    }

    pub(super) async fn resolve_body(&self, body: &CoreBody) -> Bytes {
        resolve_body(body, self.objects.as_ref()).await
    }

    pub(super) fn jwt(
        &self,
        signer: &K256Signer,
        iss: &AccountDid,
        aud: &str,
        lxm: &str,
        jti: &str,
    ) -> String {
        let now = self.clock.now_unix_seconds();
        mint_service_jwt(signer, iss.as_str(), aud, lxm, jti, now, now + 120)
            .unwrap()
            .to_string()
    }

    pub(super) async fn post_xrpc_authed(
        &self,
        lxm: &str,
        payload: &Value,
        signer: &K256Signer,
        iss: &AccountDid,
        aud: &str,
        jti: &str,
    ) -> CoreResponse {
        let tok = self.jwt(signer, iss, aud, lxm, jti);
        self.service
            .handle_http(
                CoreRequest::post(format!("/xrpc/{lxm}"), serde_json::to_vec(payload).unwrap())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
            )
            .await
    }

    pub(super) async fn get_xrpc_authed(
        &self,
        lxm: &str,
        query: Option<&str>,
        signer: &K256Signer,
        iss: &AccountDid,
        aud: &str,
        jti: &str,
    ) -> CoreResponse {
        let tok = self.jwt(signer, iss, aud, lxm, jti);
        let mut req = CoreRequest::get(format!("/xrpc/{lxm}"))
            .with_header(header::AUTHORIZATION, &format!("Bearer {tok}"));
        if let Some(q) = query {
            req = req.with_query(q);
        }
        self.service.handle_http(req).await
    }

    pub(super) async fn create_repo(&self, name: &str, private: bool, jti: &str) -> String {
        let resp = self
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": name,
                    "description": "test repo",
                    "private": private,
                }),
                &self.alice_signer,
                &self.alice,
                self.service.knot_id().as_str(),
                jti,
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK, "body: {:?}", resp.body);
        assert_eq!(
            resp.header_str(&header::CACHE_CONTROL),
            Some("no-store"),
            "authenticated responses must set Cache-Control: no-store"
        );
        json_body(&resp)["did"].as_str().unwrap().to_owned()
    }

    pub(super) async fn add_collaborator(&self, repo_did: &str, subject: &AccountDid, jti: &str) {
        let resp = self
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": repo_did,
                    "collection": COLLABORATOR_COLLECTION,
                    "rkey": subject.as_str(),
                    "record": { "$type": COLLABORATOR_COLLECTION },
                }),
                &self.alice_signer,
                &self.alice,
                repo_did,
                jti,
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK, "body: {:?}", resp.body);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn push_pack(
        &self,
        repo_did: &str,
        old: Oid,
        new: Oid,
        ref_name: &str,
        caps: &str,
        pack: &[u8],
        jti: &str,
    ) -> CoreResponse {
        let body = build_receive_pack_body(old, new, ref_name, caps, pack);
        let tok = self.jwt(
            &self.alice_signer,
            &self.alice,
            repo_did,
            "org.tangled.git.receivePack",
            jti,
        );
        self.service
            .handle_http(
                CoreRequest::post(format!("/{repo_did}/git-receive-pack"), body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
            )
            .await
    }
}

pub(super) fn basic_header(user: &str, pass: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    format!("Basic {encoded}")
}
