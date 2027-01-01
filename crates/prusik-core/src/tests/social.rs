use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use futures::executor::block_on;
use http::{Method, StatusCode, header};
use prusik_atproto::K256Signer;
use prusik_ports::{PortError, SocialIndexEntry, StoredRecord};
use prusik_types::{AccountDid, RecordBody, RepoDid};
use serde_json::json;

use super::harness::*;
use crate::social::{TICKET_COLLECTION, ticket_collection};

#[test]
fn configured_knot_admin_moderates_non_owned_repo_and_uploads_blobs() {
    block_on(async {
        let carol_signer = K256Signer::from_slice(&[33u8; 32]).unwrap();
        let carol = AccountDid::new("did:plc:caroladmin1234567890abcd").unwrap();
        let carol_cfg = carol.clone();
        let h = Harness::with_config(move |cfg| cfg.admins.push(carol_cfg));
        h.register_actor(carol.as_str(), "carol.example.com", &carol_signer);
        let carol_actor = (&carol_signer, &carol);

        let repo_did = h.create_repo("admin-mod", false).await;
        let cj = ok_json(&h.create_ticket(h.bob(), &repo_did, "Bob's ticket").await);
        let cid = cj["cid"].as_str().unwrap().to_owned();
        let rkey = cj["uri"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned();

        let put_body = json!({
            "repo": repo_did,
            "collection": TICKET_COLLECTION,
            "rkey": rkey,
            "swapRecord": cid,
            "record": { "$type": TICKET_COLLECTION, "title": "Bob's ticket", "state": "closed", "assignees": [h.alice.as_str()] }
        });

        let closed_cid = ok_json(
            &h.post_xrpc(
                carol_actor,
                &repo_did,
                "com.atproto.repo.putRecord",
                &put_body,
            )
            .await,
        )["cid"]
            .as_str()
            .unwrap()
            .to_owned();

        let del_body = json!({ "repo": repo_did, "collection": TICKET_COLLECTION, "rkey": rkey, "swapRecord": closed_cid });
        assert_ok(
            &h.post_xrpc(
                carol_actor,
                &repo_did,
                "com.atproto.repo.deleteRecord",
                &del_body,
            )
            .await,
        );

        let priv_did = h.create_repo("admin-priv", true).await;
        let auth = h.bearer(carol_actor, &priv_did, "com.atproto.repo.uploadBlob");
        let hdrs = [
            (header::AUTHORIZATION, auth.as_str()),
            (header::CONTENT_TYPE, "text/plain"),
        ];

        assert_ok(
            &h.req(
                Method::POST,
                "/xrpc/com.atproto.repo.uploadBlob",
                None,
                &hdrs,
                &b"admin-blob"[..],
            )
            .await,
        );
    });
}

#[test]
fn transient_registry_blocklist_and_member_errors_fail_closed_on_social_writes() {
    block_on(async {
        let h = Harness::new();
        let repo_did = h.create_repo("fail-closed-social", false).await;

        h.registry.reset_is_blocked_calls();
        h.registry.set_fail_is_blocked_from_call(Some(1));
        assert!(
            h.create_ticket(h.bob(), &repo_did, "blocked")
                .await
                .status
                .is_server_error()
        );

        h.registry.set_fail_is_blocked_from_call(None);

        h.registry.set_fail_is_member(true);
        assert!(
            h.create_ticket(h.bob(), &repo_did, "member")
                .await
                .status
                .is_server_error()
        );

        h.registry.set_fail_is_member(false);

        let q = format!("repo={repo_did}&collection={TICKET_COLLECTION}");
        let list = ok_json(&h.get("/xrpc/com.atproto.repo.listRecords", Some(&q)).await);
        assert!(list["records"].as_array().unwrap().is_empty());

        assert_ok(&h.create_ticket(h.bob(), &repo_did, "ok").await);
    });
}

#[test]
fn list_record_versions_tracks_edits_tombstones_pagination_and_validation() {
    block_on(async {
        let h = Harness::new();
        let did_str = h.create_repo("version-chain", false).await;
        let repo_did = RepoDid::new(&did_str).unwrap();
        let enc = |s: &str| {
            percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
        };
        let manifest_uri = format!("at://{did_str}/org.tangled.repo.manifest/self");
        let enc_manifest = enc(&manifest_uri);
        let list_vers = |q: String| {
            let h = &h;

            async move {
                h.get("/xrpc/org.tangled.repo.listRecordVersions", Some(&q))
                    .await
            }
        };

        // 1. Fresh repo has manifest v1.
        let v1 = ok_json(&list_vers(format!("uri={enc_manifest}&limit=500&cursor=0")).await);
        assert_eq!(v1["uri"], manifest_uri);
        assert_eq!(v1["total"], 1);
        assert!(v1.get("cursor").is_none());

        let v1_cid = v1["versions"][0]["cid"].as_str().unwrap().to_owned();
        assert_eq!(v1["versions"][0]["editor"], h.alice.as_str());
        assert_eq!(v1["versions"][0]["changeId"].as_str().unwrap().len(), 40);

        // 2. Edit manifest returns x-tngl-change; identical no-op omits it;
        //    asc/desc pagination works.
        let m_v2 = json!({
            "$type": "org.tangled.repo.manifest",
            "declaration": { "$type": "org.tangled.repo.manifest#declaration", "owner": h.alice.as_str(), "name": "version-chain" },
            "description": "Updated",
            "topics": ["tangled", "knot"],
            "contributionPolicy": "anyone",
            "visibility": "public",
        });

        let put_m = |swap: &str| json!({ "repo": did_str, "collection": "org.tangled.repo.manifest", "rkey": "self", "swapRecord": swap, "record": m_v2 });
        let pj = ok_json(
            &h.alice_post(&did_str, "com.atproto.repo.putRecord", &put_m(&v1_cid))
                .await,
        );
        let v2_cid = pj["cid"].as_str().unwrap().to_owned();
        let v2_chg = pj["x-tngl-change"].as_str().unwrap().to_owned();
        assert_ne!(v1_cid, v2_cid);

        let noop = ok_json(
            &h.alice_post(&did_str, "com.atproto.repo.putRecord", &put_m(&v2_cid))
                .await,
        );
        assert!(noop.get("x-tngl-change").is_none());

        let asc = ok_json(&list_vers(format!("uri={enc_manifest}&limit=1&cursor=0")).await);
        assert_eq!(
            (
                asc["total"].as_u64(),
                asc["cursor"].as_str(),
                asc["versions"][0]["cid"].as_str()
            ),
            (Some(2), Some("1"), Some(v1_cid.as_str()))
        );

        let desc = ok_json(&list_vers(format!("uri={enc_manifest}&order=desc&limit=1")).await);
        assert_eq!(
            (
                desc["versions"][0]["cid"].as_str(),
                desc["versions"][0]["changeId"].as_str()
            ),
            (Some(v2_cid.as_str()), Some(v2_chg.as_str()))
        );

        // 3. Historical v1 block servable via sync.getBlocks.
        let bq = format!("did={did_str}&cids={v1_cid}&cids={v2_cid}");
        let blocks = h.get("/xrpc/com.atproto.sync.getBlocks", Some(&bq)).await;
        assert_ok(&blocks);

        let car = prusik_atproto::repo::decode_car(body_bytes(&blocks)).unwrap();
        for c in [&v1_cid, &v2_cid] {
            let parsed: prusik_atproto::repo::Cid = c.parse().unwrap();
            assert!(car.blocks.iter().any(|(bc, _)| bc == &parsed));
        }

        // 4. Ticket create -> erase tombstone omits cid.
        let tc = ok_json(&h.create_ticket(h.bob(), &did_str, "v1").await);
        let t_uri = tc["uri"].as_str().unwrap().to_owned();
        let t_v1 = tc["cid"].as_str().unwrap().to_owned();
        let t_rkey = t_uri.rsplit('/').next().unwrap();
        let del_body = json!({ "repo": did_str, "collection": TICKET_COLLECTION, "rkey": t_rkey, "swapRecord": t_v1 });
        let del = ok_json(
            &h.alice_post(&did_str, "com.atproto.repo.deleteRecord", &del_body)
                .await,
        );
        let tv = ok_json(&list_vers(format!("uri={}", enc(&t_uri))).await);
        assert_eq!(tv["total"], 2);
        assert_eq!(tv["versions"][0]["cid"], t_v1);
        assert_eq!(tv["versions"][0]["editor"], h.bob.as_str());
        assert!(tv["versions"][1].get("cid").is_none());
        assert_eq!(tv["versions"][1]["editor"], h.alice.as_str());
        assert_eq!(tv["versions"][1]["changeId"], del["x-tngl-change"]);

        // 5. Validation errors (400) & 404 masking (missing, private anon,
        //    empty history).
        let priv_did = h.create_repo("version-priv", true).await;

        let cases = [
            (
                format!("uri=at://{did_str}/org.tangled.git.refs/self"),
                StatusCode::BAD_REQUEST,
            ),
            (
                format!("uri={enc_manifest}&order=sideways"),
                StatusCode::BAD_REQUEST,
            ),
            (
                format!("uri={enc_manifest}&limit=-5"),
                StatusCode::BAD_REQUEST,
            ),
            (
                format!("uri=at://{did_str}/{TICKET_COLLECTION}/nonexistent"),
                StatusCode::NOT_FOUND,
            ),
            (
                format!("uri=at://{priv_did}/org.tangled.repo.manifest/self"),
                StatusCode::NOT_FOUND,
            ),
        ];

        for (q, expected) in cases {
            assert_status(&list_vers(q).await, expected);
        }

        h.meta.with_repo_session(&repo_did, |s| {
            s.exec("DELETE FROM record_versions", &[]).unwrap();
        });
        assert_status(
            &list_vers(format!("uri={enc_manifest}")).await,
            StatusCode::NOT_FOUND,
        );
    });
}

#[test]
fn ticket_create_retries_on_concurrent_invalid_swap_without_masking_explicit_swap_errors() {
    block_on(async {
        let (h, fault_meta) = Harness::with_fault_meta(|_| {});
        let repo_did = h.create_repo("ticket-retry", false).await;

        let remaining = Arc::new(AtomicUsize::new(2));
        let rem_c = Arc::clone(&remaining);
        let alice = h.alice.clone();

        fault_meta.set_commit_records_hook(move |inner, repo, tx| {
            let write = tx.writes.first()?;
            if write.collection.as_str() != TICKET_COLLECTION
                || rem_c
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_err()
            {
                return None;
            }

            let body = RecordBody::from_cbor(&format!("racer-{}", write.rkey)).unwrap();
            let cid = body.cid();
            let rec = StoredRecord {
                collection: ticket_collection(),
                rkey: write.rkey.clone(),
                cid,
                body: Bytes::from(body.into_bytes()),
            };
            let idx = SocialIndexEntry {
                collection: ticket_collection(),
                rkey: write.rkey.clone(),
                author: alice.clone(),
                parent: None,
                erased: false,
            };
            inner.put_record(repo, &rec, Some(&idx));

            Some(PortError::InvalidSwap {
                uri: format!("at://{repo}/{TICKET_COLLECTION}/{}", write.rkey),
                current_cid: cid,
                message: "concurrent ticket insert".to_owned(),
            })
        });

        let created = ok_json(&h.create_ticket(h.bob(), &repo_did, "raced").await);
        assert!(created["uri"].as_str().unwrap().ends_with("/3"));

        remaining.store(10, Ordering::SeqCst);
        assert_err(
            &h.create_ticket(h.bob(), &repo_did, "exhaust").await,
            StatusCode::CONFLICT,
            "InvalidSwap",
        );

        remaining.store(0, Ordering::SeqCst);
        let stale = RecordBody::from_cbor(&"stale-cid")
            .unwrap()
            .cid()
            .to_string();
        let bad_put = json!({ "repo": repo_did, "collection": TICKET_COLLECTION, "rkey": "3", "swapRecord": stale, "record": { "$type": TICKET_COLLECTION, "title": "stale" } });

        assert_err(
            &h.bob_post(&repo_did, "com.atproto.repo.putRecord", &bad_put)
                .await,
            StatusCode::CONFLICT,
            "InvalidSwap",
        );
    });
}
