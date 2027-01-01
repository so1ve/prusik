use http::{StatusCode, header};
use prusik_atproto::K256Signer;
use prusik_testutil::git_fixtures::{
    build_receive_pack_body, compute_object_oid, make_commit, make_tree,
};
use prusik_testutil::write_pack_from_objects;
use prusik_types::{ObjectFormat, ObjectKind, Oid};

use crate::common::LiveKnot;

pub fn make_single_file_commit(
    fmt: ObjectFormat,
    path: &str,
    content: &[u8],
    parents: &[Oid],
    timestamp: i64,
    msg: &str,
) -> (Oid, Oid, Vec<u8>) {
    let blob_oid = compute_object_oid(fmt, ObjectKind::Blob, content);
    let tree = make_tree(&[("100644", path, blob_oid)]);
    let tree_oid = compute_object_oid(fmt, ObjectKind::Tree, &tree);
    let commit = make_commit(tree_oid, parents, timestamp, msg);
    let commit_oid = compute_object_oid(fmt, ObjectKind::Commit, &commit);

    let (pack, _) = write_pack_from_objects(
        fmt,
        &[
            (ObjectKind::Blob, content),
            (ObjectKind::Tree, tree.as_slice()),
            (ObjectKind::Commit, commit.as_slice()),
        ],
    );

    (blob_oid, commit_oid, pack.to_vec())
}

pub async fn push_pack_http(
    live: &LiveKnot,
    repo_did: &str,
    owner: (&str, &K256Signer),
    update: (Oid, Oid, &str),
    pack_bytes: &[u8],
) {
    let (owner_did, owner_signer) = owner;
    let (old_oid, new_oid, ref_name) = update;

    let tok = live.jwt(
        owner_signer,
        owner_did,
        repo_did,
        "org.tangled.git.receivePack",
    );
    let body = build_receive_pack_body(
        old_oid,
        new_oid,
        ref_name,
        "report-status ofs-delta",
        pack_bytes,
    );

    let resp = live
        .http
        .post(format!("{}{repo_did}/git-receive-pack", live.base_url))
        .bearer_auth(&tok)
        .header(
            header::CONTENT_TYPE,
            "application/x-git-receive-pack-request",
        )
        .body(body)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);

    let text = resp.text().await.unwrap();
    assert!(
        text.contains("unpack ok") && text.contains(&format!("ok {ref_name}")),
        "push failed: {text}"
    );
}
