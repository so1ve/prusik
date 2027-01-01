//! Single source of truth for all 56 inbound and 6 outbound-only Tangled 1.0 &
//! ATProto XRPC endpoints.

use bytes::Bytes;

use super::{
    AccessFlags, AudiencePolicy, EndpointFamily, EndpointSpec, InboundEndpoint, NotFoundStyle,
    XrpcEndpoint, XrpcMethod, XrpcProcedure, XrpcQuery, types,
};

/// Knot-level membership record collection (`org.tangled.knot.member`).
pub const KNOT_MEMBER_COLLECTION: &str = "org.tangled.knot.member";

/// Knot-level account blocklist collection (`org.tangled.knot.block`).
pub const KNOT_BLOCK_COLLECTION: &str = "org.tangled.knot.block";

/// Repository declaration collection on the owner's PDS
/// (`org.tangled.repo.declaration`).
pub const REPO_DECLARATION_COLLECTION: &str = "org.tangled.repo.declaration";

macro_rules! define_inbound {
    ($(
        $(#[$meta:meta])*
        $name:ident => $nsid:literal => $ctor:ident($($arg:expr),* $(,)?) $(.$mod_fn:ident($mod_arg:expr $(,)?))*
    ),* $(,)?) => {
        $(
            $(#[$meta])*
            #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
            pub struct $name;

            impl XrpcEndpoint for $name {
                const NSID: &'static str = $nsid;
                const METHOD: XrpcMethod = <Self as InboundEndpoint>::SPEC.method;
            }

            impl InboundEndpoint for $name {
                const SPEC: EndpointSpec = EndpointSpec::$ctor($nsid $(, $arg)*)
                    $(.$mod_fn($mod_arg))*;
            }
        )*

        /// Complete canonical registry of all 56 inbound Tangled 1.0 & ATProto
        /// XRPC endpoints hosted by a knot.
        pub const INBOUND_ENDPOINTS: &[EndpointSpec] = &[
            $(<$name as InboundEndpoint>::SPEC,)*
        ];
    };
}

macro_rules! define_outbound {
    ($(
        $(#[$meta:meta])*
        $name:ident => $method:ident $nsid:literal
    ),* $(,)?) => {
        $(
            $(#[$meta])*
            #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
            pub struct $name;

            impl XrpcEndpoint for $name {
                const NSID: &'static str = $nsid;
                const METHOD: XrpcMethod = XrpcMethod::$method;
            }
        )*
    };
}

const F_LINKABLE_INDEXER: AccessFlags = AccessFlags::XRPC_LINKABLE.union(AccessFlags::INDEXER_READ);

const F_LINKABLE_DEFAULT: AccessFlags = F_LINKABLE_INDEXER.union(AccessFlags::DEFAULT_INDEXER_READ);

const F_SPINDLE_LINKABLE: AccessFlags = F_LINKABLE_INDEXER.union(AccessFlags::SPINDLE_READ);

const F_SPINDLE_LINKABLE_DEFAULT: AccessFlags = F_LINKABLE_DEFAULT.union(AccessFlags::SPINDLE_READ);

const F_INDEXER_DEFAULT: AccessFlags =
    AccessFlags::INDEXER_READ.union(AccessFlags::DEFAULT_INDEXER_READ);

const F_GIT_UPLOAD_PROBE: AccessFlags = F_INDEXER_DEFAULT
    .union(AccessFlags::SPINDLE_READ)
    .union(AccessFlags::GIT_LINKABLE);

define_inbound! {
    // ── Discovery & identity (Public) ────────────────────────────────────────
    DescribeKnot => "org.tangled.knot.describeKnot" => public_get(),
    DescribeServer => "com.atproto.server.describeServer" => public_get(),
    ResolveHandle => "com.atproto.identity.resolveHandle" => public_get(),

    // ── ATProto Sync queries ─────────────────────────────────────────────────
    SyncListRepos => "com.atproto.sync.listRepos" => public_get().with_family(EndpointFamily::Sync),
    SyncGetLatestCommit => "com.atproto.sync.getLatestCommit" => sync_reader(F_SPINDLE_LINKABLE_DEFAULT),
    SyncGetRepoStatus => "com.atproto.sync.getRepoStatus" => sync_reader(F_SPINDLE_LINKABLE),
    SyncGetRepo => "com.atproto.sync.getRepo" => sync_reader(F_LINKABLE_DEFAULT),
    SyncGetRecord => "com.atproto.sync.getRecord" => sync_reader(F_LINKABLE_INDEXER),
    SyncGetBlocks => "com.atproto.sync.getBlocks" => sync_reader(F_LINKABLE_DEFAULT),
    SyncListBlobs => "com.atproto.sync.listBlobs" => sync_reader(F_LINKABLE_INDEXER),
    SyncGetBlob => "com.atproto.sync.getBlob" => sync_reader(F_LINKABLE_INDEXER),

    // ── ATProto Repo queries & mutations ─────────────────────────────────────
    GetRecord => "com.atproto.repo.getRecord" => atproto_reader(F_SPINDLE_LINKABLE_DEFAULT),
    ListRecords => "com.atproto.repo.listRecords" => atproto_reader(F_SPINDLE_LINKABLE_DEFAULT),
    DescribeRepo => "com.atproto.repo.describeRepo" => atproto_reader(F_LINKABLE_DEFAULT),
    CreateRecord => "com.atproto.repo.createRecord" => atproto_post(),
    PutRecord => "com.atproto.repo.putRecord" => atproto_post(),
    DeleteRecord => "com.atproto.repo.deleteRecord" => atproto_post(),
    UploadBlob => "com.atproto.repo.uploadBlob" => repo_jwt_post(
        AudiencePolicy::RepoOnly,
        NotFoundStyle::AtprotoRepo400,
    ).with_flags(AccessFlags::LARGE_BODY),

    // ── Repo lifecycle & Git auth probes ─────────────────────────────────────
    CreateRepo => "org.tangled.repo.createRepo" => knot_jwt_post(),
    DeleteRepo => "org.tangled.repo.deleteRepo" => repo_jwt_post(
        AudiencePolicy::KnotOrRepo,
        NotFoundStyle::None,
    ),
    SetDefaultBranch => "org.tangled.git.setDefaultBranch" => repo_jwt_post(
        AudiencePolicy::RepoOnly,
        NotFoundStyle::Repo404,
    ),
    DeleteBranch => "org.tangled.git.deleteBranch" => repo_post(),
    ReceivePackProbe => "org.tangled.git.receivePack" => repo_post(),
    UploadPackProbe => "org.tangled.git.uploadPack" => repo_post().with_flags(F_GIT_UPLOAD_PROBE),
    GetImportStatus => "org.tangled.repo.getImportStatus" => optional_reader(
        Some("repo"),
        NotFoundStyle::Repo404,
        AccessFlags::NONE,
    ),

    // ── All 13 Git Read XRPC queries ─────────────────────────────────────────
    GitGetTree => "org.tangled.git.getTree" => git_read(),
    GitListCommits => "org.tangled.git.listCommits" => git_read(),
    GitListBranches => "org.tangled.git.listBranches" => git_read(),
    GitGetBranch => "org.tangled.git.getBranch" => git_read(),
    GitListTags => "org.tangled.git.listTags" => git_read(),
    GitGetTag => "org.tangled.git.getTag" => git_read(),
    GitGetBlob => "org.tangled.git.getBlob" => git_read(),
    GitGetEntry => "org.tangled.git.getEntry" => git_read(),
    GitGetBlame => "org.tangled.git.getBlame" => git_read(),
    GitGetDiff => "org.tangled.git.getDiff" => git_read(),
    GitGetArchive => "org.tangled.git.getArchive" => git_read(),
    GitListLanguages => "org.tangled.git.listLanguages" => git_read(),
    GitListRefs => "org.tangled.git.listRefs" => git_read(),

    // ── Social record versions & review patches ──────────────────────────────
    ListRecordVersions => "org.tangled.repo.listRecordVersions" => optional_reader(
        None,
        NotFoundStyle::Repo404,
        F_SPINDLE_LINKABLE,
    ),
    SubmitPatch => "org.tangled.review.submitPatch" => repo_post(),

    // ── Private Spaces, Leases & Notify ──────────────────────────────────────
    ListSpaces => "org.tangled.space.listSpaces" => knot_jwt_get(F_INDEXER_DEFAULT)
        .with_family(EndpointFamily::Spaces),
    ListRepoOps => "org.tangled.space.listRepoOps" => optional_reader(
        Some("space"),
        NotFoundStyle::Space400,
        F_SPINDLE_LINKABLE_DEFAULT,
    ).with_family(EndpointFamily::Spaces),
    RefreshLease => "org.tangled.space.refreshLease" => repo_post()
        .with_family(EndpointFamily::Spaces),
    RegisterNotify => "org.tangled.space.registerNotify" => knot_jwt_post()
        .with_family(EndpointFamily::Spaces),

    // ── Credentials & Governance ─────────────────────────────────────────────
    ReserveKey => "org.tangled.repo.reserveKey" => knot_jwt_post(),
    MintToken => "org.tangled.repo.mintToken" => repo_jwt_post(
        AudiencePolicy::RepoOnly,
        NotFoundStyle::Repo404,
    ),
    MintLink => "org.tangled.repo.mintLink" => repo_post(),
    CreateInviteCode => "org.tangled.temp.server.createInviteCode" => admin_post(),
    RedeemInviteCode => "org.tangled.temp.server.redeemInviteCode" => knot_jwt_post()
        .with_family(EndpointFamily::Server),

    // ── Handover & Foster ────────────────────────────────────────────────────
    HandoverRepo => "org.tangled.temp.server.handoverRepo" => admin_repo_post(),
    CancelHandover => "org.tangled.temp.server.cancelHandover" => admin_repo_post(),
    RepairHandover => "org.tangled.temp.server.repairHandover" => admin_repo_post(),
    AckHandover => "org.tangled.temp.server.ackHandover" => body_signed_post()
        .with_not_found(NotFoundStyle::Repo404),
    SeedRepo => "org.tangled.temp.server.seedRepo" => admin_post(),
    FosterUploadBlob => "org.tangled.temp.server.uploadBlob" => admin_repo_post()
        .with_flags(AccessFlags::LARGE_BODY),
    ReMintShadow => "org.tangled.temp.server.reMintShadow" => admin_repo_post(),

    // ── Server-side Reflog & Pull Mirror Administration ──────────────────────
    ListReflog => "org.tangled.temp.server.listReflog" => admin_repo_get(),
    RestoreReflog => "org.tangled.temp.server.restoreReflog" => admin_repo_post(),
    SetPullMirror => "org.tangled.temp.server.setPullMirror" => admin_repo_post(),
    GetPullMirror => "org.tangled.temp.server.getPullMirror" => admin_repo_get(),
    DeletePullMirror => "org.tangled.temp.server.deletePullMirror" => admin_repo_post(),
    SyncPullMirror => "org.tangled.temp.server.syncPullMirror" => admin_repo_post(),
}

define_outbound! {
    RequestCrawl => Post "com.atproto.sync.requestCrawl",
    ConfirmNotify => Post "org.tangled.space.confirmNotify",
    NotifyWrite => Post "org.tangled.space.notifyWrite",
    NotifyLeaseChanged => Post "org.tangled.knot.notifyLeaseChanged",
    NotifySpaceDeleted => Post "org.tangled.space.notifySpaceDeleted",
    NotifyEvent => Post "org.tangled.event.notifyEvent",
}

macro_rules! bind_xrpc {
    ($(query $q:ident($qp:ty) -> $qo:ty;)* $(proc $p:ident($pi:ty) -> $po:ty;)*) => {
        $(impl XrpcQuery for $q { type Params = $qp; type Output = $qo; })*
        $(impl XrpcProcedure for $p { type Input = $pi; type Output = $po; })*
    };
}

bind_xrpc! {
    query DescribeKnot(()) -> types::DescribeKnotOut;
    query GetRecord(types::GetRecordParams) -> types::GetRecordOut;
    query SyncGetRepo(types::SyncGetRepoParams) -> Bytes;
    query ListReflog(types::ListReflogParams) -> types::ListReflogOut;
    query GetPullMirror(types::GetPullMirrorParams) -> types::GetPullMirrorOut;

    proc RequestCrawl(types::RequestCrawlInput) -> types::EmptyObject;
    proc CreateRecord(types::CreateRecordInput) -> types::CreateRecordOut;
    proc DeleteRecord(types::DeleteRecordInput) -> types::DeleteRecordOut;
    proc CreateInviteCode(types::CreateInviteCodeInput) -> types::CreateInviteCodeOut;
    proc RepairHandover(types::RepairHandoverInput) -> types::RepairHandoverOut;
    proc RestoreReflog(types::RestoreReflogInput) -> types::RestoreReflogOut;
    proc SetPullMirror(types::SetPullMirrorInput) -> types::SetPullMirrorOut;
    proc DeletePullMirror(types::DeletePullMirrorInput) -> types::DeletePullMirrorOut;
    proc SyncPullMirror(types::SyncPullMirrorInput) -> types::SyncPullMirrorOut;
    proc AckHandover(types::AckHandoverInput) -> types::EmptyObject;
    proc ConfirmNotify(types::ConfirmNotifyInput) -> types::ConfirmNotifyOut;
    proc NotifyEvent(types::NotifyEventInput) -> types::NotifyEventOutput;
}

// ── Derived registry lookups & flag predicates ───────────────────────────────

/// Looks up an inbound endpoint specification by its canonical NSID.
pub fn lookup_endpoint(nsid: &str) -> Option<&'static EndpointSpec> {
    INBOUND_ENDPOINTS.iter().find(|spec| spec.nsid == nsid)
}

/// Looks up an inbound endpoint specification matching both HTTP `method` and
/// `nsid`.
pub fn lookup_inbound(method: &http::Method, nsid: &str) -> Option<&'static EndpointSpec> {
    lookup_endpoint(nsid).filter(|spec| spec.method.matches(method))
}

/// Returns `true` when `nsid` is one of the 20 read methods a repository's
/// named spindle may invoke on a private repository.
pub fn is_spindle_read(nsid: &str) -> bool {
    lookup_endpoint(nsid).is_some_and(|spec| spec.flags.contains(AccessFlags::SPINDLE_READ))
}

/// Returns `true` when `nsid` is one of the 25 read XRPC methods eligible for
/// `org.tangled.repo.mintLink` signed URLs.
pub fn is_xrpc_linkable(nsid: &str) -> bool {
    lookup_endpoint(nsid).is_some_and(|spec| spec.flags.contains(AccessFlags::XRPC_LINKABLE))
}

/// Returns `true` when `nsid` is eligible for a `mintLink` Git read credential
/// (`org.tangled.git.uploadPack`).
pub fn is_git_linkable(nsid: &str) -> bool {
    lookup_endpoint(nsid).is_some_and(|spec| spec.flags.contains(AccessFlags::GIT_LINKABLE))
}

/// Returns `true` when `nsid` is one of the 27 read-only methods permitted in
/// an `org.tangled.space.indexer.allow` record's `lxm` list.
pub fn is_indexer_read(nsid: &str) -> bool {
    lookup_endpoint(nsid).is_some_and(|spec| spec.flags.contains(AccessFlags::INDEXER_READ))
}

/// Returns `true` when `(method, path)` targets a large-payload XRPC upload
/// endpoint (`POST /xrpc/com.atproto.repo.uploadBlob` or
/// `POST /xrpc/org.tangled.temp.server.uploadBlob`).
pub fn is_large_body_xrpc(method: &http::Method, path: &str) -> bool {
    path.strip_prefix("/xrpc/")
        .and_then(|nsid| lookup_inbound(method, nsid))
        .is_some_and(|spec| spec.flags.contains(AccessFlags::LARGE_BODY))
}

/// Iterates over the 9 default read `lxm` NSIDs seeded into
/// `org.tangled.space.indexer.allow` for new private repositories.
pub fn default_indexer_read_lxms() -> impl Iterator<Item = &'static str> {
    INBOUND_ENDPOINTS
        .iter()
        .filter(|spec| spec.flags.contains(AccessFlags::DEFAULT_INDEXER_READ))
        .map(|spec| spec.nsid)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use http::Method;
    use prusik_types::Nsid;

    use super::*;

    #[test]
    fn registry_invariants_and_lookup_predicates() {
        let mut seen = BTreeSet::new();
        for spec in INBOUND_ENDPOINTS {
            assert!(Nsid::new(spec.nsid).is_ok(), "{}", spec.nsid);
            assert!(seen.insert(spec.nsid), "duplicate {}", spec.nsid);
            if spec.flags.contains(AccessFlags::DEFAULT_INDEXER_READ) {
                assert!(
                    spec.flags.contains(AccessFlags::INDEXER_READ),
                    "{}",
                    spec.nsid
                );
            }
        }

        assert_eq!(default_indexer_read_lxms().count(), 9);

        let mut out_seen = BTreeSet::new();
        for nsid in [
            RequestCrawl::NSID,
            ConfirmNotify::NSID,
            NotifyWrite::NSID,
            NotifyLeaseChanged::NSID,
            NotifySpaceDeleted::NSID,
            NotifyEvent::NSID,
        ] {
            assert!(
                Nsid::new(nsid).is_ok() && out_seen.insert(nsid) && lookup_endpoint(nsid).is_none()
            );
        }

        for (method, nsid, ok) in [
            (Method::GET, DescribeKnot::NSID, true),
            (Method::HEAD, DescribeKnot::NSID, true),
            (Method::POST, DescribeKnot::NSID, false),
            (Method::POST, CreateRepo::NSID, true),
            (Method::GET, CreateRepo::NSID, false),
            (Method::PUT, CreateRepo::NSID, false),
            (Method::GET, "org.example.unknown", false),
        ] {
            assert_eq!(
                lookup_inbound(&method, nsid).is_some(),
                ok,
                "{method} {nsid}"
            );
        }

        assert!(is_spindle_read(UploadPackProbe::NSID) && is_spindle_read(GitGetTree::NSID));
        assert!(!is_spindle_read(SyncGetRepo::NSID));
        assert!(is_xrpc_linkable(GitGetBlob::NSID) && is_xrpc_linkable(ListRepoOps::NSID));
        assert!(!is_xrpc_linkable(UploadPackProbe::NSID));
        assert!(is_git_linkable(UploadPackProbe::NSID) && !is_git_linkable(ReceivePackProbe::NSID));
        assert!(is_indexer_read(ListSpaces::NSID) && !is_indexer_read(CreateRepo::NSID));

        for (method, path, ok) in [
            (Method::POST, "/xrpc/com.atproto.repo.uploadBlob", true),
            (
                Method::POST,
                "/xrpc/org.tangled.temp.server.uploadBlob",
                true,
            ),
            (Method::GET, "/xrpc/com.atproto.repo.uploadBlob", false),
            (Method::POST, "/xrpc/com.atproto.repo.createRecord", false),
            (Method::POST, "/did:plc:abc/git-receive-pack", false),
        ] {
            assert_eq!(is_large_body_xrpc(&method, path), ok, "{method} {path}");
        }
    }
}
