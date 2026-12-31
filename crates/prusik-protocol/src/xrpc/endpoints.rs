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
    SyncListRepos => "com.atproto.sync.listRepos" => public_get()
        .with_family(EndpointFamily::Sync),
    SyncGetLatestCommit => "com.atproto.sync.getLatestCommit" => optional_reader(
        Some("did"),
        NotFoundStyle::AtprotoRepo400,
        F_SPINDLE_LINKABLE_DEFAULT,
    )
        .with_family(EndpointFamily::Sync),
    SyncGetRepoStatus => "com.atproto.sync.getRepoStatus" => optional_reader(
        Some("did"),
        NotFoundStyle::AtprotoRepo400,
        F_SPINDLE_LINKABLE,
    )
        .with_family(EndpointFamily::Sync),
    SyncGetRepo => "com.atproto.sync.getRepo" => optional_reader(
        Some("did"),
        NotFoundStyle::AtprotoRepo400,
        F_LINKABLE_DEFAULT,
    )
        .with_family(EndpointFamily::Sync),
    SyncGetRecord => "com.atproto.sync.getRecord" => optional_reader(
        Some("did"),
        NotFoundStyle::AtprotoRepo400,
        F_LINKABLE_INDEXER,
    )
        .with_family(EndpointFamily::Sync),
    SyncGetBlocks => "com.atproto.sync.getBlocks" => optional_reader(
        Some("did"),
        NotFoundStyle::AtprotoRepo400,
        F_LINKABLE_DEFAULT,
    )
        .with_family(EndpointFamily::Sync),
    SyncListBlobs => "com.atproto.sync.listBlobs" => optional_reader(
        Some("did"),
        NotFoundStyle::AtprotoRepo400,
        F_LINKABLE_INDEXER,
    )
        .with_family(EndpointFamily::Sync),
    SyncGetBlob => "com.atproto.sync.getBlob" => optional_reader(
        Some("did"),
        NotFoundStyle::AtprotoRepo400,
        F_LINKABLE_INDEXER,
    )
        .with_family(EndpointFamily::Sync),

    // ── ATProto Repo queries & mutations ─────────────────────────────────────
    GetRecord => "com.atproto.repo.getRecord" => optional_reader(
        Some("repo"),
        NotFoundStyle::AtprotoRepo400,
        F_SPINDLE_LINKABLE_DEFAULT,
    ),
    ListRecords => "com.atproto.repo.listRecords" => optional_reader(
        Some("repo"),
        NotFoundStyle::AtprotoRepo400,
        F_SPINDLE_LINKABLE_DEFAULT,
    ),
    DescribeRepo => "com.atproto.repo.describeRepo" => optional_reader(
        Some("repo"),
        NotFoundStyle::AtprotoRepo400,
        F_LINKABLE_DEFAULT,
    ),
    CreateRecord => "com.atproto.repo.createRecord" => repo_jwt_post(
        AudiencePolicy::KnotOrRepo,
        NotFoundStyle::AtprotoRepo400,
    ),
    PutRecord => "com.atproto.repo.putRecord" => repo_jwt_post(
        AudiencePolicy::KnotOrRepo,
        NotFoundStyle::AtprotoRepo400,
    ),
    DeleteRecord => "com.atproto.repo.deleteRecord" => repo_jwt_post(
        AudiencePolicy::KnotOrRepo,
        NotFoundStyle::AtprotoRepo400,
    ),
    UploadBlob => "com.atproto.repo.uploadBlob" => repo_jwt_post(
        AudiencePolicy::RepoOnly,
        NotFoundStyle::AtprotoRepo400,
    )
        .with_flags(AccessFlags::LARGE_BODY),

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
    DeleteBranch => "org.tangled.git.deleteBranch" => repo_jwt_post(
        AudiencePolicy::KnotOrRepo,
        NotFoundStyle::Repo404,
    ),
    ReceivePackProbe => "org.tangled.git.receivePack" => repo_jwt_post(
        AudiencePolicy::KnotOrRepo,
        NotFoundStyle::Repo404,
    ),
    UploadPackProbe => "org.tangled.git.uploadPack" => repo_jwt_post(
        AudiencePolicy::KnotOrRepo,
        NotFoundStyle::Repo404,
    )
        .with_flags(F_GIT_UPLOAD_PROBE),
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
    SubmitPatch => "org.tangled.review.submitPatch" => repo_jwt_post(
        AudiencePolicy::KnotOrRepo,
        NotFoundStyle::Repo404,
    ),

    // ── Private Spaces, Leases & Notify ──────────────────────────────────────
    ListSpaces => "org.tangled.space.listSpaces" => knot_jwt_get(F_INDEXER_DEFAULT)
        .with_family(EndpointFamily::Spaces),
    ListRepoOps => "org.tangled.space.listRepoOps" => optional_reader(
        Some("space"),
        NotFoundStyle::Space400,
        F_SPINDLE_LINKABLE_DEFAULT,
    )
        .with_family(EndpointFamily::Spaces),
    RefreshLease => "org.tangled.space.refreshLease" => repo_jwt_post(
        AudiencePolicy::KnotOrRepo,
        NotFoundStyle::Repo404,
    )
        .with_family(EndpointFamily::Spaces),
    RegisterNotify => "org.tangled.space.registerNotify" => knot_jwt_post()
        .with_family(EndpointFamily::Spaces),

    // ── Credentials & Governance ─────────────────────────────────────────────
    ReserveKey => "org.tangled.repo.reserveKey" => knot_jwt_post(),
    MintToken => "org.tangled.repo.mintToken" => repo_jwt_post(
        AudiencePolicy::RepoOnly,
        NotFoundStyle::Repo404,
    ),
    MintLink => "org.tangled.repo.mintLink" => repo_jwt_post(
        AudiencePolicy::KnotOrRepo,
        NotFoundStyle::Repo404,
    ),
    CreateInviteCode => "org.tangled.temp.server.createInviteCode" => admin_post(),
    RedeemInviteCode => "org.tangled.temp.server.redeemInviteCode" => knot_jwt_post()
        .with_family(EndpointFamily::Server),

    // ── Handover & Foster ────────────────────────────────────────────────────
    HandoverRepo => "org.tangled.temp.server.handoverRepo" => admin_post()
        .with_not_found(NotFoundStyle::Repo404),
    CancelHandover => "org.tangled.temp.server.cancelHandover" => admin_post()
        .with_not_found(NotFoundStyle::Repo404),
    RepairHandover => "org.tangled.temp.server.repairHandover" => admin_post()
        .with_not_found(NotFoundStyle::Repo404),
    AckHandover => "org.tangled.temp.server.ackHandover" => body_signed_post()
        .with_not_found(NotFoundStyle::Repo404),
    SeedRepo => "org.tangled.temp.server.seedRepo" => admin_post(),
    FosterUploadBlob => "org.tangled.temp.server.uploadBlob" => admin_post()
        .with_not_found(NotFoundStyle::Repo404)
        .with_flags(AccessFlags::LARGE_BODY),
    ReMintShadow => "org.tangled.temp.server.reMintShadow" => admin_post()
        .with_not_found(NotFoundStyle::Repo404),

    // ── Server-side Reflog Administration ────────────────────────────────────
    ListReflog => "org.tangled.temp.server.listReflog" => admin_get()
        .with_not_found(NotFoundStyle::Repo404),
    RestoreReflog => "org.tangled.temp.server.restoreReflog" => admin_post()
        .with_not_found(NotFoundStyle::Repo404),

    // ── Pull Mirror Administration ───────────────────────────────────────────
    SetPullMirror => "org.tangled.temp.server.setPullMirror" => admin_post()
        .with_not_found(NotFoundStyle::Repo404),
    GetPullMirror => "org.tangled.temp.server.getPullMirror" => admin_get()
        .with_not_found(NotFoundStyle::Repo404),
    DeletePullMirror => "org.tangled.temp.server.deletePullMirror" => admin_post()
        .with_not_found(NotFoundStyle::Repo404),
    SyncPullMirror => "org.tangled.temp.server.syncPullMirror" => admin_post()
        .with_not_found(NotFoundStyle::Repo404),
}

define_outbound! {
    RequestCrawl => Post "com.atproto.sync.requestCrawl",
    ConfirmNotify => Post "org.tangled.space.confirmNotify",
    NotifyWrite => Post "org.tangled.space.notifyWrite",
    NotifyLeaseChanged => Post "org.tangled.knot.notifyLeaseChanged",
    NotifySpaceDeleted => Post "org.tangled.space.notifySpaceDeleted",
    NotifyEvent => Post "org.tangled.event.notifyEvent",
}

// ── Typed outbound XrpcQuery / XrpcProcedure bindings (11 endpoints) ─────────

impl XrpcQuery for DescribeKnot {
    type Params = ();
    type Output = types::DescribeKnotOut;
}

impl XrpcQuery for GetRecord {
    type Params = types::GetRecordParams;
    type Output = types::GetRecordOut;
}

impl XrpcQuery for SyncGetRepo {
    type Params = types::SyncGetRepoParams;
    type Output = Bytes;
}

impl XrpcProcedure for RequestCrawl {
    type Input = types::RequestCrawlInput;
    type Output = types::EmptyObject;
}

impl XrpcProcedure for CreateRecord {
    type Input = types::CreateRecordInput;
    type Output = types::CreateRecordOut;
}

impl XrpcProcedure for DeleteRecord {
    type Input = types::DeleteRecordInput;
    type Output = types::DeleteRecordOut;
}

impl XrpcProcedure for CreateInviteCode {
    type Input = types::CreateInviteCodeInput;
    type Output = types::CreateInviteCodeOut;
}

impl XrpcProcedure for RepairHandover {
    type Input = types::RepairHandoverInput;
    type Output = types::RepairHandoverOut;
}

impl XrpcQuery for ListReflog {
    type Params = types::ListReflogParams;
    type Output = types::ListReflogOut;
}

impl XrpcProcedure for RestoreReflog {
    type Input = types::RestoreReflogInput;
    type Output = types::RestoreReflogOut;
}

impl XrpcProcedure for SetPullMirror {
    type Input = types::SetPullMirrorInput;
    type Output = types::SetPullMirrorOut;
}

impl XrpcQuery for GetPullMirror {
    type Params = types::GetPullMirrorParams;
    type Output = types::GetPullMirrorOut;
}

impl XrpcProcedure for DeletePullMirror {
    type Input = types::DeletePullMirrorInput;
    type Output = types::DeletePullMirrorOut;
}

impl XrpcProcedure for SyncPullMirror {
    type Input = types::SyncPullMirrorInput;
    type Output = types::SyncPullMirrorOut;
}

impl XrpcProcedure for AckHandover {
    type Input = types::AckHandoverInput;
    type Output = types::EmptyObject;
}

impl XrpcProcedure for ConfirmNotify {
    type Input = types::ConfirmNotifyInput;
    type Output = types::ConfirmNotifyOut;
}

impl XrpcProcedure for NotifyEvent {
    type Input = types::NotifyEventInput;
    type Output = types::NotifyEventOutput;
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
    use crate::xrpc::EndpointAuth;

    #[test]
    fn inbound_registry_has_expected_unique_valid_nsids_and_exact_flag_counts() {
        assert_eq!(INBOUND_ENDPOINTS.len(), 62);

        let mut seen = BTreeSet::new();
        for spec in INBOUND_ENDPOINTS {
            assert!(
                Nsid::new(spec.nsid).is_ok(),
                "invalid NSID in registry: {}",
                spec.nsid
            );
            assert!(
                seen.insert(spec.nsid),
                "duplicate NSID in registry: {}",
                spec.nsid
            );
            if spec.flags.contains(AccessFlags::DEFAULT_INDEXER_READ) {
                assert!(
                    spec.flags.contains(AccessFlags::INDEXER_READ),
                    "{} has DEFAULT_INDEXER_READ without INDEXER_READ",
                    spec.nsid
                );
            }
        }

        let count_flag = |flag: AccessFlags| {
            INBOUND_ENDPOINTS
                .iter()
                .filter(|spec| spec.flags.contains(flag))
                .count()
        };
        assert_eq!(count_flag(AccessFlags::SPINDLE_READ), 20);
        assert_eq!(count_flag(AccessFlags::XRPC_LINKABLE), 25);
        assert_eq!(count_flag(AccessFlags::GIT_LINKABLE), 1);
        assert_eq!(count_flag(AccessFlags::INDEXER_READ), 27);
        assert_eq!(count_flag(AccessFlags::DEFAULT_INDEXER_READ), 9);
        assert_eq!(count_flag(AccessFlags::LARGE_BODY), 2);
        assert_eq!(default_indexer_read_lxms().count(), 9);

        let count_auth = |auth: EndpointAuth| {
            INBOUND_ENDPOINTS
                .iter()
                .filter(|spec| spec.auth == auth)
                .count()
        };
        assert_eq!(count_auth(EndpointAuth::Public), 4);
        assert_eq!(count_auth(EndpointAuth::OptionalReader), 26);
        assert_eq!(count_auth(EndpointAuth::RequiredJwt), 18);
        assert_eq!(count_auth(EndpointAuth::AdminJwtOrBasic), 13);
        assert_eq!(count_auth(EndpointAuth::BodySigned), 1);
    }

    #[test]
    fn outbound_nsids_are_valid_and_disjoint_from_inbound() {
        let outbound = [
            RequestCrawl::NSID,
            ConfirmNotify::NSID,
            NotifyWrite::NSID,
            NotifyLeaseChanged::NSID,
            NotifySpaceDeleted::NSID,
            NotifyEvent::NSID,
        ];
        assert_eq!(NotifyEvent::METHOD, XrpcMethod::Post);
        let mut seen = BTreeSet::new();
        for nsid in outbound {
            assert!(Nsid::new(nsid).is_ok(), "invalid outbound NSID: {nsid}");
            assert!(seen.insert(nsid), "duplicate outbound NSID: {nsid}");
            assert!(
                lookup_endpoint(nsid).is_none(),
                "outbound-only NSID {nsid} unexpectedly present in INBOUND_ENDPOINTS"
            );
        }
    }

    #[test]
    fn lookup_inbound_and_predicates_match_methods_and_flags() {
        assert!(lookup_inbound(&Method::GET, DescribeKnot::NSID).is_some());
        assert!(lookup_inbound(&Method::HEAD, DescribeKnot::NSID).is_some());
        assert!(lookup_inbound(&Method::POST, DescribeKnot::NSID).is_none());
        assert!(lookup_inbound(&Method::POST, CreateRepo::NSID).is_some());
        assert!(lookup_inbound(&Method::GET, CreateRepo::NSID).is_none());
        assert!(lookup_inbound(&Method::HEAD, CreateRepo::NSID).is_none());
        assert!(lookup_inbound(&Method::PUT, CreateRepo::NSID).is_none());
        assert!(lookup_inbound(&Method::GET, "org.example.unknown").is_none());
        assert!(lookup_inbound(&Method::HEAD, "org.example.unknown").is_none());

        assert!(is_spindle_read(UploadPackProbe::NSID));
        assert!(is_spindle_read(GitGetTree::NSID));
        assert!(!is_spindle_read(SyncGetRepo::NSID));

        assert!(is_xrpc_linkable(GitGetBlob::NSID));
        assert!(is_xrpc_linkable(ListRepoOps::NSID));
        assert!(!is_xrpc_linkable(UploadPackProbe::NSID));
        assert!(is_git_linkable(UploadPackProbe::NSID));
        assert!(!is_git_linkable(ReceivePackProbe::NSID));

        assert!(is_indexer_read(ListSpaces::NSID));
        assert!(is_indexer_read(GitGetTree::NSID));
        assert!(!is_indexer_read(CreateRepo::NSID));

        assert!(is_large_body_xrpc(
            &Method::POST,
            "/xrpc/com.atproto.repo.uploadBlob"
        ));
        assert!(is_large_body_xrpc(
            &Method::POST,
            "/xrpc/org.tangled.temp.server.uploadBlob"
        ));
        assert!(!is_large_body_xrpc(
            &Method::GET,
            "/xrpc/com.atproto.repo.uploadBlob"
        ));
        assert!(!is_large_body_xrpc(
            &Method::POST,
            "/xrpc/com.atproto.repo.createRecord"
        ));
        assert!(!is_large_body_xrpc(
            &Method::POST,
            "/did:plc:abc/git-receive-pack"
        ));
    }
}
