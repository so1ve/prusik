# Changelog

All notable changes to this project will be documented in this file.
## [0.1.0] - 2026-12-31

### Features

- **types,ports**: Add core domain types and async port abstractions ([`1f31b46`](https://tangled.org/so1ve.dev/prusik/commit/1f31b463c7494f3fc8686a83fd150332f9bc33fc))
- **atproto,atrepo**: Add ATProto MST, CAR, firehose frames, PLC, and Service JWT ([`f0b079d`](https://tangled.org/so1ve.dev/prusik/commit/f0b079d5a9034c2ab274411809606c8751fc179b))
- **git**: Add SHA-1/SHA-256 packfile engine, partial clone filters, LSM compaction, and remote HTTP fetch ([`bb7a887`](https://tangled.org/so1ve.dev/prusik/commit/bb7a887a2ceaa4567801199319a05070f9220e38))
- **reads,social,lfs**: Add Tangled Git read views, social ACL rules, and Git LFS batch API ([`3f809f3`](https://tangled.org/so1ve.dev/prusik/commit/3f809f387a7310bb64373436a7eaf2cddde8d210))
- **core**: Add cloud-agnostic Tangled 1.0 protocol orchestrator ([`df29160`](https://tangled.org/so1ve.dev/prusik/commit/df29160dd1665198e1c604643a8618598193a4bd))
- **native,server**: Add SQLite/object_store adapter, Axum HTTP/WS server, compute offload, and E2E tests ([`05a5908`](https://tangled.org/so1ve.dev/prusik/commit/05a5908f5e8ba5b02b51a2957f10ed822dd2849a))
- **wasm,cf-edge**: Add Cloudflare WASM bridge, thin Hono edge shell, RepoDO/FirehoseDO, and Miniflare tests ([`ff0e9d9`](https://tangled.org/so1ve.dev/prusik/commit/ff0e9d90b464aa4d386c8850a4ab94d94ba41236))
- **compute**: Close stateless RepoDO metadata loop for offloaded Git ops ([`07a4334`](https://tangled.org/so1ve.dev/prusik/commit/07a4334fdfd7df02e7a6b29b088b1a991b4bdc29))
- **sql**: Add single-source SQLite migrations and secondary indexes ([`200b868`](https://tangled.org/so1ve.dev/prusik/commit/200b868fa7938b0ef5774882ad2dc3fd87916e1e))
- **atproto,core,worker**: Add DNS _atproto TXT lookup, strict SSH pubkey check, and PrusikSsh auth ([`fffd0ae`](https://tangled.org/so1ve.dev/prusik/commit/fffd0ae8b410ff0e7be42cb6ecc17599e1d4491c))
- **ssh,server**: Implement prusik-ssh, prusik-ssh-gateway, embedded SSH, and Fly.io manifests ([`b8f1ce4`](https://tangled.org/so1ve.dev/prusik/commit/b8f1ce450376606dd5b78d0564e24c9a8ede03c3))
- **core**: Render Prusik knot plain-text banner on homepage ([`890f8b3`](https://tangled.org/so1ve.dev/prusik/commit/890f8b3aa3d82fb72c274bea442163d70bdde991))
- **xrpc,storage**: Implement org.tangled.repo.listRecordVersions ([`67396c3`](https://tangled.org/so1ve.dev/prusik/commit/67396c35e43360a49f867a4307bc4e650bb14b98))
- **lfs,worker,ssh**: Harden presigned PUTs, add verify callback, authoritative index, and orphan LFS GC ([`a066a6c`](https://tangled.org/so1ve.dev/prusik/commit/a066a6cc1039328414d524a8cb1b84cc3988a11e))
- **protocol,macros**: Add prusik-protocol and prusik-macros with portable async traits ([`3cd210d`](https://tangled.org/so1ve.dev/prusik/commit/3cd210d385207bbec009aa45250509dbe66d73f6))
- **ports,core**: Spill large pack indexes to R2 NDJSON and add direct snapshot staging ([`e6a7473`](https://tangled.org/so1ve.dev/prusik/commit/e6a7473f291ee11883e56a879bf6c17f2e32102f))
- **wasm,worker**: Stream R2 pack indexes and multipart snapshots in RepoDO with error logs ([`bad0364`](https://tangled.org/so1ve.dev/prusik/commit/bad0364c8fb82018fa09bef699a9c1b9778f73c0))
- **ports,protocol,testutil**: Support XRPC HEAD, gzip NDJSON snapshots, and reachable commit counts ([`f9bbbdd`](https://tangled.org/so1ve.dev/prusik/commit/f9bbbddc4b3c8627ded961b7191f0c161b6f3999))
- **core**: Align blob preview/range/HEAD/If-Match with knot2 and add public XRPC ETag caching ([`9930584`](https://tangled.org/so1ve.dev/prusik/commit/99305847cef4eb5ef5ce53abf909b30829432c41))
- **wasm,worker,cli**: Stream gzip NDJSON snapshots, batch commit queries, and cache public XRPC reads ([`a2ccdc9`](https://tangled.org/so1ve.dev/prusik/commit/a2ccdc9a7f289d0f87aa03960501ba1eb5e448cf))
- **sqlite,ports,git,macros,atrepo**: Add shared prusik-sqlite crate, clean-pack migration, and snapshot include_commits ([`4b49f6e`](https://tangled.org/so1ve.dev/prusik/commit/4b49f6ed98e58a6512b4a1d0547bcfd675814014))
- **types,atproto,protocol**: Parse #tangled_spindle, add notifyEvent DTOs, and align capabilities ([`8824b86`](https://tangled.org/so1ve.dev/prusik/commit/8824b860bcabc1ac220c166bd216d5eb305f9089))
- **core,cli,worker**: Deliver Knot-to-Spindle events, go_public cleanup, lease notices, and startup crawl ([`f7ba0f3`](https://tangled.org/so1ve.dev/prusik/commit/f7ba0f3f4f70d32dc343dd06afbf83e243a594f8))

### Bug Fixes

- **atproto,core,social,worker**: Fix Tangled 1.0 service DID auth, indexer controls, monotonic leases, and Worker config ([`99b7f49`](https://tangled.org/so1ve.dev/prusik/commit/99b7f49302ea8c31c8e97eeb07d3f5fd302a8ac8))
- **health,docs**: Report prusik version on /xrpc/_health ([`446e45f`](https://tangled.org/so1ve.dev/prusik/commit/446e45f4a15e51279e46c4920339bf367af32a9d))
- **ports,git,social,reads**: Remove reverse compute limits, fix pack headroom, and optimize social queries ([`70d2f33`](https://tangled.org/so1ve.dev/prusik/commit/70d2f33e53c03d0333969f8ffc204becd6ed2c3f))
- **core**: Unify compute limits, add local fork and read offload, harden lifecycle, and simplify xrpc/transfer ([`30e3adb`](https://tangled.org/so1ve.dev/prusik/commit/30e3adbc8377ae99f03a38bb1f41b950e9a80764))
- **cli,ssh**: Align compute/serve runtime config, stream gzip, fix pool locking and batch delete ([`7249b04`](https://tangled.org/so1ve.dev/prusik/commit/7249b0405490519058bda6b6c4faa0a6345db603))
- **wasm,worker**: Fix 413 header, unify offload streaming, optimize FirehoseDO, and deduplicate LFS sweep ([`e2cc239`](https://tangled.org/so1ve.dev/prusik/commit/e2cc23925512494dbb6a46408b3626dc41079865))
- **nix**: Provide aws-lc, sqlite, cacert, and openssh for flake build and checkPhase ([`693dc2f`](https://tangled.org/so1ve.dev/prusik/commit/693dc2fff1a63fb0d4d4137afc78417e913635fa))
- **workspace**: Resolve P0 security and runtime defects, unify SQLite/RPC layers, and prune dead code and redundant tests ([`3de50a7`](https://tangled.org/so1ve.dev/prusik/commit/3de50a73b1700485ec36a245a382dc7d8bac4e01))

### Performance

- **git,worker**: Batch commit-graph/R2 reads, persist lease_version, enable smart placement ([`493c947`](https://tangled.org/so1ve.dev/prusik/commit/493c94756b08da67bed3a681e22b0270935319f8))
- **git,core,worker**: Cache PackLocations, batch delta-base lookups, emit REF_DELTA fast-path, and advance lease_version on indexer policy writes ([`16fa897`](https://tangled.org/so1ve.dev/prusik/commit/16fa897d11aa33f7af4a264108e5595e8146a42f))
- **git,reads**: Scale pack cache, preserve compaction deltas, optimize ingest, and speed up reads ([`ef14bd3`](https://tangled.org/so1ve.dev/prusik/commit/ef14bd3b5292dcb9c224eb3eab567b546071984b))
- **reads**: Cap listLanguages sampling to 256 KiB and emit fileCount and color ([`889067a`](https://tangled.org/so1ve.dev/prusik/commit/889067a9cc7aabeb1d1582d87a72d71167bebd56))
- **core**: Add zero-compute upload-pack passthrough, L1 imports, lean snapshots, and immutable OID caching ([`f232856`](https://tangled.org/so1ve.dev/prusik/commit/f232856f22bbd9418271440595b8c5a3c9034cc4))

### Refactoring

- **cf-edge**: Migrate from Wrangler to Cloudflare CLI and cloudflare.config.ts ([`340c216`](https://tangled.org/so1ve.dev/prusik/commit/340c216da75b6a72e1a2b30a28562ed67204b032))
- Simplify layout, remove Hono, and orthogonalize Worker config ([`94720e8`](https://tangled.org/so1ve.dev/prusik/commit/94720e883599f862fd14920ffa34c449765e1beb))
- Simplify ports, adapters, WASM bridge, and Worker runtime ([`f573337`](https://tangled.org/so1ve.dev/prusik/commit/f5733375e89c66c14cb0164ebbd95f0bbda88047))
- Clarify crate and DO boundaries, split monoliths, and slim deps ([`67b9c5f`](https://tangled.org/so1ve.dev/prusik/commit/67b9c5f832b2c8632b43902da2d61737e9b4cd11))
- **server**: Merge prusik-adapter-native into prusik-server ([`6f789d7`](https://tangled.org/so1ve.dev/prusik/commit/6f789d77b459917db19e6e1b4d02fc98177cb4af))
- **rust**: Complete Phase A-D safety, architecture, scaling, and test overhaul ([`bfd8a8e`](https://tangled.org/so1ve.dev/prusik/commit/bfd8a8eca8acd9158b4f20754bf0e1f8a191db7e))
- **worker**: Adopt shared SQL migrations, PRUSIK_* config, hardening, and tests ([`c987526`](https://tangled.org/so1ve.dev/prusik/commit/c987526284a17d0386ebfe3a178d4702e7a24666))
- **core,server**: Reorganize crate module layouts and use plain-text homepage ([`f73a4d0`](https://tangled.org/so1ve.dev/prusik/commit/f73a4d0ce305f3bf216a03ef3ea10d9833f7fc17))
- **worker**: Reorganize Worker directory structure and simplify build scripts ([`3b8cf46`](https://tangled.org/so1ve.dev/prusik/commit/3b8cf46544e38fcb2b4c1f7a3f38a1bd922a7c55))
- **prusik,core,ssh**: Unify crates/prusik CLI subcommands, PRUSIK_ADMIN_SECRET, and /invite redirect ([`2cfbe05`](https://tangled.org/so1ve.dev/prusik/commit/2cfbe056c48ae1a7a616de5166629932dda0e646))
- **worker**: Switch ComputeContainer to prusik compute entrypoint, PRUSIK_ADMIN_SECRET, and /invite test ([`90d6b78`](https://tangled.org/so1ve.dev/prusik/commit/90d6b7883b602da044759bf4fca95b59ff953b52))
- **prusik,docs**: Remove leftover --url alias from prusik admin ([`2defacf`](https://tangled.org/so1ve.dev/prusik/commit/2defacf99988c3ed7ba9c8f4f64e2a1c094367fc))
- Fold prusik-lfs, adopt hmac, drop dead verticals, modernize SQLite/WASM, and streamline tests ([`f5abe01`](https://tangled.org/so1ve.dev/prusik/commit/f5abe01ec984ca3423b19b21fa174068dedaa9e5))
- **engines**: Simplify git/reads/social APIs and adopt portable_async_trait ([`b4a3f56`](https://tangled.org/so1ve.dev/prusik/commit/b4a3f56f64ec7013a4dffbbfa906d4f8cd8afcf2))
- **core**: Rebuild prusik-core as a 4-layer acyclic DAG with XrpcQuery and typed CBOR ([`435352d`](https://tangled.org/so1ve.dev/prusik/commit/435352d983543583123c8ceae5d93b00d599318b))
- **cli,ssh**: Migrate to prusik-protocol, FromRow, and modular repo storage ([`4820f5a`](https://tangled.org/so1ve.dev/prusik/commit/4820f5af08a377d8176525c4e05c876c2e77c16a))
- **wasm,worker**: Collapse bridge wrappers, split RepoDO, and add typed dispatchRpc ([`72c859c`](https://tangled.org/so1ve.dev/prusik/commit/72c859c55294b185eb1dfabfa9da3787a56387f7))
- **ports,engines,testutil**: Redesign pack index, snapshot, compaction, and archive APIs ([`92d5232`](https://tangled.org/so1ve.dev/prusik/commit/92d5232f5f38de88d9d8d623958ca8294f179656))
- **core**: Make compute offload stateless, remove ingest-pack, and decouple LFS sweeps ([`31f52eb`](https://tangled.org/so1ve.dev/prusik/commit/31f52eb395e41310ab40ab07b49a74cf0a4cb1c3))
- **wasm,worker**: Drop exportGitSnapshot/ingest-pack, deduplicate RepoDO, and fix alarm LFS overlap ([`6841f0f`](https://tangled.org/so1ve.dev/prusik/commit/6841f0f504b61720e4adfa64210b39a9034ba711))
- **cli,ssh,docs**: Remove native compute offload, make compute stateless, and sync docs ([`443651b`](https://tangled.org/so1ve.dev/prusik/commit/443651be7ddf17e65abe6d2b90d84f4cca7cbaac))
- **cli,ssh,wasm,worker,docs**: Migrate SQLite storage to prusik-sqlite and wire R2 upload-pack streaming ([`5038acf`](https://tangled.org/so1ve.dev/prusik/commit/5038acf468104560c9e5d4fe6cb1662cff83c882))
- Replace self-evident expect calls with unwrap ([`6286d98`](https://tangled.org/so1ve.dev/prusik/commit/6286d98460897f0758c1d1d74ccda0a912f0b111))
- **workspace**: Fold internal crates, unify maintenance and typed store/RPC clients ([`d070129`](https://tangled.org/so1ve.dev/prusik/commit/d0701296140f7b5c4b4da9e1ff5eed4d678a093d))

### Documentation

- Rewrite README and split deployment, configuration, and architecture guides ([`018cb9d`](https://tangled.org/so1ve.dev/prusik/commit/018cb9d22a238746ee8088e9567d117b2ee9d73d))
- Add SSH and Fly.io guides and sync cf v1.4 deployment docs ([`c4bbb50`](https://tangled.org/so1ve.dev/prusik/commit/c4bbb50551ea5d2496622570f3bc21bc7c33d203))
- Reorganize deployment guides and update architecture and config references ([`5309bb8`](https://tangled.org/so1ve.dev/prusik/commit/5309bb80b2888a42c8674eb17a387fd7b8248f0e))
- Sync README and docs for unified prusik CLI, admin commands, and prusik:latest ([`2149649`](https://tangled.org/so1ve.dev/prusik/commit/214964980a521787868e561409f670d0d8190d79))
- **deploy**: Document Cloudflare Containers immutable image tag rule ([`1dab9fd`](https://tangled.org/so1ve.dev/prusik/commit/1dab9fdbefe9f750c5a69b3d667ceb0009e9ab66))
- **assets**: Add prusik logo and wordmark SVGs and update README header ([`2f07b38`](https://tangled.org/so1ve.dev/prusik/commit/2f07b3856f0e4ec126ac8ee0e056ec85eea65ad9))

### Build & CI

- Add Tangled Spindle GitHub mirror and GHCR image release workflows ([`cdb3733`](https://tangled.org/so1ve.dev/prusik/commit/cdb37332ce84ae91ba2b9f34e436aa3f4689ef9e))
- **sqlite**: Auto-generate migration lists from sql/ in build.rs ([`bfa81a6`](https://tangled.org/so1ve.dev/prusik/commit/bfa81a648b30894545b17385af28853f49ec9b4b))
- **release**: Add GitHub release workflow and git-cliff changelog setup ([`e4f2096`](https://tangled.org/so1ve.dev/prusik/commit/e4f20961a3df2f700646743e6cb28c008bc8a9a0))

### Miscellaneous

- Initialize project tooling, Nix devenv, flake, and CI ([`618131c`](https://tangled.org/so1ve.dev/prusik/commit/618131c4c34445b2bb463a392073870a43f127ce))
- **deploy,docs**: Add Cloudflare Container, R2 lifecycle, Cloud Run templates, and README ([`707bb95`](https://tangled.org/so1ve.dev/prusik/commit/707bb95bb1d9b5777b6031e4aff82f7e671d1f62))
- **docker**: Switch compute image to distroless and add .dockerignore ([`9871526`](https://tangled.org/so1ve.dev/prusik/commit/98715266af7081b5ba61123096accd76f11e006b))
- **ci,deploy**: Add flake.lock, Worker CI, h2c Cloud Run, Dockerfile, and docs ([`6b4118f`](https://tangled.org/so1ve.dev/prusik/commit/6b4118fbd1c5a121b423f7a4b9f1424ca5ffbfe1))
- **ci,deploy**: Unify multi-target Dockerfile and update build, Fly, and CI config ([`cd096a9`](https://tangled.org/so1ve.dev/prusik/commit/cd096a9635cec25954bf8514f7d2dd9c0cb1ff4e))
- **config**: Default PRUSIK_OBJECT_FORMAT to sha1 and support build-time override ([`ce8dfe9`](https://tangled.org/so1ve.dev/prusik/commit/ce8dfe9a4e70f0b3e063c62fd3e7263ac821d938))
- Justfile -> Justfile ([`2937bc7`](https://tangled.org/so1ve.dev/prusik/commit/2937bc70e38b72db09e840b10a5987ff81588a91))
- **deploy,nix**: Unify Dockerfile and flake.nix for single prusik binary ([`c0318c5`](https://tangled.org/so1ve.dev/prusik/commit/c0318c5c3142f95ce432ef41aadcc9d3fd7326a7))
- **meta,cli**: Unify package description and repository URL ([`cfc76ff`](https://tangled.org/so1ve.dev/prusik/commit/cfc76ffc0d8d2ea98385f7ce8eeff3b388deb009))
- **cargo**: Use glob pattern for workspace members ([`3939057`](https://tangled.org/so1ve.dev/prusik/commit/39390574f9b02444e0a5ee16dcbc4e2e39c3fb33))
- **repo,docs**: Clean stale prusik-lfs, heavy-read, and wrangler references ([`944df97`](https://tangled.org/so1ve.dev/prusik/commit/944df972a2414ea6b218fd7bba1d66486f6d42fb))
- **ci,nix,docs**: Avoid duplicate Nix CI build, drop unused python3, and align config docs ([`622187c`](https://tangled.org/so1ve.dev/prusik/commit/622187cfc40f87f5ba44e92bcfc59b2426127c52))

