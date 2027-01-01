import { formatBytes, splitCommitMessage, tangledUrl } from '#lib/utils/format.ts';
import { formatDateGroup, formatRelativeTime, parseTimestampMs } from '#lib/utils/time.ts';
import {
	isDid,
	resolveHandleToDid,
	resolveOwnerByDid,
	resolveOwnerHandle
} from './identity.ts';
import type {
	ArchiveLink,
	BlobContent,
	CommitDetail,
	CommitMeta,
	CommitPage,
	CommitSignature,
	CommitSummary,
	DiffFile,
	DiffLine,
	GitRef,
	LanguageStat,
	OwnerProfile,
	Repo,
	TreeEntry,
	TreeListing
} from './types.ts';
import {
	CONCURRENCY,
	HttpError,
	cached,
	fetchJson,
	isMissingHttpError,
	mapConcurrent,
	originForLinks,
	paginateXrpc,
	xrpcUrl
} from './xrpc.ts';

const MAX_LIST_REPOS_PAGES = 5;
const MAX_LIST_REFS_PAGES = 3;
const MAX_TEXT_BLOB_BYTES = 1_500_000;
const MAX_IMAGE_BLOB_BYTES = 5_000_000;
const MAX_DIFF_FILE_BYTES = 512_000;
const MAX_HYDRATED_DIFF_FILES = 40;
const HEAD_TS_STORAGE_KEY = 'prusik:head-ts:v1';
const MAX_STORED_HEAD_TS = 64;

const EXACT_OID_RE = /^[0-9a-f]{40}([0-9a-f]{24})?$/i;
const UTF8 = new TextDecoder();

const IMAGE_MIME: Record<string, string> = {
	png: 'image/png',
	jpg: 'image/jpeg',
	jpeg: 'image/jpeg',
	gif: 'image/gif',
	webp: 'image/webp',
	avif: 'image/avif',
	ico: 'image/x-icon',
	bmp: 'image/bmp',
	svg: 'image/svg+xml'
};

interface WireListRepos {
	repos: { did: string; active?: boolean }[];
	cursor?: string;
}

interface WireManifestRecord {
	value: {
		declaration?: { name?: string; owner?: string };
		description?: string;
		createdAt?: string;
	};
}

interface WireListRefs {
	refs: { ref: string; sha: string }[];
	cursor?: string;
	defaultBranch?: { ref: string; head?: string };
}

interface WireListLanguages {
	languages: {
		name: string;
		size: number;
		percentage: number;
		color?: string;
	}[];
	totalSize?: number;
}

interface WireSignature {
	name: string;
	email: string;
	when: string;
}

interface WireCommit {
	hash: string;
	author: WireSignature;
	committer: WireSignature;
	message: string;
	signature?: CommitSignature;
}

interface WireTreeOut {
	entries: {
		name: string;
		mode: string;
		size: number;
		lastCommit?: WireCommit;
	}[];
	lastCommit?: WireCommit;
}

interface WireListCommits {
	commits: WireCommit[];
	cursor?: string;
}

interface WireDiffSrc {
	path: string;
	oid: string;
	size: number;
	isBinary: boolean;
	isSubmodule: boolean;
}

interface WireDiffHunk {
	novelLhs: number[];
	novelRhs: number[];
	lines: { lhs?: number; rhs?: number }[];
}

interface WireFileDiff {
	lhsSrc: WireDiffSrc;
	rhsSrc: WireDiffSrc;
	hunks: WireDiffHunk[];
}

interface WireDiffOut {
	diffs: WireFileDiff[];
	stats?: { insertions: number; deletions: number };
}

type RepoStub = Omit<Repo, 'defaultBranch' | 'headOid' | 'isEmpty' | 'updatedAt'> & {
	createdAt?: string;
};

export interface RepoRefs {
	defaultBranch: string;
	headOid?: string;
	branches: GitRef[];
	tags: GitRef[];
}

const repoManifestsCache = new Map<string, Promise<RepoStub[]>>();
const refsCache = new Map<string, Promise<RepoRefs>>();
const refOidMap = new Map<string, Map<string, string>>();
const repoHydrateCache = new Map<string, Promise<Repo>>();
const languagesCache = new Map<string, Promise<LanguageStat[]>>();
const languagesSyncCache = new Map<string, LanguageStat[]>();
const headCommitCache = new Map<string, Promise<CommitSummary | undefined>>();
const treeCache = new Map<string, Promise<TreeListing>>();
const blobCache = new Map<string, Promise<BlobContent | undefined>>();
const imageUrlCache = new Map<string, Promise<string | undefined>>();
const rawTextCache = new Map<string, Promise<string>>();
const commitsCache = new Map<string, Promise<CommitPage>>();
const fileLastCommitCache = new Map<string, Promise<CommitMeta | undefined>>();
const commitDetailCache = new Map<string, Promise<CommitDetail | undefined>>();
const diffCache = new Map<string, Promise<{ files: DiffFile[]; added: number; removed: number }>>();

let headTsLoaded = false;
const headTimestampCache = new Map<string, number>();

function ensureHeadTimestampsLoaded(): void {
	if (headTsLoaded || typeof localStorage === 'undefined') return;
	headTsLoaded = true;

	try {
		const parsed = JSON.parse(localStorage.getItem(HEAD_TS_STORAGE_KEY) || 'null');
		if (!parsed || typeof parsed !== 'object') return;

		for (const [oid, ts] of Object.entries(parsed)) {
			if (typeof ts === 'number' && Number.isFinite(ts)) headTimestampCache.set(oid, ts);
		}
	} catch {
		// ignore storage errors
	}
}

function peekHeadTimestampMs(oid?: string): number | undefined {
	if (!oid) return undefined;
	ensureHeadTimestampsLoaded();

	return headTimestampCache.get(oid);
}

function rememberHeadTimestamp(oid: string, timestampMs: number): void {
	if (!oid || !Number.isFinite(timestampMs) || timestampMs <= 0) return;

	ensureHeadTimestampsLoaded();
	if (headTimestampCache.get(oid) === timestampMs) return;

	headTimestampCache.set(oid, timestampMs);
	if (headTimestampCache.size > MAX_STORED_HEAD_TS) {
		const oldest = headTimestampCache.keys().next().value;
		if (oldest) headTimestampCache.delete(oldest);
	}

	try {
		globalThis.localStorage?.setItem(
			HEAD_TS_STORAGE_KEY,
			JSON.stringify(Object.fromEntries(headTimestampCache))
		);
	} catch {
		// ignore quota/private-mode errors
	}
}

function commitAuthorDid(author: WireSignature, signature?: CommitSignature): string | undefined {
	if (signature?.status === 'verified' && signature.signerDid && isDid(signature.signerDid)) {
		return signature.signerDid;
	}

	const email = author.email.trim();
	if (isDid(email)) return email;

	const name = author.name.trim();
	if (isDid(name)) return name;

	return undefined;
}

function commitWhen(commit: WireCommit): string {
	return commit.author.when || commit.committer.when;
}

function commitMetaFromWire(
	commit: WireCommit,
	subject = splitCommitMessage(commit.message).subject
): CommitMeta {
	return {
		sha: commit.hash.slice(0, 7),
		fullSha: commit.hash,
		message: subject,
		author: commit.author.name || commit.committer.name || 'unknown',
		authorDid: commitAuthorDid(commit.author, commit.signature),
		date: formatRelativeTime(commitWhen(commit)),
		signature: commit.signature
	};
}

function commitSummaryFromWire(commit: WireCommit): CommitSummary {
	const { subject, body } = splitCommitMessage(commit.message);
	const when = commitWhen(commit);

	return {
		...commitMetaFromWire(commit, subject),
		group: formatDateGroup(when),
		body,
		timestampMs: parseTimestampMs(when)
	};
}

function resolveReadRef(repoId: string, ref: string): string {
	return refOidMap.get(repoId)?.get(ref) ?? ref;
}

function refKey(repoId: string, ref: string, extra?: string): [resolvedRef: string, key: string] {
	const resolved = resolveReadRef(repoId, ref);
	return [resolved, extra === undefined ? `${repoId}\0${resolved}` : `${repoId}\0${resolved}\0${extra}`];
}

function matchesOwner(stub: RepoStub, ownerLower: string): boolean {
	return stub.owner.toLowerCase() === ownerLower || stub.ownerDid.toLowerCase() === ownerLower;
}

function isBinaryBytes(bytes: Uint8Array): boolean {
	const limit = Math.min(bytes.length, 8192);
	for (let i = 0; i < limit; i++) {
		if (bytes[i] === 0) return true;
	}

	return false;
}

function imageMimeFor(path: string): { ext: string; mime?: string } {
	const ext = path.split('.').pop()?.toLowerCase() ?? '';
	return { ext, mime: IMAGE_MIME[ext] };
}

async function fetchBlobBytes(
	repoId: string,
	resolvedRef: string,
	cleanPath: string
): Promise<{ rawUrl: string; bytes: Uint8Array } | undefined> {
	const rawUrl = xrpcUrl('org.tangled.git.getBlob', {
		repo: repoId,
		ref: resolvedRef,
		path: cleanPath
	});

	const res = await fetch(rawUrl);
	if (res.status === 404) return undefined;
	if (!res.ok) throw new HttpError(res.status, `Failed to load ${cleanPath} (${res.status})`);

	return { rawUrl, bytes: new Uint8Array(await res.arrayBuffer()) };
}

function classifyTreeMode(mode: string): 'dir' | 'file' | 'submodule' {
	const parsed = Number.parseInt(mode, 8);
	if (parsed === 0o040000) return 'dir';
	if (parsed === 0o160000) return 'submodule';

	return 'file';
}

function formatHunkHeader(hunk: WireDiffHunk): string {
	let lhsStart = 0;
	let lhsCount = 0;
	let rhsStart = 0;
	let rhsCount = 0;

	for (const { lhs, rhs } of hunk.lines) {
		if (lhs !== undefined) {
			if (lhsCount === 0) lhsStart = lhs + 1;
			lhsCount++;
		}

		if (rhs !== undefined) {
			if (rhsCount === 0) rhsStart = rhs + 1;
			rhsCount++;
		}
	}

	return `@@ -${lhsStart},${lhsCount} +${rhsStart},${rhsCount} @@`;
}

function hydrateFileDiffLines(
	diff: WireFileDiff,
	lhsLines: string[],
	rhsLines: string[]
): { lines: DiffLine[]; added: number; removed: number } {
	const lines: DiffLine[] = [];
	let added = 0;
	let removed = 0;

	for (const hunk of diff.hunks) {
		lines.push({ kind: 'hunk', text: formatHunkHeader(hunk) });
		const novelLhs = new Set(hunk.novelLhs);
		const novelRhs = new Set(hunk.novelRhs);

		for (const { lhs, rhs } of hunk.lines) {
			if (lhs !== undefined && rhs !== undefined && !novelLhs.has(lhs) && !novelRhs.has(rhs)) {
				lines.push({
					kind: 'context',
					oldLine: lhs + 1,
					newLine: rhs + 1,
					text: rhsLines[rhs] ?? lhsLines[lhs] ?? ''
				});
				continue;
			}

			if (lhs !== undefined) {
				lines.push({ kind: 'del', oldLine: lhs + 1, text: lhsLines[lhs] ?? '' });
				removed++;
			}

			if (rhs !== undefined) {
				lines.push({ kind: 'add', newLine: rhs + 1, text: rhsLines[rhs] ?? '' });
				added++;
			}
		}
	}

	return { lines, added, removed };
}

function formatLanguages(langsOut: WireListLanguages): LanguageStat[] {
	const totalSize =
		langsOut.totalSize ?? langsOut.languages.reduce((acc, item) => acc + item.size, 0);
	const nonZero = langsOut.languages.filter((item) => item.size > 0);
	const formatPct = (rawPct: number) =>
		rawPct >= 10 ? Math.round(rawPct) : Math.max(0.1, Number(rawPct.toFixed(1)));
	const head = nonZero.length > 6 ? nonZero.slice(0, 5) : nonZero;

	const languages: LanguageStat[] = head.map((item) => {
		const rawPct = totalSize > 0 ? (item.size / totalSize) * 100 : item.percentage;

		return {
			name: item.name,
			pct: formatPct(rawPct),
			color: item.color || '#71717a'
		};
	});

	if (nonZero.length > 6) {
		const restSize = nonZero.slice(5).reduce((acc, item) => acc + item.size, 0);
		if (restSize > 0 && totalSize > 0) {
			languages.push({
				name: 'Other',
				pct: formatPct((restSize / totalSize) * 100),
				color: '#71717a'
			});
		}
	}

	return languages;
}

export function getRepoRefs(repoId: string): Promise<RepoRefs> {
	return cached(refsCache, repoId, async () => {
		let defaultBranchInfo: WireListRefs['defaultBranch'];
		const allRefs = await paginateXrpc<{ ref: string; sha: string }, WireListRefs>(
			'org.tangled.git.listRefs',
			{ repo: repoId, limit: 1000 },
			(res) => res.refs,
			MAX_LIST_REFS_PAGES,
			(res, page) => {
				if (page === 0) defaultBranchInfo = res.defaultBranch;
			}
		);

		const oidLookup = new Map<string, string>();
		const rawBranches: { name: string; fullSha: string }[] = [];
		const rawTags: { name: string; fullSha: string }[] = [];

		for (const { ref, sha } of allRefs) {
			if (ref.startsWith('refs/heads/')) {
				const name = ref.slice('refs/heads/'.length);
				rawBranches.push({ name, fullSha: sha });
				oidLookup.set(ref, sha);
				oidLookup.set(name, sha);
			} else if (ref.startsWith('refs/tags/')) {
				const name = ref.slice('refs/tags/'.length);
				rawTags.push({ name, fullSha: sha });
				oidLookup.set(ref, sha);
				if (!oidLookup.has(name)) oidLookup.set(name, sha);
			}
		}

		refOidMap.set(repoId, oidLookup);

		const defaultRef = defaultBranchInfo?.ref;
		const defaultBranch =
			(defaultRef?.startsWith('refs/heads/') ? defaultRef.slice('refs/heads/'.length) : defaultRef) ||
			rawBranches[0]?.name ||
			'main';
		const headOid =
			defaultBranchInfo?.head ||
			rawBranches.find((b) => b.name === defaultBranch)?.fullSha ||
			rawBranches[0]?.fullSha;

		const branches: GitRef[] = rawBranches
			.map((b) => ({ name: b.name, sha: b.fullSha.slice(0, 7), isDefault: b.name === defaultBranch }))
			.sort((a, b) => Number(b.isDefault) - Number(a.isDefault) || a.name.localeCompare(b.name));

		const tags: GitRef[] = rawTags
			.map((t) => ({ name: t.name, sha: t.fullSha.slice(0, 7) }))
			.sort((a, b) => b.name.localeCompare(a.name, undefined, { numeric: true }));

		return { defaultBranch, headOid, branches, tags };
	});
}

function loadRepoManifests(): Promise<RepoStub[]> {
	return cached(repoManifestsCache, '', async () => {
		const entries = await paginateXrpc<{ did: string; active?: boolean }, WireListRepos>(
			'com.atproto.sync.listRepos',
			{ limit: 100 },
			(res) => res.repos,
			MAX_LIST_REPOS_PAGES
		);
		const dids = entries.filter((e) => e.active !== false).map((e) => e.did);
		const origin = originForLinks();

		const manifests = await mapConcurrent(dids, CONCURRENCY, async (repoDid) => {
			try {
				const { value } = await fetchJson<WireManifestRecord>('com.atproto.repo.getRecord', {
					repo: repoDid,
					collection: 'org.tangled.repo.manifest',
					rkey: 'self'
				});
				const name = value.declaration?.name?.trim();
				const ownerDid = value.declaration?.owner?.trim();
				if (!name || !ownerDid) return null;

				return {
					repoDid,
					name,
					ownerDid,
					description: value.description?.trim() ?? '',
					createdAt: value.createdAt
				};
			} catch {
				return null;
			}
		});

		const valid = manifests.filter((m): m is NonNullable<typeof m> => m !== null);
		const ownerHandles = new Map<string, string>();
		await mapConcurrent([...new Set(valid.map((m) => m.ownerDid))], CONCURRENCY, async (did) => {
			ownerHandles.set(did, await resolveOwnerHandle(did));
		});

		return valid.map((m) => {
			const owner = ownerHandles.get(m.ownerDid) ?? m.ownerDid;

			return {
				id: m.repoDid,
				owner,
				ownerDid: m.ownerDid,
				name: m.name,
				description: m.description,
				createdAt: m.createdAt,
				createdAtMs: parseTimestampMs(m.createdAt),
				cloneUrl: `${origin}/${owner}/${m.name}`,
				didCloneUrl: `${origin}/${m.repoDid}`,
				externalUrl: tangledUrl(owner, m.name)
			};
		});
	});
}

function hydrateRepo(stub: RepoStub): Promise<Repo> {
	return cached(repoHydrateCache, stub.id, async () => {
		const refs = await getRepoRefs(stub.id).catch(
			(): RepoRefs => ({ defaultBranch: 'main', branches: [], tags: [] })
		);
		const { createdAt, ...base } = stub;

		return {
			...base,
			defaultBranch: refs.defaultBranch,
			headOid: refs.headOid,
			isEmpty: refs.branches.length === 0,
			updatedAt: formatRelativeTime(createdAt)
		};
	});
}

export async function listRepos(owner?: string): Promise<Repo[]> {
	const stubs = await loadRepoManifests();
	const needle = owner?.toLowerCase();
	const matched = needle ? stubs.filter((s) => matchesOwner(s, needle)) : stubs;
	const repos = await mapConcurrent(matched, CONCURRENCY, hydrateRepo);

	return repos.sort(
		(a, b) =>
			(peekHeadTimestampMs(b.headOid) ?? b.createdAtMs) -
				(peekHeadTimestampMs(a.headOid) ?? a.createdAtMs) || a.name.localeCompare(b.name)
	);
}

export async function resolveRepo(owner: string, name: string): Promise<Repo | undefined> {
	const stubs = await loadRepoManifests();
	const needle = owner.toLowerCase();
	const match = stubs.find((s) => s.name === name && matchesOwner(s, needle));

	return match ? hydrateRepo(match) : undefined;
}

export async function listOwners(): Promise<OwnerProfile[]> {
	const stubs = await loadRepoManifests();
	const uniqueDids = [...new Set(stubs.map((s) => s.ownerDid))];

	return Promise.all(uniqueDids.map((did) => resolveOwnerByDid(did)));
}

export async function getOwner(handleOrDid: string): Promise<OwnerProfile> {
	const target = handleOrDid.trim();
	if (target.startsWith('did:')) return resolveOwnerByDid(target);

	const did = await resolveHandleToDid(target);
	if (did) return resolveOwnerByDid(did);

	const stubs = await loadRepoManifests().catch(() => []);
	const match = stubs.find((s) => s.owner.toLowerCase() === target.toLowerCase());
	if (match) return resolveOwnerByDid(match.ownerDid);

	return {
		handle: target,
		displayName: target,
		externalUrl: tangledUrl(target)
	};
}

export function getRepoLanguages(repoId: string, ref: string): Promise<LanguageStat[]> {
	const [resolvedRef, key] = refKey(repoId, ref);

	return cached(languagesCache, key, async () => {
		const data = await fetchJson<WireListLanguages>('org.tangled.git.listLanguages', {
			repo: repoId,
			ref: resolvedRef
		});

		const formatted = formatLanguages(data);
		languagesSyncCache.set(key, formatted);
		languagesSyncCache.set(repoId, formatted);

		return formatted;
	});
}

export function peekRepoLanguages(repoId: string, ref?: string): LanguageStat[] | undefined {
	return (ref ? languagesSyncCache.get(refKey(repoId, ref)[1]) : undefined) ?? languagesSyncCache.get(repoId);
}

export function getRepoHeadCommit(repoId: string, ref: string): Promise<CommitSummary | undefined> {
	const [resolvedRef, key] = refKey(repoId, ref);

	return cached(headCommitCache, key, async () => {
		const data = await fetchJson<WireListCommits>('org.tangled.git.listCommits', {
			repo: repoId,
			ref: resolvedRef,
			limit: 1
		});

		const first = data.commits[0];
		if (!first) return undefined;

		const summary = commitSummaryFromWire(first);
		rememberHeadTimestamp(summary.fullSha, summary.timestampMs);

		return summary;
	});
}

export function getTree(repoId: string, ref: string, dirPath = ''): Promise<TreeListing> {
	const cleanDir = dirPath.replace(/^\/+|\/+$/g, '');
	const [resolvedRef, key] = refKey(repoId, ref, cleanDir);

	return cached(treeCache, key, async () => {
		const data = await fetchJson<WireTreeOut>('org.tangled.git.getTree', {
			repo: repoId,
			ref: resolvedRef,
			path: cleanDir || undefined
		});

		const entries: TreeEntry[] = data.entries
			.map((e) => {
				const type = classifyTreeMode(e.mode);

				return {
					name: e.name,
					path: cleanDir ? `${cleanDir}/${e.name}` : e.name,
					type,
					size: type === 'file' ? formatBytes(e.size) : undefined,
					lastCommitMessage: e.lastCommit ? splitCommitMessage(e.lastCommit.message).subject : '',
					lastCommitDate: e.lastCommit ? formatRelativeTime(commitWhen(e.lastCommit)) : ''
				};
			})
			.sort((a, b) => Number(b.type === 'dir') - Number(a.type === 'dir') || a.name.localeCompare(b.name));

		if (data.lastCommit) {
			rememberHeadTimestamp(data.lastCommit.hash, parseTimestampMs(commitWhen(data.lastCommit)));
		}

		return {
			entries,
			lastCommit: data.lastCommit ? commitMetaFromWire(data.lastCommit) : undefined
		};
	});
}

export function getBlob(repoId: string, ref: string, filePath: string): Promise<BlobContent | undefined> {
	const cleanPath = filePath.replace(/^\/+/, '');
	const [resolvedRef, key] = refKey(repoId, ref, cleanPath);

	return cached(blobCache, key, async () => {
		const loaded = await fetchBlobBytes(repoId, resolvedRef, cleanPath);
		if (!loaded) return undefined;

		const { rawUrl, bytes } = loaded;
		const size = formatBytes(bytes.byteLength);
		const { ext, mime } = imageMimeFor(cleanPath);

		if (mime && ext !== 'svg' && bytes.byteLength <= MAX_IMAGE_BLOB_BYTES) {
			const cachedUrl = await imageUrlCache.get(key);
			const imageUrl =
				cachedUrl ?? URL.createObjectURL(new Blob([bytes as BlobPart], { type: mime }));
			if (!cachedUrl) imageUrlCache.set(key, Promise.resolve(imageUrl));

			return { path: cleanPath, size, rawUrl, kind: 'image', imageUrl };
		}

		if (bytes.byteLength > MAX_TEXT_BLOB_BYTES || isBinaryBytes(bytes)) {
			return { path: cleanPath, size, rawUrl, kind: 'binary' };
		}

		return { path: cleanPath, size, rawUrl, kind: 'text', content: UTF8.decode(bytes) };
	});
}

export function getImageUrl(repoId: string, ref: string, filePath: string): Promise<string | undefined> {
	const cleanPath = filePath.replace(/^\/+/, '');
	const { mime } = imageMimeFor(cleanPath);
	if (!mime) return Promise.resolve(undefined);

	const [resolvedRef, key] = refKey(repoId, ref, cleanPath);

	return cached(imageUrlCache, key, async () => {
		const loaded = await fetchBlobBytes(repoId, resolvedRef, cleanPath).catch(() => undefined);
		if (!loaded || loaded.bytes.byteLength > MAX_IMAGE_BLOB_BYTES) return undefined;

		return URL.createObjectURL(new Blob([loaded.bytes as BlobPart], { type: mime }));
	});
}

function fetchRawText(repoId: string, ref: string, filePath: string): Promise<string> {
	const cleanPath = filePath.replace(/^\/+/, '');
	const [resolvedRef, key] = refKey(repoId, ref, cleanPath);

	return cached(rawTextCache, key, async () => {
		const loaded = await fetchBlobBytes(repoId, resolvedRef, cleanPath).catch(() => undefined);
		if (!loaded || loaded.bytes.byteLength > MAX_DIFF_FILE_BYTES || isBinaryBytes(loaded.bytes)) {
			return '';
		}

		return UTF8.decode(loaded.bytes);
	});
}

export function getArchiveLinks(repo: Repo, ref: string): ArchiveLink[] {
	const safeRef = ref.replace(/[^A-Za-z0-9._-]+/g, '-') || 'HEAD';
	const prefix = `${repo.name}-${safeRef}`;

	return (['tar.gz', 'zip'] as const).map((format) => ({
		format,
		url: xrpcUrl('org.tangled.git.getArchive', { repo: repo.id, ref, format, prefix })
	}));
}

export function listCommits(repoId: string, ref: string, cursor?: string): Promise<CommitPage> {
	const [resolvedRef, key] = refKey(repoId, ref, cursor ?? '');

	return cached(commitsCache, key, async () => {
		const data = await fetchJson<WireListCommits>('org.tangled.git.listCommits', {
			repo: repoId,
			ref: resolvedRef,
			limit: 50,
			cursor
		});
		const commits = data.commits.map(commitSummaryFromWire);

		if (!cursor && commits[0]) {
			rememberHeadTimestamp(commits[0].fullSha, commits[0].timestampMs);

			const headKey = `${repoId}\0${resolvedRef}`;
			if (!headCommitCache.has(headKey)) {
				headCommitCache.set(headKey, Promise.resolve(commits[0]));
			}
		}

		return { commits, cursor: data.cursor };
	});
}

export function getFileLastCommit(
	repoId: string,
	ref: string,
	filePath: string
): Promise<CommitMeta | undefined> {
	const cleanPath = filePath.replace(/^\/+/, '');
	if (!cleanPath) return Promise.resolve(undefined);

	const [resolvedRef, key] = refKey(repoId, ref, cleanPath);

	return cached(fileLastCommitCache, key, async () => {
		const data = await fetchJson<WireListCommits>('org.tangled.git.listCommits', {
			repo: repoId,
			ref: resolvedRef,
			path: cleanPath,
			limit: 1
		});

		return data.commits[0] ? commitMetaFromWire(data.commits[0]) : undefined;
	});
}

async function hydrateDiffFromWire(
	repoId: string,
	base: string,
	head: string,
	diff: WireFileDiff
): Promise<{ lines: DiffLine[]; added: number; removed: number }> {
	const [lhsText, rhsText] = await Promise.all([
		diff.lhsSrc.path && diff.lhsSrc.size > 0
			? fetchRawText(repoId, base, diff.lhsSrc.path)
			: Promise.resolve(''),
		diff.rhsSrc.path && diff.rhsSrc.size > 0
			? fetchRawText(repoId, head, diff.rhsSrc.path)
			: Promise.resolve('')
	]);

	const lhsLines = lhsText ? lhsText.replace(/\r\n/g, '\n').split('\n') : [];
	const rhsLines = rhsText ? rhsText.replace(/\r\n/g, '\n').split('\n') : [];

	return hydrateFileDiffLines(diff, lhsLines, rhsLines);
}

export function getDiff(
	repoId: string,
	base: string,
	head: string
): Promise<{ files: DiffFile[]; added: number; removed: number }> {
	const resolvedBase = resolveReadRef(repoId, base);
	const resolvedHead = resolveReadRef(repoId, head);

	return cached(diffCache, `${repoId}\0${resolvedBase}\0${resolvedHead}`, async () => {
		const diffOut = await fetchJson<WireDiffOut>('org.tangled.git.getDiff', {
			repo: repoId,
			base: resolvedBase,
			head: resolvedHead
		});

		const files = await mapConcurrent(diffOut.diffs, CONCURRENCY, async (diff, idx): Promise<DiffFile> => {
			const { lhsSrc: lhs, rhsSrc: rhs, hunks } = diff;
			const path = rhs.path || lhs.path;
			const oldPath = lhs.path && rhs.path && lhs.path !== rhs.path ? lhs.path : undefined;
			const change: DiffFile['change'] = !lhs.path
				? 'added'
				: !rhs.path
					? 'deleted'
					: oldPath
						? 'renamed'
						: 'modified';
			const specialStatus =
				lhs.isSubmodule || rhs.isSubmodule
					? 'submodule'
					: lhs.isBinary || rhs.isBinary
						? 'binary'
						: undefined;
			if (specialStatus) {
				return { path, oldPath, change, added: 0, removed: 0, status: specialStatus, lines: [] };
			}

			const overByteLimit = lhs.size > MAX_DIFF_FILE_BYTES || rhs.size > MAX_DIFF_FILE_BYTES;
			const deferred = !overByteLimit && idx >= MAX_HYDRATED_DIFF_FILES;

			if (overByteLimit || deferred || hunks.length === 0) {
				let added = 0;
				let removed = 0;
				for (const hunk of hunks) {
					added += hunk.novelRhs.length;
					removed += hunk.novelLhs.length;
				}

				return {
					path,
					oldPath,
					change,
					added,
					removed,
					status: (overByteLimit || deferred) && hunks.length > 0 ? 'truncated' : undefined,
					lines: [],
					loadDiff:
						deferred && hunks.length > 0
							? async () => (await hydrateDiffFromWire(repoId, resolvedBase, resolvedHead, diff)).lines
							: undefined
				};
			}

			return {
				path,
				oldPath,
				change,
				...(await hydrateDiffFromWire(repoId, resolvedBase, resolvedHead, diff))
			};
		});

		const added = diffOut.stats?.insertions ?? files.reduce((acc, f) => acc + f.added, 0);
		const removed = diffOut.stats?.deletions ?? files.reduce((acc, f) => acc + f.removed, 0);

		return { files, added, removed };
	});
}

async function fetchCommitDiffOrRoot(
	repoId: string,
	fullSha: string
): Promise<{ files: DiffFile[]; added: number; removed: number; isRootCommit?: boolean }> {
	try {
		return await getDiff(repoId, `${fullSha}~1`, fullSha);
	} catch (err) {
		if (isMissingHttpError(err)) return { added: 0, removed: 0, files: [], isRootCommit: true };
		throw err;
	}
}

export function getCommit(repoId: string, sha: string): Promise<CommitDetail | undefined> {
	return cached(commitDetailCache, `${repoId}\0${sha}`, async () => {
		const metaPromise = fetchJson<WireListCommits>('org.tangled.git.listCommits', {
			repo: repoId,
			ref: sha,
			limit: 1
		}).catch((err) => {
			if (isMissingHttpError(err)) return undefined;
			throw err;
		});

		const diffPromise = EXACT_OID_RE.test(sha) ? fetchCommitDiffOrRoot(repoId, sha) : undefined;
		const first = (await metaPromise)?.commits[0];
		if (!first) return undefined;

		const summary = commitSummaryFromWire(first);
		const diff = await (diffPromise ?? fetchCommitDiffOrRoot(repoId, summary.fullSha));

		return { ...summary, ...diff };
	});
}

export async function listOwnerCommits(
	handleOrDid: string
): Promise<{ repo: Repo; commit: CommitSummary }[]> {
	const repos = (await listRepos(handleOrDid)).filter((r) => !r.isEmpty).slice(0, 8);
	const pages = await mapConcurrent(repos, CONCURRENCY, async (repo) => {
		try {
			const page = await listCommits(repo.id, repo.headOid ?? repo.defaultBranch);
			return page.commits.slice(0, 10).map((commit) => ({ repo, commit }));
		} catch {
			return [];
		}
	});

	return pages
		.flat()
		.sort((a, b) => b.commit.timestampMs - a.commit.timestampMs)
		.slice(0, 30);
}
