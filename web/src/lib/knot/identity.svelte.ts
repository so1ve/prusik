import { splitCommitMessage } from '#lib/utils/format.ts';
import { formatDateGroup, formatRelativeTime, parseTimestampMs } from '#lib/utils/time.ts';
import type { CommitMeta, CommitSignature, CommitSummary, OwnerProfile } from './types.ts';
import {
	CONCURRENCY,
	cached,
	decodeDidWeb,
	fetchOptionalJson,
	mapConcurrent,
	safeHttpUrl,
	xrpcUrl
} from './xrpc.ts';

export interface WireSignature {
	name: string;
	email: string;
	when: string;
}

export interface WireCommit {
	hash: string;
	author: WireSignature;
	committer: WireSignature;
	message: string;
	signature?: CommitSignature;
}

interface DidDoc {
	alsoKnownAs?: string[];
	service?: {
		id?: string;
		type?: string;
		serviceEndpoint?: string;
	}[];
}

interface PdsProfileRecord {
	value?: {
		displayName?: string;
		description?: string;
		links?: unknown[];
		avatar?: {
			ref?: {
				$link?: string;
			};
		};
	};
}

interface BskyProfile {
	handle?: string;
	displayName?: string;
	description?: string;
	avatar?: string;
}

interface StoredEntry<T> {
	v: T;
	exp: number;
}

type AuthorLookup = { kind: 'did' | 'handle'; value: string; key: string };

const BSKY_PUBLIC_API = 'https://public.api.bsky.app';
const DID_RE = /^did:(plc|web):[a-zA-Z0-9._:%-]+$/;
const STORAGE_PREFIX = 'prusik:id:v1:';
const OWNER_TTL_MS = 12 * 60 * 60 * 1000;
const HANDLE_TTL_MS = 12 * 60 * 60 * 1000;
const HANDLE_MISS_TTL_MS = 10 * 60 * 1000;

const GENERIC_EMAIL_DOMAINS = new Set([
	'gmail.com',
	'googlemail.com',
	'outlook.com',
	'hotmail.com',
	'live.com',
	'msn.com',
	'icloud.com',
	'me.com',
	'mac.com',
	'proton.me',
	'protonmail.com',
	'pm.me',
	'yahoo.com',
	'ymail.com',
	'qq.com',
	'163.com',
	'126.com',
	'foxmail.com',
	'sina.com',
	'fastmail.com',
	'hey.com',
	'aol.com',
	'zoho.com',
	'gmx.com',
	'yandex.com',
	'users.noreply.github.com',
	'noreply.github.com',
	'users.noreply.gitlab.com',
	'noreply.codeberg.org',
	'example.com',
	'example.org',
	'localhost',
	'tangled.org'
]);

const didDocCache = new Map<string, Promise<DidDoc | null>>();
const ownerByDidCache = new Map<string, Promise<OwnerProfile>>();
const ownerHandleCache = new Map<string, Promise<string>>();
const handleResolveCache = new Map<string, Promise<string | null>>();
const commitAuthorCache = new Map<string, Promise<OwnerProfile | null>>();

const ownerSyncCache = new Map<string, OwnerProfile>();
const handleSyncCache = new Map<string, string | null>();
const authorProfiles = $state<Record<string, OwnerProfile | null>>({});

function readStorage<T>(key: string): { hit: true; value: T } | { hit: false } {
	if (typeof localStorage === 'undefined') return { hit: false };
	try {
		const raw = localStorage.getItem(STORAGE_PREFIX + key);
		if (!raw) return { hit: false };
		const parsed = JSON.parse(raw) as StoredEntry<T>;
		if (typeof parsed?.exp === 'number' && parsed.exp > Date.now()) {
			return { hit: true, value: parsed.v };
		}
		localStorage.removeItem(STORAGE_PREFIX + key);
	} catch {
		// ignore storage errors
	}
	return { hit: false };
}

function writeStorage<T>(key: string, value: T, ttlMs: number): void {
	if (typeof localStorage === 'undefined') return;
	try {
		const entry: StoredEntry<T> = { v: value, exp: Date.now() + ttlMs };
		localStorage.setItem(STORAGE_PREFIX + key, JSON.stringify(entry));
	} catch {
		// ignore quota/private-mode errors
	}
}

function peekOwnerByDid(did: string): OwnerProfile | undefined {
	const mem = ownerSyncCache.get(did);
	if (mem) return mem;
	const stored = readStorage<OwnerProfile>(`did:${did}`);
	if (stored.hit && stored.value?.handle) {
		ownerSyncCache.set(did, stored.value);
		const lower = stored.value.handle.toLowerCase();
		if (!handleSyncCache.has(lower)) handleSyncCache.set(lower, did);
		return stored.value;
	}
	return undefined;
}

function peekHandleToDid(lower: string): { hit: true; value: string | null } | { hit: false } {
	if (handleSyncCache.has(lower)) {
		return { hit: true, value: handleSyncCache.get(lower) ?? null };
	}
	const stored = readStorage<string | null>(`handle:${lower}`);
	if (stored.hit) {
		handleSyncCache.set(lower, stored.value);
		return { hit: true, value: stored.value };
	}
	return { hit: false };
}

function rememberHandle(handle: string, did: string | null, persist = true): void {
	const lower = handle.trim().toLowerCase();
	if (!lower) return;
	handleSyncCache.set(lower, did);
	handleResolveCache.set(lower, Promise.resolve(did));
	if (persist) {
		writeStorage(`handle:${lower}`, did, did ? HANDLE_TTL_MS : HANDLE_MISS_TTL_MS);
	}
}

function rememberOwner(did: string, profile: OwnerProfile, persist: boolean): void {
	ownerSyncCache.set(did, profile);
	authorProfiles[`did:${did}`] = profile;
	if (profile.handle && profile.handle !== did) {
		const lower = profile.handle.toLowerCase();
		authorProfiles[`handle:${lower}`] = profile;
		rememberHandle(lower, did, persist);
	}
	if (persist) {
		writeStorage(`did:${did}`, profile, OWNER_TTL_MS);
	}
}

export function getAuthorProfile(key?: string): OwnerProfile | undefined {
	if (!key) return undefined;
	return authorProfiles[key] ?? undefined;
}

export function tangledUrl(owner: string, repo?: string): string {
	const base = `https://tangled.org/${encodeURIComponent(owner)}`;
	return repo ? `${base}/${encodeURIComponent(repo)}` : base;
}

function authorLookupFromCommit(sig: WireSignature): AuthorLookup | null {
	const email = sig.email.trim();
	if (DID_RE.test(email)) return { kind: 'did', value: email, key: `did:${email}` };

	const name = sig.name.trim();
	if (DID_RE.test(name)) return { kind: 'did', value: name, key: `did:${name}` };

	const lowerName = name.toLowerCase();
	if (lowerName.includes('.') && /^[a-z0-9.-]+$/.test(lowerName)) {
		return { kind: 'handle', value: lowerName, key: `handle:${lowerName}` };
	}

	const at = email.lastIndexOf('@');
	if (at > 0) {
		const domain = email.slice(at + 1).trim().toLowerCase();
		if (
			domain.includes('.') &&
			!domain.endsWith('.local') &&
			!domain.endsWith('.internal') &&
			!GENERIC_EMAIL_DOMAINS.has(domain) &&
			/^[a-z0-9.-]+$/.test(domain)
		) {
			return { kind: 'handle', value: domain, key: `handle:${domain}` };
		}
	}
	return null;
}

function fetchDidDocument(did: string): Promise<DidDoc | null> {
	return cached(didDocCache, did, () => {
		if (did.startsWith('did:plc:')) {
			return fetchOptionalJson<DidDoc>(`https://plc.directory/${encodeURIComponent(did)}`);
		}
		const host = decodeDidWeb(did);
		return host
			? fetchOptionalJson<DidDoc>(`https://${host}/.well-known/did.json`)
			: Promise.resolve(null);
	});
}

function fetchPdsProfile(
	pds: string,
	did: string,
	collection: string
): Promise<PdsProfileRecord | null> {
	return fetchOptionalJson<PdsProfileRecord>(
		xrpcUrl('com.atproto.repo.getRecord', { repo: did, collection, rkey: 'self' }, pds)
	);
}

export function resolveHandleToDid(handle: string): Promise<string | null> {
	const lower = handle.trim().toLowerCase();
	if (!lower) return Promise.resolve(null);
	const syncHit = peekHandleToDid(lower);
	if (syncHit.hit) return Promise.resolve(syncHit.value);
	return cached(handleResolveCache, lower, async () => {
		const data = await fetchOptionalJson<{ did?: string }>(
			xrpcUrl('com.atproto.identity.resolveHandle', { handle: lower }, BSKY_PUBLIC_API)
		);
		const did = data?.did ?? null;
		rememberHandle(lower, did, true);
		return did;
	});
}

interface ProfileDraft {
	displayName: string;
	bio?: string;
	avatar?: string;
	links?: string[];
}

function mergeProfileFields(
	draft: ProfileDraft,
	source: { displayName?: string; bio?: string; avatar?: string; links?: string[] }
) {
	if (!draft.displayName && source.displayName?.trim()) {
		draft.displayName = source.displayName.trim();
	}
	if (!draft.bio && source.bio?.trim()) {
		draft.bio = source.bio.trim();
	}
	if (!draft.avatar && source.avatar) {
		draft.avatar = source.avatar;
	}
	if (!draft.links && source.links && source.links.length > 0) {
		draft.links = source.links;
	}
}

function extractPdsFields(
	record: PdsProfileRecord | null,
	pds: string,
	did: string
): { displayName?: string; bio?: string; avatar?: string; links?: string[] } | null {
	const val = record?.value;
	if (!val) return null;
	const blobCid = val.avatar?.ref?.$link;
	const avatar =
		typeof blobCid === 'string' && blobCid
			? xrpcUrl('com.atproto.sync.getBlob', { did, cid: blobCid }, pds)
			: undefined;
	const links = Array.isArray(val.links)
		? val.links
				.filter((u): u is string => typeof u === 'string')
				.map((u) => safeHttpUrl(u))
				.filter((u): u is string => Boolean(u))
		: undefined;
	return {
		displayName: typeof val.displayName === 'string' ? val.displayName : undefined,
		bio: typeof val.description === 'string' ? val.description : undefined,
		avatar,
		links
	};
}

/**
 * Resolves only the owner's handle as quickly as possible (0 ms when cached in
 * localStorage, or a single DID document read on cold visits) while warming the
 * full profile (avatar/bio/links) in the background.
 */
export function resolveOwnerHandle(did: string): Promise<string> {
	const syncHit = peekOwnerByDid(did);
	if (syncHit) return Promise.resolve(syncHit.handle);

	return cached(ownerHandleCache, did, async () => {
		const doc = await fetchDidDocument(did);
		const aka = doc?.alsoKnownAs?.find((entry) => entry.startsWith('at://'));
		const handle = aka ? aka.slice('at://'.length) : (decodeDidWeb(did) ?? undefined);
		if (handle) {
			rememberHandle(handle, did, true);
			void resolveOwnerByDid(did);
			return handle;
		}
		return (await resolveOwnerByDid(did)).handle;
	});
}

export function resolveOwnerByDid(did: string): Promise<OwnerProfile> {
	const syncHit = peekOwnerByDid(did);
	if (syncHit) return Promise.resolve(syncHit);

	return cached(ownerByDidCache, did, async () => {
		let handle = did;
		const draft: ProfileDraft = { displayName: '' };

		const doc = await fetchDidDocument(did);
		if (doc) {
			const aka = doc.alsoKnownAs?.find((entry) => entry.startsWith('at://'));
			if (aka) handle = aka.slice('at://'.length);

			const pds = safeHttpUrl(
				doc.service?.find(
					(s) => s.id === '#atproto_pds' || s.type === 'AtprotoPersonalDataServer'
				)?.serviceEndpoint
			)?.replace(/\/+$/, '');

			if (pds) {
				const [tangledPrimary, tangledLegacy, bskyRecord] = await Promise.all([
					fetchPdsProfile(pds, did, 'org.tangled.actor.profile'),
					fetchPdsProfile(pds, did, 'sh.tangled.actor.profile'),
					fetchPdsProfile(pds, did, 'app.bsky.actor.profile')
				]);
				const tangled = tangledPrimary ?? tangledLegacy;

				const tangledFields = extractPdsFields(tangled, pds, did);
				if (tangledFields) mergeProfileFields(draft, tangledFields);

				const bskyFields = extractPdsFields(bskyRecord, pds, did);
				if (bskyFields) mergeProfileFields(draft, bskyFields);
			}
		} else {
			handle = decodeDidWeb(did) ?? did;
		}

		// Fallback to Bluesky AppView only when DID Doc / PDS still lacked handle or avatar
		if (handle === did || !draft.avatar) {
			const profile = await fetchOptionalJson<BskyProfile>(
				xrpcUrl('app.bsky.actor.getProfile', { actor: did }, BSKY_PUBLIC_API)
			);
			if (profile) {
				if (handle === did && profile.handle) handle = profile.handle;
				mergeProfileFields(draft, {
					displayName: profile.displayName,
					bio: profile.description,
					avatar: safeHttpUrl(profile.avatar)
				});
			}
		}

		const resolved: OwnerProfile = {
			handle,
			displayName: draft.displayName || handle,
			avatar: draft.avatar,
			bio: draft.bio,
			links: draft.links,
			externalUrl: tangledUrl(handle)
		};
		rememberOwner(did, resolved, Boolean(doc || handle !== did || draft.avatar));
		return resolved;
	});
}

function peekAuthorLookup(lookup: AuthorLookup): { hit: true; profile: OwnerProfile | null } | { hit: false } {
	if (lookup.key in authorProfiles) {
		return { hit: true, profile: authorProfiles[lookup.key] ?? null };
	}
	if (lookup.kind === 'did') {
		const owner = peekOwnerByDid(lookup.value);
		if (owner) {
			authorProfiles[lookup.key] = owner;
			return { hit: true, profile: owner };
		}
		return { hit: false };
	}
	const handleHit = peekHandleToDid(lookup.value);
	if (!handleHit.hit) return { hit: false };
	if (!handleHit.value) {
		authorProfiles[lookup.key] = null;
		return { hit: true, profile: null };
	}
	const owner = peekOwnerByDid(handleHit.value);
	if (owner) {
		authorProfiles[lookup.key] = owner;
		return { hit: true, profile: owner };
	}
	return { hit: false };
}

function resolveAuthorLookup(lookup: AuthorLookup): Promise<OwnerProfile | null> {
	return cached(commitAuthorCache, lookup.key, async () => {
		const did = lookup.kind === 'did' ? lookup.value : await resolveHandleToDid(lookup.value);
		const profile = did ? await resolveOwnerByDid(did) : null;
		authorProfiles[lookup.key] = profile;
		return profile;
	});
}

function hydrateAuthorLookups(lookups: readonly AuthorLookup[]): void {
	const pending: AuthorLookup[] = [];
	const seen = new Set<string>();
	for (const lookup of lookups) {
		if (seen.has(lookup.key) || lookup.key in authorProfiles) continue;
		seen.add(lookup.key);
		if (peekAuthorLookup(lookup).hit) continue;
		pending.push(lookup);
	}
	if (pending.length === 0) return;
	void mapConcurrent(pending, CONCURRENCY, (lookup) =>
		resolveAuthorLookup(lookup).catch(() => null)
	);
}

export function commitMetaFromWire(
	hash: string,
	message: string,
	author: WireSignature,
	committer: WireSignature,
	fallbackAuthor = 'unknown',
	signature?: CommitSignature
): CommitMeta {
	const { subject } = splitCommitMessage(message);
	const lookup = authorLookupFromCommit(author);
	let profile: OwnerProfile | null | undefined;
	if (lookup) {
		const hit = peekAuthorLookup(lookup);
		if (hit.hit) profile = hit.profile;
		else hydrateAuthorLookups([lookup]);
	}
	return {
		sha: hash.slice(0, 7),
		fullSha: hash,
		message: subject,
		author: author.name || committer.name || fallbackAuthor,
		authorKey: lookup?.key,
		authorHandle: profile?.handle,
		authorAvatar: profile?.avatar,
		date: formatRelativeTime(author.when || committer.when),
		signature
	};
}

export function commitSummariesFromWire(commits: WireCommit[]): CommitSummary[] {
	const toHydrate: AuthorLookup[] = [];
	const summaries: CommitSummary[] = commits.map((commit) => {
		const { subject, body } = splitCommitMessage(commit.message);
		const when = commit.author.when || commit.committer.when;
		const lookup = authorLookupFromCommit(commit.author);
		let profile: OwnerProfile | null | undefined;
		if (lookup) {
			const hit = peekAuthorLookup(lookup);
			if (hit.hit) profile = hit.profile;
			else toHydrate.push(lookup);
		}
		return {
			sha: commit.hash.slice(0, 7),
			fullSha: commit.hash,
			group: formatDateGroup(when),
			message: subject,
			body,
			author: commit.author.name || commit.committer.name || 'unknown',
			authorKey: lookup?.key,
			authorHandle: profile?.handle,
			authorAvatar: profile?.avatar,
			date: formatRelativeTime(when),
			timestampMs: parseTimestampMs(when),
			signature: commit.signature
		};
	});

	if (toHydrate.length > 0) hydrateAuthorLookups(toHydrate);
	return summaries;
}
