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

const BSKY_PUBLIC_API = 'https://public.api.bsky.app';
const DID_RE = /^did:(plc|web):[a-zA-Z0-9._:%-]+$/;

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

const ownerByDidCache = new Map<string, Promise<OwnerProfile>>();
const handleResolveCache = new Map<string, Promise<string | null>>();
const commitAuthorCache = new Map<string, Promise<OwnerProfile | null>>();

type AuthorLookup = { kind: 'did' | 'handle'; value: string; key: string };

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
	if (did.startsWith('did:plc:')) {
		return fetchOptionalJson<DidDoc>(`https://plc.directory/${encodeURIComponent(did)}`);
	}
	const host = decodeDidWeb(did);
	return host ? fetchOptionalJson<DidDoc>(`https://${host}/.well-known/did.json`) : Promise.resolve(null);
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
	return cached(handleResolveCache, lower, async () => {
		const data = await fetchOptionalJson<{ did?: string }>(
			xrpcUrl('com.atproto.identity.resolveHandle', { handle: lower }, BSKY_PUBLIC_API)
		);
		return data?.did ?? null;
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

export function resolveOwnerByDid(did: string): Promise<OwnerProfile> {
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
				const [tangledPrimary, bskyRecord] = await Promise.all([
					fetchPdsProfile(pds, did, 'org.tangled.actor.profile'),
					fetchPdsProfile(pds, did, 'app.bsky.actor.profile')
				]);
				const tangled =
					tangledPrimary ?? (await fetchPdsProfile(pds, did, 'sh.tangled.actor.profile'));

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

		handleResolveCache.set(handle.toLowerCase(), Promise.resolve(did));
		return {
			handle,
			displayName: draft.displayName || handle,
			avatar: draft.avatar,
			bio: draft.bio,
			links: draft.links,
			externalUrl: tangledUrl(handle)
		};
	});
}

function resolveAuthorLookup(lookup: AuthorLookup): Promise<OwnerProfile | null> {
	return cached(commitAuthorCache, lookup.key, async () => {
		const did = lookup.kind === 'did' ? lookup.value : await resolveHandleToDid(lookup.value);
		return did ? resolveOwnerByDid(did) : null;
	});
}

export async function enrichCommitMeta(
	hash: string,
	message: string,
	author: WireSignature,
	committer: WireSignature,
	fallbackAuthor = 'unknown',
	signature?: CommitSignature
): Promise<CommitMeta> {
	const { subject } = splitCommitMessage(message);
	const lookup = authorLookupFromCommit(author);
	const profile = lookup ? await resolveAuthorLookup(lookup) : null;
	return {
		sha: hash.slice(0, 7),
		fullSha: hash,
		message: subject,
		author: author.name || committer.name || fallbackAuthor,
		authorHandle: profile?.handle,
		authorAvatar: profile?.avatar,
		date: formatRelativeTime(author.when || committer.when),
		signature
	};
}

export async function enrichCommitSummaries(commits: WireCommit[]): Promise<CommitSummary[]> {
	const lookups = commits.map((c) => authorLookupFromCommit(c.author));
	const summaries: CommitSummary[] = commits.map((commit) => {
		const { subject, body } = splitCommitMessage(commit.message);
		const when = commit.author.when || commit.committer.when;
		return {
			sha: commit.hash.slice(0, 7),
			fullSha: commit.hash,
			group: formatDateGroup(when),
			message: subject,
			body,
			author: commit.author.name || commit.committer.name || 'unknown',
			date: formatRelativeTime(when),
			timestampMs: parseTimestampMs(when),
			signature: commit.signature
		};
	});

	const unique = new Map<string, AuthorLookup>();
	for (const lookup of lookups) {
		if (lookup && !unique.has(lookup.key)) unique.set(lookup.key, lookup);
	}
	if (unique.size === 0) return summaries;

	const resolved = new Map<string, OwnerProfile | null>();
	await mapConcurrent([...unique.values()], CONCURRENCY, async (lookup) => {
		resolved.set(lookup.key, await resolveAuthorLookup(lookup));
	});

	for (let i = 0; i < lookups.length; i++) {
		const lookup = lookups[i];
		const profile = lookup ? resolved.get(lookup.key) : null;
		if (profile) {
			summaries[i].authorHandle = profile.handle;
			summaries[i].authorAvatar = profile.avatar;
		}
	}
	return summaries;
}
