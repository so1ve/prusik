import { tangledUrl } from '#lib/utils/format.ts';
import type { OwnerProfile } from './types.ts';
import { cached, decodeDidWeb, fetchOptionalJson, safeHttpUrl, xrpcUrl } from './xrpc.ts';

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
const STORAGE_PREFIX = 'prusik:id:v1:';
const HIT_TTL_MS = 12 * 60 * 60 * 1000;
const MISS_TTL_MS = 10 * 60 * 1000;

class TtlCache<V> {
	private readonly mem = new Map<string, { v: V; exp: number }>();
	private readonly inflight = new Map<string, Promise<V>>();

	constructor(private readonly prefix: string) {}

	peek(key: string): V | undefined {
		const now = Date.now();
		const entry = this.mem.get(key);
		if (entry) {
			if (entry.exp > now) return entry.v;
			this.mem.delete(key);
		}

		if (typeof localStorage === 'undefined') return undefined;

		const storageKey = STORAGE_PREFIX + this.prefix + key;
		try {
			const raw = localStorage.getItem(storageKey);
			if (!raw) return undefined;

			const parsed = JSON.parse(raw) as { v?: V; exp?: number } | null;
			if (
				parsed &&
				parsed.v !== undefined &&
				typeof parsed.exp === 'number' &&
				parsed.exp > now
			) {
				this.mem.set(key, { v: parsed.v, exp: parsed.exp });
				return parsed.v;
			}

			localStorage.removeItem(storageKey);
		} catch {
			// ignore storage errors
		}

		return undefined;
	}

	set(key: string, value: V, ttlMs: number): void {
		if (ttlMs <= 0) return;

		const entry = { v: value, exp: Date.now() + ttlMs };
		this.mem.set(key, entry);

		if (typeof localStorage === 'undefined') return;

		try {
			localStorage.setItem(STORAGE_PREFIX + this.prefix + key, JSON.stringify(entry));
		} catch {
			// ignore quota/private-mode errors
		}
	}

	load(key: string, loader: () => Promise<V>, ttlFor: (value: V) => number): Promise<V> {
		const hit = this.peek(key);
		if (hit !== undefined) return Promise.resolve(hit);

		const existing = this.inflight.get(key);
		if (existing) return existing;

		const pending = loader()
			.then((value) => {
				this.set(key, value, ttlFor(value));
				return value;
			})
			.finally(() => {
				this.inflight.delete(key);
			});

		this.inflight.set(key, pending);

		return pending;
	}
}

const didDocs = new Map<string, Promise<DidDoc | null>>();
const profiles = new TtlCache<OwnerProfile>('did:');
const didHandles = new TtlCache<string>('did-handle:');
const handleDids = new TtlCache<string | null>('handle:');

export function isDid(value: string): boolean {
	return DID_RE.test(value);
}

export function peekProfileByDid(did: string): OwnerProfile | undefined {
	const hit = profiles.peek(did);
	return hit?.handle ? hit : undefined;
}

function fetchDidDocument(did: string): Promise<DidDoc | null> {
	const webHost = did.startsWith('did:plc:') ? null : decodeDidWeb(did);
	const url = did.startsWith('did:plc:')
		? `https://plc.directory/${encodeURIComponent(did)}`
		: webHost
			? `https://${webHost}/.well-known/did.json`
			: null;
	if (!url) return Promise.resolve(null);

	return cached(didDocs, did, async () => {
		const doc = await fetchOptionalJson<DidDoc>(url);
		if (!doc) didDocs.delete(did);

		return doc;
	});
}

function handleFromDidDoc(doc: DidDoc | null, did: string): string | undefined {
	const aka = doc?.alsoKnownAs?.find((entry) => entry.startsWith('at://'));
	return aka ? aka.slice('at://'.length) : (decodeDidWeb(did) ?? undefined);
}

function pdsFromDidDoc(doc: DidDoc | null): string | undefined {
	return safeHttpUrl(
		doc?.service?.find((s) => s.id === '#atproto_pds' || s.type === 'AtprotoPersonalDataServer')
			?.serviceEndpoint
	)?.replace(/\/+$/, '');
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

function trimStr(val: unknown): string | undefined {
	return typeof val === 'string' ? val.trim() || undefined : undefined;
}

function parsePdsProfile(
	record: PdsProfileRecord | null,
	pds: string,
	did: string
): Partial<OwnerProfile> {
	const val = record?.value;
	if (!val) return {};

	const blobCid = trimStr(val.avatar?.ref?.$link);
	const links = Array.isArray(val.links)
		? val.links
				.filter((u): u is string => typeof u === 'string')
				.map(safeHttpUrl)
				.filter((u): u is string => Boolean(u))
		: undefined;

	return {
		displayName: trimStr(val.displayName),
		bio: trimStr(val.description),
		avatar: blobCid ? xrpcUrl('com.atproto.sync.getBlob', { did, cid: blobCid }, pds) : undefined,
		links: links?.length ? links : undefined
	};
}

export function resolveHandleToDid(handle: string): Promise<string | null> {
	const lower = handle.trim().toLowerCase();
	if (!lower) return Promise.resolve(null);

	return handleDids.load(
		lower,
		async () => {
			const data = await fetchOptionalJson<{ did?: string }>(
				xrpcUrl('com.atproto.identity.resolveHandle', { handle: lower }, BSKY_PUBLIC_API)
			);

			return data?.did ?? null;
		},
		(did) => (did ? HIT_TTL_MS : MISS_TTL_MS)
	);
}

export function resolveOwnerHandle(did: string): Promise<string> {
	const cachedProfile = peekProfileByDid(did);
	if (cachedProfile) return Promise.resolve(cachedProfile.handle);

	return didHandles.load(
		did,
		async () => {
			const handle = handleFromDidDoc(await fetchDidDocument(did), did);
			if (handle) {
				handleDids.set(handle.toLowerCase(), did, HIT_TTL_MS);
				return handle;
			}

			return (await resolveOwnerByDid(did)).handle;
		},
		(handle) => (handle !== did ? HIT_TTL_MS : 0)
	);
}

export function resolveOwnerByDid(did: string): Promise<OwnerProfile> {
	return profiles.load(
		did,
		async () => {
			const doc = await fetchDidDocument(did);
			let handle = handleFromDidDoc(doc, did) ?? did;
			const pds = pdsFromDidDoc(doc);

			let tangled: Partial<OwnerProfile> = {};
			let bsky: Partial<OwnerProfile> = {};
			if (pds) {
				const [tangledPrimary, bskyRecord] = await Promise.all([
					fetchPdsProfile(pds, did, 'org.tangled.actor.profile'),
					fetchPdsProfile(pds, did, 'app.bsky.actor.profile')
				]);
				const tangledRecord =
					tangledPrimary ?? (await fetchPdsProfile(pds, did, 'sh.tangled.actor.profile'));
				tangled = parsePdsProfile(tangledRecord, pds, did);
				bsky = parsePdsProfile(bskyRecord, pds, did);
			}

			let appView: BskyProfile | null = null;
			if (handle === did || !(tangled.avatar ?? bsky.avatar)) {
				appView = await fetchOptionalJson<BskyProfile>(
					xrpcUrl('app.bsky.actor.getProfile', { actor: did }, BSKY_PUBLIC_API)
				);
				if (handle === did && appView?.handle) handle = appView.handle;
			}

			const profile: OwnerProfile = {
				handle,
				displayName:
					tangled.displayName || bsky.displayName || appView?.displayName?.trim() || handle,
				avatar: tangled.avatar ?? bsky.avatar ?? safeHttpUrl(appView?.avatar),
				bio: tangled.bio || bsky.bio || appView?.description?.trim() || undefined,
				links: tangled.links ?? bsky.links,
				externalUrl: tangledUrl(handle)
			};

			if (handle !== did) {
				didHandles.set(did, handle, HIT_TTL_MS);
				handleDids.set(handle.toLowerCase(), did, HIT_TTL_MS);
			}

			return profile;
		},
		(profile) =>
			profile.handle !== did || profile.avatar || profile.bio || profile.displayName !== did
				? HIT_TTL_MS
				: 0
	);
}
