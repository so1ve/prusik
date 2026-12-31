export const CONCURRENCY = 6;

export const KNOT_BASE_URL = (import.meta.env?.VITE_KNOT_URL ?? '').trim().replace(/\/+$/, '');

export class HttpError extends Error {
	readonly status: number;

	constructor(status: number, message: string) {
		super(message);
		this.status = status;
	}
}

export function getFallbackHost(): string {
	if (KNOT_BASE_URL) {
		try {
			return new URL(KNOT_BASE_URL).host;
		} catch {
			// fall through
		}
	}
	if (typeof window !== 'undefined' && window.location.host) {
		return window.location.host;
	}
	return 'prusik';
}

export function originForLinks(): string {
	if (KNOT_BASE_URL) return KNOT_BASE_URL;
	if (typeof window !== 'undefined' && window.location.origin) {
		return window.location.origin;
	}
	return '';
}

export function decodeDidWeb(did: string): string | null {
	if (!did.startsWith('did:web:')) return null;
	const raw = did.slice('did:web:'.length);
	try {
		return decodeURIComponent(raw);
	} catch {
		return raw;
	}
}

export function xrpcUrl(
	nsid: string,
	params?: Record<string, string | number | undefined>,
	baseUrl = KNOT_BASE_URL
): string {
	const url = `${baseUrl}/xrpc/${nsid}`;
	if (!params) return url;
	const qs = new URLSearchParams();
	for (const [k, v] of Object.entries(params)) {
		if (v !== undefined && v !== '') {
			qs.set(k, String(v));
		}
	}
	const str = qs.toString();
	return str ? `${url}?${str}` : url;
}

export async function fetchJson<T>(
	nsid: string,
	params?: Record<string, string | number | undefined>
): Promise<T> {
	const res = await fetch(xrpcUrl(nsid, params), {
		headers: { Accept: 'application/json' }
	});
	if (!res.ok) {
		let detail = `${res.status} ${res.statusText}`;
		try {
			const body = (await res.json()) as { message?: string; error?: string };
			detail = body.message || body.error || detail;
		} catch {
			// ignore non-JSON error body
		}
		throw new HttpError(res.status, detail);
	}
	return (await res.json()) as T;
}

export async function fetchOptionalJson<T>(url: string): Promise<T | null> {
	try {
		const res = await fetch(url, { headers: { Accept: 'application/json' } });
		return res.ok ? ((await res.json()) as T) : null;
	} catch {
		return null;
	}
}

export async function paginateXrpc<T, R extends { cursor?: string }>(
	nsid: string,
	params: Record<string, string | number | undefined>,
	extract: (page: R) => readonly T[],
	maxPages: number
): Promise<T[]> {
	const out: T[] = [];
	let cursor: string | undefined;
	for (let page = 0; page < maxPages; page++) {
		const res = await fetchJson<R>(nsid, { ...params, cursor });
		const items = extract(res);
		out.push(...items);
		if (!res.cursor || items.length === 0) break;
		cursor = res.cursor;
	}
	return out;
}

export function cached<V>(
	map: Map<string, Promise<V>>,
	key: string,
	loader: () => Promise<V>
): Promise<V> {
	const hit = map.get(key);
	if (hit) return hit;
	const pending = loader().catch((err) => {
		map.delete(key);
		throw err;
	});
	map.set(key, pending);
	return pending;
}

export function cachedOnce<V>(loader: () => Promise<V>): () => Promise<V> {
	let pending: Promise<V> | undefined;
	return () => {
		pending ??= loader().catch((err) => {
			pending = undefined;
			throw err;
		});
		return pending;
	};
}

export async function mapConcurrent<T, R>(
	items: readonly T[],
	limit: number,
	fn: (item: T, index: number) => Promise<R>
): Promise<R[]> {
	const results = new Array<R>(items.length);
	let next = 0;
	const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
		while (true) {
			const idx = next++;
			if (idx >= items.length) break;
			results[idx] = await fn(items[idx], idx);
		}
	});
	await Promise.all(workers);
	return results;
}

export function safeHttpUrl(raw?: string): string | undefined {
	if (!raw) return undefined;
	try {
		const url = new URL(raw);
		if (url.protocol === 'https:' || url.protocol === 'http:') return url.toString();
	} catch {
		// ignore malformed URLs
	}
	return undefined;
}
