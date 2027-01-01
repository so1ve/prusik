import { SvelteMap } from 'svelte/reactivity';
import { peekProfileByDid, resolveOwnerByDid } from '#lib/knot/identity.ts';
import type { OwnerProfile } from '#lib/knot/types.ts';

const loaded = new SvelteMap<string, OwnerProfile>();
const pending = new Set<string>();

export function getProfileByDid(did?: string): OwnerProfile | undefined {
	if (!did) return undefined;
	return loaded.get(did) ?? peekProfileByDid(did);
}

export function ensureProfile(did?: string): void {
	if (!did || loaded.has(did) || pending.has(did)) return;

	const cached = peekProfileByDid(did);
	if (cached) {
		loaded.set(did, cached);
		return;
	}

	pending.add(did);
	resolveOwnerByDid(did)
		.then((profile) => {
			loaded.set(did, profile);
		})
		.catch(() => {
			// allow retry on next mount
		})
		.finally(() => {
			pending.delete(did);
		});
}
