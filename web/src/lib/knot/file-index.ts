import { getTree } from './git.ts';
import { CONCURRENCY, mapConcurrent } from './xrpc.ts';

const MAX_INDEX_DIRS = 48;

export interface FileIndexStatus {
	done: boolean;
	capped: boolean;
}

const discoveredFiles = new Map<string, Set<string>>();
const indexState = new Map<string, FileIndexStatus>();
const inFlight = new Map<string, Promise<FileIndexStatus>>();

export function getCachedFiles(repoId: string, ref: string): string[] {
	const set = discoveredFiles.get(`${repoId}\0${ref}`);
	return set ? [...set].sort() : [];
}

export function getFileIndexStatus(repoId: string, ref: string): FileIndexStatus {
	return indexState.get(`${repoId}\0${ref}`) ?? { done: false, capped: false };
}

/**
 * Progressively walks repository directories (BFS, bounded by MAX_INDEX_DIRS)
 * using `getTree`'s shared cache so command-palette search covers unopened
 * folders without hammering the Knot on huge monorepos.
 */
export function indexRepoFiles(
	repoId: string,
	ref: string,
	onProgress: () => void,
	signal?: AbortSignal
): Promise<FileIndexStatus> {
	const key = `${repoId}\0${ref}`;
	const existing = indexState.get(key);
	if (existing?.done) return Promise.resolve(existing);

	const active = inFlight.get(key);
	if (active) {
		return active.then((status) => {
			if (!signal?.aborted) onProgress();
			return status;
		});
	}

	const walk = (async (): Promise<FileIndexStatus> => {
		let fileSet = discoveredFiles.get(key);
		if (!fileSet) {
			fileSet = new Set<string>();
			discoveredFiles.set(key, fileSet);
		}

		const visited = new Set<string>(['']);
		let frontier: string[] = [''];
		let fetchedDirs = 0;
		let capped = false;

		while (frontier.length > 0) {
			if (signal?.aborted) return { done: false, capped: false };

			const remaining = MAX_INDEX_DIRS - fetchedDirs;
			if (remaining <= 0) {
				capped = true;
				break;
			}
			const batch = frontier.slice(0, remaining);
			if (batch.length < frontier.length) capped = true;
			fetchedDirs += batch.length;

			const nextFrontier: string[] = [];
			await mapConcurrent(batch, CONCURRENCY, async (dir) => {
				if (signal?.aborted) return;
				try {
					const listing = await getTree(repoId, ref, dir);
					for (const entry of listing.entries) {
						if (entry.type === 'file') {
							fileSet.add(entry.path);
						} else if (entry.type === 'dir' && !visited.has(entry.path)) {
							visited.add(entry.path);
							nextFrontier.push(entry.path);
						}
					}
				} catch {
					// ignore individual directory read errors during background indexing
				}
			});

			if (signal?.aborted) return { done: false, capped: false };
			onProgress();
			frontier = nextFrontier;
		}

		const status = { done: true, capped };
		indexState.set(key, status);
		return status;
	})().finally(() => {
		inFlight.delete(key);
	});

	inFlight.set(key, walk);
	return walk;
}
