import { getContext, setContext } from 'svelte';
import { goto } from '$app/navigation';
import type { CommitSummary, GitRef, LanguageStat, Repo } from '#lib/knot/types.ts';
import { repoHref } from '#lib/utils/format.ts';
import { uiState } from './ui.svelte.ts';

const REPO_CTX = Symbol('prusik-repo');

interface RepoContext {
	readonly repo: Repo;
	readonly base: string;
	readonly gitRef: string;
	readonly branches: GitRef[];
	readonly tags: GitRef[];
	readonly refsLoading: boolean;
	readonly languages: LanguageStat[];
	readonly headCommit: CommitSummary | undefined;
	browseAt(ref: string): void;
}

export function setRepoContext(opts: {
	getRepo: () => Repo;
	getBranches: () => GitRef[];
	getTags: () => GitRef[];
	getRefsLoading: () => boolean;
	getLanguages: () => LanguageStat[];
	getHeadCommit: () => CommitSummary | undefined;
}) {
	setContext<RepoContext>(REPO_CTX, {
		get repo() {
			return opts.getRepo();
		},
		get base() {
			const r = opts.getRepo();
			return repoHref(r.owner, r.name);
		},
		get gitRef() {
			const r = opts.getRepo();
			return uiState.getRef(r.id, r.defaultBranch);
		},
		get branches() {
			return opts.getBranches();
		},
		get tags() {
			return opts.getTags();
		},
		get refsLoading() {
			return opts.getRefsLoading();
		},
		get languages() {
			return opts.getLanguages();
		},
		get headCommit() {
			return opts.getHeadCommit();
		},
		browseAt(ref: string) {
			const r = opts.getRepo();
			uiState.setRef(r.id, ref);
			goto(repoHref(r.owner, r.name));
		}
	});
}

export function useRepoContext(): RepoContext {
	return getContext<RepoContext>(REPO_CTX);
}
