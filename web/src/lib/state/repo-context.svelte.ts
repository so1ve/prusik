import { getContext, setContext } from 'svelte';
import { goto } from '$app/navigation';
import {
	getOwner,
	getRepoHeadCommit,
	getRepoLanguages,
	getRepoRefs,
	type RepoRefs
} from '#lib/knot/git.ts';
import { listIssues, listPulls } from '#lib/knot/social.ts';
import type {
	CommitSummary,
	GitRef,
	Issue,
	LanguageStat,
	OwnerProfile,
	PullRequest,
	Repo
} from '#lib/knot/types.ts';
import { encodePathSegments, repoHref } from '#lib/utils/format.ts';
import { AsyncResource } from './async.svelte.ts';
import { uiState } from './ui.svelte.ts';

const REPO_CTX = Symbol('prusik-repo');

export class RepoContext {
	private readonly getRepo: () => Repo | undefined;
	private readonly refsReq: AsyncResource<RepoRefs>;
	private readonly headCommitReq: AsyncResource<CommitSummary>;
	private readonly langsReq: AsyncResource<LanguageStat[]>;
	private readonly ownerReq: AsyncResource<OwnerProfile>;
	private readonly socialReq: AsyncResource<[Issue[], PullRequest[]]>;

	constructor(getRepo: () => Repo | undefined) {
		this.getRepo = getRepo;

		this.refsReq = new AsyncResource(() => {
			const r = this.activeRepo;
			return r ? getRepoRefs(r.id).catch(() => undefined) : null;
		});

		this.headCommitReq = new AsyncResource(() => {
			const r = this.activeRepo;
			return r ? getRepoHeadCommit(r.id, r.headOid ?? r.defaultBranch).catch(() => undefined) : null;
		});

		this.langsReq = new AsyncResource(() => {
			const r = this.activeRepo;
			return r ? getRepoLanguages(r.id, r.headOid ?? r.defaultBranch).catch(() => []) : null;
		});

		this.ownerReq = new AsyncResource(() => {
			const r = this.getRepo();
			return r ? getOwner(r.ownerDid).catch(() => undefined) : null;
		});

		this.socialReq = new AsyncResource(() => {
			const r = this.getRepo();

			return r
				? Promise.all([
						listIssues(r.id, r.defaultBranch).catch(() => []),
						listPulls(r.id, r.defaultBranch).catch(() => [])
					])
				: null;
		});
	}

	private get activeRepo(): Repo | undefined {
		const r = this.getRepo();
		return r && !r.isEmpty ? r : undefined;
	}

	get repo(): Repo {
		return this.getRepo()!;
	}

	get base(): string {
		const r = this.repo;
		return repoHref(r.owner, r.name);
	}

	get gitRef(): string {
		const r = this.repo;
		return uiState.getRef(r.id, r.defaultBranch);
	}

	get branches(): GitRef[] {
		return this.refsReq.data?.branches ?? [];
	}

	get tags(): GitRef[] {
		return this.refsReq.data?.tags ?? [];
	}

	get languages(): LanguageStat[] {
		return this.langsReq.data ?? [];
	}

	get headCommit(): CommitSummary | undefined {
		return this.headCommitReq.data;
	}

	get ownerProfile(): OwnerProfile | undefined {
		return this.ownerReq.data;
	}

	get openIssuesCount(): number | undefined {
		return this.socialReq.data?.[0].filter((i) => i.state === 'open').length;
	}

	get openPullsCount(): number | undefined {
		return this.socialReq.data?.[1].filter((p) => p.state === 'open').length;
	}

	browseAt(ref: string) {
		uiState.setRef(this.repo.id, ref);
		goto(this.base);
	}

	openFileAt(ref: string, path: string) {
		uiState.setRef(this.repo.id, ref);
		uiState.expandParents(this.repo.id, path);
		goto(`${this.base}/blob/${encodePathSegments(path)}`);
	}
}

export function createRepoContext(getRepo: () => Repo | undefined): RepoContext {
	const ctx = new RepoContext(getRepo);
	setContext(REPO_CTX, ctx);

	return ctx;
}

export function useRepoContext(): RepoContext {
	return getContext<RepoContext>(REPO_CTX);
}

export function isSameRepoNav(
	from?: { params?: Record<string, string> | null } | null,
	to?: { params?: Record<string, string> | null } | null
): boolean {
	return Boolean(
		from &&
			to &&
			from.params?.owner === to.params?.owner &&
			from.params?.repo === to.params?.repo
	);
}
