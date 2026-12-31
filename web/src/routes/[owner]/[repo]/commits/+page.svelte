<script lang="ts">
	import { GitCommitHorizontal, Search } from '@lucide/svelte';
	import CommitList from '#lib/components/CommitList.svelte';
	import RefSwitcher from '#lib/components/RefSwitcher.svelte';
	import StateBox from '#lib/components/StateBox.svelte';
	import { listCommits } from '#lib/knot/git.ts';
	import { getAuthorProfile } from '#lib/knot/identity.svelte.ts';
	import type { CommitSummary } from '#lib/knot/types.ts';
	import { useRepoContext } from '#lib/state/repo-context.svelte.ts';
	import { uiState } from '#lib/state/ui.svelte.ts';

	const repoCtx = useRepoContext();
	let repo = $derived(repoCtx.repo);
	let repoBase = $derived(repoCtx.base);
	let gitRef = $derived(repoCtx.gitRef);
	let branches = $derived(repoCtx.branches);
	let tags = $derived(repoCtx.tags);

	let commits = $state<CommitSummary[]>([]);
	let nextCursor = $state<string | undefined>(undefined);
	let loading = $state(true);
	let loadingMore = $state(false);
	let error = $state<string | null>(null);
	let loadMoreError = $state<string | null>(null);
	let filter = $state('');
	let retryTick = $state(0);
	let loadGen = 0;

	$effect(() => {
		void retryTick;
		const repoId = repo.id;
		const ref = gitRef;
		const gen = ++loadGen;
		commits = [];
		nextCursor = undefined;
		loadingMore = false;
		loadMoreError = null;

		if (repo.isEmpty) {
			loading = false;
			error = null;
			return;
		}

		loading = true;
		error = null;
		listCommits(repoId, ref)
			.then((page) => {
				if (gen !== loadGen) return;
				commits = page.commits;
				nextCursor = page.cursor;
			})
			.catch((err) => {
				if (gen !== loadGen) return;
				error = err instanceof Error ? err.message : 'Failed to load commits.';
			})
			.finally(() => {
				if (gen === loadGen) loading = false;
			});
	});

	async function loadMore() {
		if (!nextCursor || loadingMore) return;
		const gen = loadGen;
		const repoId = repo.id;
		const ref = gitRef;
		loadingMore = true;
		loadMoreError = null;
		try {
			const page = await listCommits(repoId, ref, nextCursor);
			if (gen !== loadGen) return;
			const seen = new Set(commits.map((c) => c.fullSha));
			commits = [...commits, ...page.commits.filter((c) => !seen.has(c.fullSha))];
			nextCursor = page.cursor;
		} catch (err) {
			if (gen === loadGen) {
				loadMoreError = err instanceof Error ? err.message : 'Failed to load more commits.';
			}
		} finally {
			if (gen === loadGen) loadingMore = false;
		}
	}

	let filtered = $derived.by(() => {
		const q = filter.trim().toLowerCase();
		if (!q) return commits;
		return commits.filter((c) => {
			const handle = c.authorHandle ?? getAuthorProfile(c.authorKey)?.handle;
			return (
				c.message.toLowerCase().includes(q) ||
				c.author.toLowerCase().includes(q) ||
				(handle && handle.toLowerCase().includes(q)) ||
				c.fullSha.toLowerCase().startsWith(q)
			);
		});
	});
</script>

<div class="sheet clip">
	{#if !repo.isEmpty}
		<div class="commits-toolbar">
			<RefSwitcher
				{branches}
				{tags}
				value={gitRef}
				onchange={(nextRef) => uiState.setRef(repo.id, nextRef)}
			/>

			<div class="filter-wrap">
				<span class="filter-icon">
					<Search size={13.5} strokeWidth={1.8} />
				</span>
				<input
					type="search"
					bind:value={filter}
					placeholder="Filter commits"
					aria-label="Filter commits"
					class="search-input filter-input"
				/>
			</div>
		</div>
	{/if}

	{#if loading && commits.length === 0}
		<div class="skel-timeline">
			<div class="skel-group-head">
				<GitCommitHorizontal size={14} strokeWidth={1.75} />
				<div class="skel" style="height:12px;width:72px;"></div>
			</div>
			<div class="skel-card list-divided">
				{#each [0, 1, 2, 3, 4] as i (i)}
					<div class="skel-row">
						<div class="skel-left">
							<div
								class="skel"
								style="height:14px;width:{210 + ((i * 47) % 140)}px;max-width:100%;"
							></div>
							<div class="skel" style="height:12px;width:120px;"></div>
						</div>
						<div class="skel" style="height:24px;width:76px;"></div>
					</div>
				{/each}
			</div>
		</div>
	{:else if error && commits.length === 0}
		<StateBox message={error} actionLabel="Retry" onaction={() => retryTick++} />
	{:else if commits.length === 0}
		<StateBox message="No commits yet." />
	{:else if filtered.length === 0}
		<StateBox
			message="No matching commits in loaded history."
			actionLabel="Clear filter"
			onaction={() => (filter = '')}
		/>
	{:else}
		<CommitList commits={filtered} {repoBase} onbrowse={(sha) => repoCtx.browseAt(sha)} />

		{#if loadMoreError}
			<div class="load-more">
				<p class="load-more-error">{loadMoreError}</p>
				<button type="button" disabled={loadingMore} onclick={loadMore} class="ctrl ctrl-sm">
					Retry
				</button>
			</div>
		{:else if nextCursor}
			<div class="load-more">
				<button type="button" disabled={loadingMore} onclick={loadMore} class="ctrl ctrl-md">
					{loadingMore ? 'Loading…' : 'Load more commits'}
				</button>
			</div>
		{/if}
	{/if}
</div>

<style>
	.commits-toolbar {
		padding: 8px 14px;
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 8px;
		border-bottom: 1px solid var(--border);
	}
	.skel-timeline {
		padding: 18px 14px 20px;
		display: flex;
		flex-direction: column;
		gap: 10px;
	}
	.skel-group-head {
		display: flex;
		align-items: center;
		gap: 8px;
		color: var(--fg-subtle);
	}
	.skel-card {
		margin-left: 26px;
		border-radius: 8px;
		border: 1px solid var(--border);
		background: var(--bg-well);
		overflow: hidden;
	}
	.skel-row {
		padding: 11px 14px;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
	}
	.skel-left {
		flex: 1;
		display: flex;
		flex-direction: column;
		gap: 6px;
	}
	.load-more {
		padding: 0 16px 20px;
		text-align: center;
	}
	.load-more-error {
		margin-bottom: 8px;
		font-size: 12px;
		color: var(--danger);
	}
	@media (min-width: 640px) {
		.filter-wrap {
			width: 240px;
		}
		.skel-timeline {
			padding: 18px 20px 22px;
		}
	}
</style>
