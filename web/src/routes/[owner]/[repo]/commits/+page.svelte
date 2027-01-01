<script lang="ts">
	import { GitCommitHorizontal, Search } from '@lucide/svelte';
	import CommitList from '#lib/components/CommitList.svelte';
	import RefSwitcher from '#lib/components/RefSwitcher.svelte';
	import StateBox from '#lib/components/StateBox.svelte';
	import { listCommits } from '#lib/knot/git.ts';
	import type { CommitSummary } from '#lib/knot/types.ts';
	import { AsyncResource } from '#lib/state/async.svelte.ts';
	import { getProfileByDid } from '#lib/state/profiles.svelte.ts';
	import { useRepoContext } from '#lib/state/repo-context.svelte.ts';

	const ctx = useRepoContext();

	const pageReq = new AsyncResource(
		() => (ctx.repo.isEmpty ? null : listCommits(ctx.repo.id, ctx.gitRef)),
		'Failed to load commits.'
	);

	let extraCommits = $state<CommitSummary[]>([]);
	let extraCursor = $state<string | undefined>(undefined);
	let hasLoadedMore = $state(false);
	let loadingMore = $state(false);
	let loadMoreError = $state<string | null>(null);
	let filter = $state('');
	let loadGen = 0;

	$effect(() => {
		void ctx.repo.id;
		void ctx.gitRef;
		loadGen++;
		extraCommits = [];
		extraCursor = undefined;
		hasLoadedMore = false;
		loadingMore = false;
		loadMoreError = null;
	});

	let commits = $derived([...(pageReq.data?.commits ?? []), ...extraCommits]);
	let nextCursor = $derived(hasLoadedMore ? extraCursor : pageReq.data?.cursor);

	async function loadMore() {
		if (!nextCursor || loadingMore) return;

		const gen = loadGen;
		loadingMore = true;
		loadMoreError = null;

		try {
			const page = await listCommits(ctx.repo.id, ctx.gitRef, nextCursor);
			if (gen !== loadGen) return;

			const seen = new Set(commits.map((c) => c.fullSha));
			extraCommits = [...extraCommits, ...page.commits.filter((c) => !seen.has(c.fullSha))];
			extraCursor = page.cursor;
			hasLoadedMore = true;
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
			const handle = getProfileByDid(c.authorDid)?.handle;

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
	{#if !ctx.repo.isEmpty}
		<div class="pane-toolbar">
			<RefSwitcher />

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

	{#if pageReq.loading && commits.length === 0}
		<div class="skel-timeline">
			<div class="skel-group-head">
				<GitCommitHorizontal size={14} strokeWidth={1.75} />
				<div class="skel" style="height:12px;width:72px;"></div>
			</div>
			<div class="well-card skel-card list-divided">
				{#each [0, 1, 2, 3, 4] as i (i)}
					<div class="skel-row commit-skel-row">
						<div class="skel-stack">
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
	{:else if pageReq.error && commits.length === 0}
		<StateBox message={pageReq.error} actionLabel="Retry" onaction={() => pageReq.retry()} />
	{:else if commits.length === 0}
		<StateBox message="No commits yet." />
	{:else if filtered.length === 0}
		<StateBox
			message="No matching commits in loaded history."
			actionLabel="Clear filter"
			onaction={() => (filter = '')}
		/>
	{:else}
		<CommitList
			commits={filtered}
			repoBase={ctx.base}
			onbrowse={(sha) => ctx.browseAt(sha)}
		/>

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
	}

	.commit-skel-row {
		padding: 11px 14px;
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
