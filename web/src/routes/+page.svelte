<script lang="ts">
	import { Search } from '@lucide/svelte';
	import RepoRow from '#lib/components/RepoRow.svelte';
	import StateBox from '#lib/components/StateBox.svelte';
	import { listRepos } from '#lib/knot/git.ts';
	import { AsyncResource } from '#lib/state/async.svelte.ts';
	import { instanceState } from '#lib/state/instance.svelte.ts';

	let host = $derived(instanceState.info.host);
	let filter = $state('');

	const reposReq = new AsyncResource(() => listRepos(), 'Failed to load repositories.');
	let allRepos = $derived(reposReq.data ?? []);

	let filtered = $derived.by(() => {
		const q = filter.trim().toLowerCase();
		if (!q) return allRepos;
		return allRepos.filter(
			(r) =>
				r.name.toLowerCase().includes(q) ||
				r.owner.toLowerCase().includes(q) ||
				r.description.toLowerCase().includes(q)
		);
	});
</script>

<svelte:head>
	<title>{host}</title>
</svelte:head>

<main class="page-main home-main">
	<div class="home-head">
		<div class="home-title">
			<h1>Repositories</h1>
			{#if !reposReq.loading}
				<span class="mono tabular count">{filtered.length}</span>
			{/if}
		</div>

		<div class="filter-wrap">
			<span class="filter-icon">
				<Search size={13.5} strokeWidth={1.8} />
			</span>
			<input
				type="search"
				bind:value={filter}
				placeholder="Filter repositories"
				aria-label="Filter repositories"
				class="search-input filter-input"
			/>
		</div>
	</div>

	{#if reposReq.loading && allRepos.length === 0}
		<div class="repo-cards">
			{#each [0, 1, 2] as i (i)}
				<div class="skel-card">
					<div class="skel" style="height:16px;width:192px;"></div>
					<div class="skel" style="height:14px;width:320px;max-width:100%;"></div>
					<div class="skel" style="height:12px;width:144px;"></div>
				</div>
			{/each}
		</div>
	{:else if reposReq.error}
		<div class="sheet">
			<StateBox message={reposReq.error} actionLabel="Retry" onaction={() => reposReq.retry()} />
		</div>
	{:else if allRepos.length === 0}
		<div class="sheet">
			<StateBox message="No public repositories on this knot." />
		</div>
	{:else if filtered.length === 0}
		<div class="sheet">
			<StateBox
				message="No matching repositories."
				actionLabel="Clear filter"
				onaction={() => (filter = '')}
			/>
		</div>
	{:else}
		<div class="repo-cards">
			{#each filtered as repo (repo.id)}
				<RepoRow {repo} standalone />
			{/each}
		</div>
	{/if}
</main>

<style>
	.home-main {
		padding-top: 28px;
	}
	.home-head {
		display: flex;
		flex-direction: column;
		justify-content: space-between;
		gap: 12px;
		margin-bottom: 16px;
	}
	.home-title {
		display: flex;
		align-items: baseline;
		gap: 10px;
	}
	.home-title h1 {
		font-size: 18px;
		font-weight: 500;
		letter-spacing: -0.02em;
	}
	.count {
		font-size: 12px;
		color: var(--fg-subtle);
	}
	.repo-cards {
		display: flex;
		flex-direction: column;
		gap: 10px;
	}
	.skel-card {
		padding: 16px;
		border-radius: 8px;
		background: var(--bg-well);
		border: 1px solid var(--border);
		display: flex;
		flex-direction: column;
		gap: 10px;
	}
	@media (min-width: 640px) {
		.home-head {
			flex-direction: row;
			align-items: center;
		}
		.filter-wrap {
			width: 256px;
		}
		.skel-card {
			padding-inline: 20px;
		}
	}
</style>
