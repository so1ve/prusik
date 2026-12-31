<script lang="ts">
	import StateBox from '#lib/components/StateBox.svelte';
	import TicketRow from '#lib/components/TicketRow.svelte';
	import { listPulls } from '#lib/knot/social.ts';
	import { AsyncResource } from '#lib/state/async.svelte.ts';
	import { useRepoContext } from '#lib/state/repo-context.svelte.ts';

	const repoCtx = useRepoContext();
	let repo = $derived(repoCtx.repo);
	let repoBase = $derived(repoCtx.base);

	const pullsReq = new AsyncResource(
		() => listPulls(repo.id, repo.defaultBranch),
		'Failed to load pull requests.'
	);
	let pulls = $derived(pullsReq.data ?? []);
</script>

<div class="sheet clip">
	{#if pullsReq.loading && pulls.length === 0}
		<div class="skel-col">
			<div class="skel" style="height:16px;width:256px;max-width:100%;"></div>
			<div class="skel" style="height:16px;width:192px;"></div>
		</div>
	{:else if pullsReq.error}
		<StateBox message={pullsReq.error} actionLabel="Retry" onaction={() => pullsReq.retry()} />
	{:else if pulls.length === 0}
		<StateBox message="No pull requests." />
	{:else}
		<div class="list-divided">
			{#each pulls as pr (pr.id)}
				<TicketRow
					href="{repoBase}/pulls/{encodeURIComponent(pr.id)}"
					kind="pull"
					state={pr.state}
					title={pr.title}
					commentsCount={pr.comments.length}
				>
					{#snippet meta()}
						<span>#{pr.id}</span>
						<span>{pr.headRef} → {pr.baseRef}</span>
						{#if pr.date}
							<span>{pr.date}</span>
						{/if}
					{/snippet}
				</TicketRow>
			{/each}
		</div>
	{/if}
</div>
