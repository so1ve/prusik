<script lang="ts">
	import Segmented from '#lib/components/Segmented.svelte';
	import StateBox from '#lib/components/StateBox.svelte';
	import TicketRow from '#lib/components/TicketRow.svelte';
	import TicketStatus from '#lib/components/TicketStatus.svelte';
	import { listIssues } from '#lib/knot/social.ts';
	import { AsyncResource } from '#lib/state/async.svelte.ts';
	import { useRepoContext } from '#lib/state/repo-context.svelte.ts';

	const repoCtx = useRepoContext();
	let repo = $derived(repoCtx.repo);
	let repoBase = $derived(repoCtx.base);

	const issuesReq = new AsyncResource(
		() => listIssues(repo.id, repo.defaultBranch),
		'Failed to load issues.'
	);
	let allIssues = $derived(issuesReq.data ?? []);
	let status = $state<'open' | 'closed'>('open');
	let switched = $state(false);

	let openCount = $derived(allIssues.filter((i) => i.state === 'open').length);
	let closedCount = $derived(allIssues.filter((i) => i.state === 'closed').length);
	let visible = $derived(allIssues.filter((i) => i.state === status));

	function setStatus(next: 'open' | 'closed') {
		if (next === status) return;
		switched = true;
		status = next;
	}
</script>

<div class="sheet clip">
	<div class="filter-bar">
		<Segmented
			options={[
				{ value: 'open', label: 'Open', count: openCount },
				{ value: 'closed', label: 'Closed', count: closedCount }
			]}
			value={status}
			onchange={setStatus}
		>
			{#snippet leading(opt)}
				<TicketStatus kind="issue" state={opt.value} size={12} />
			{/snippet}
		</Segmented>
	</div>

	{#key status}
		<div class={switched ? 'view-fade' : ''}>
			{#if issuesReq.loading && allIssues.length === 0}
				<div class="skel-col">
					<div class="skel" style="height:16px;width:256px;max-width:100%;"></div>
					<div class="skel" style="height:16px;width:192px;"></div>
				</div>
			{:else if issuesReq.error}
				<StateBox message={issuesReq.error} actionLabel="Retry" onaction={() => issuesReq.retry()} />
			{:else if visible.length === 0}
				<StateBox message="No {status} issues." />
			{:else}
				<div class="list-divided">
					{#each visible as issue (issue.id)}
						<TicketRow
							href="{repoBase}/issues/{encodeURIComponent(issue.id)}"
							kind="issue"
							state={issue.state}
							title={issue.title}
							commentsCount={issue.comments.length}
						>
							{#snippet meta()}
								<span>#{issue.id}</span>
								<span>{issue.author}</span>
								{#if issue.date}
									<span>{issue.date}</span>
								{/if}
							{/snippet}
						</TicketRow>
					{/each}
				</div>
			{/if}
		</div>
	{/key}
</div>

<style>
	.filter-bar {
		padding: 8px 14px;
		background: var(--bg-well);
		border-bottom: 1px solid var(--border-soft);
	}
</style>
