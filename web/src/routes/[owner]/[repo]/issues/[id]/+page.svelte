<script lang="ts">
	import { page } from '$app/state';
	import { ArrowLeft } from '@lucide/svelte';
	import DiscussionThread from '#lib/components/DiscussionThread.svelte';
	import StateBox from '#lib/components/StateBox.svelte';
	import TicketStatus from '#lib/components/TicketStatus.svelte';
	import { getIssue } from '#lib/knot/social.ts';
	import { AsyncResource } from '#lib/state/async.svelte.ts';
	import { useRepoContext } from '#lib/state/repo-context.svelte.ts';
	import { ownerHref } from '#lib/utils/format.ts';

	const ctx = useRepoContext();
	let issueId = $derived(page.params.id ?? '');

	const issueReq = new AsyncResource(
		() => (issueId ? getIssue(ctx.repo.id, issueId, ctx.repo.defaultBranch) : null),
		'Failed to load issue.'
	);
	let issue = $derived(issueReq.data);
</script>

<div class="sheet detail-sheet">
	<div class="issue-measure">
		<a href="{ctx.base}/issues" class="ctrl-ghost back-link">
			<ArrowLeft size={13} strokeWidth={1.8} />
			<span>Issues</span>
		</a>

		{#if issueReq.loading && !issue}
			<div class="skel-col">
				<div class="skel" style="height:20px;width:256px;"></div>
				<div class="skel" style="height:14px;width:100%;"></div>
				<div class="skel" style="height:14px;width:80%;"></div>
			</div>
		{:else if issueReq.error}
			<StateBox message={issueReq.error} actionLabel="Retry" onaction={() => issueReq.retry()} />
		{:else if !issue}
			<StateBox message="Issue not found." />
		{:else}
			<div class="status-row">
				<TicketStatus kind="issue" state={issue.state} pill />
				<div class="meta-row mono">
					<span>#{issue.id}</span>
					<a href={ownerHref(issue.author)} class="ctrl-muted hover-underline">{issue.author}</a>
					{#if issue.date}
						<span>{issue.date}</span>
					{/if}
				</div>
			</div>

			<h2 class="detail-title issue-title">{issue.title}</h2>
			<DiscussionThread body={issue.body} comments={issue.comments} />
		{/if}
	</div>
</div>

<style>
	.issue-measure {
		max-width: 820px;
		margin: 0 auto;
	}

	.issue-title {
		padding-bottom: 16px;
		margin-bottom: 16px;
		border-bottom: 1px solid var(--border-soft);
	}
</style>
