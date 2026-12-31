<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { ArrowLeft, FileDiff, MessageSquare } from '@lucide/svelte';
	import DiffView from '#lib/components/DiffView.svelte';
	import DiscussionThread from '#lib/components/DiscussionThread.svelte';
	import Segmented from '#lib/components/Segmented.svelte';
	import StateBox from '#lib/components/StateBox.svelte';
	import TicketStatus from '#lib/components/TicketStatus.svelte';
	import { getDiff } from '#lib/knot/git.ts';
	import { getPull } from '#lib/knot/social.ts';
	import { AsyncResource } from '#lib/state/async.svelte.ts';
	import { useRepoContext } from '#lib/state/repo-context.svelte.ts';
	import { uiState } from '#lib/state/ui.svelte.ts';
	import { encodePathSegments, ownerHref } from '#lib/utils/format.ts';

	const repoCtx = useRepoContext();
	let repo = $derived(repoCtx.repo);
	let repoBase = $derived(repoCtx.base);
	let prId = $derived(page.params.id ?? '');

	const prReq = new AsyncResource(
		() => (prId ? getPull(repo.id, prId, repo.defaultBranch) : null),
		'Failed to load pull request.'
	);
	let pr = $derived(prReq.data);

	let tab = $state<'conversation' | 'files'>('conversation');
	let switched = $state(false);
	let filesRequested = $state(false);

	$effect(() => {
		void repo.id;
		void prId;
		tab = 'conversation';
		switched = false;
		filesRequested = false;
	});

	const diffReq = new AsyncResource(() => {
		if (!filesRequested || !pr) return null;
		if (!pr.baseOid || !pr.headOid) return Promise.resolve({ files: [], added: 0, removed: 0 });
		return getDiff(repo.id, pr.baseOid, pr.headOid);
	}, 'Failed to load diff.');

	let files = $derived(diffReq.data?.files);

	function setTab(next: 'conversation' | 'files') {
		if (next === tab) return;
		switched = true;
		tab = next;
		if (next === 'files') filesRequested = true;
	}

	function viewFileAtHead(path: string) {
		if (!pr?.headOid) return;
		uiState.setRef(repo.id, pr.headOid);
		uiState.expandParents(repo.id, path);
		goto(`${repoBase}/blob/${encodePathSegments(path)}`);
	}
</script>

<div class="sheet">
	{#if prReq.loading && !pr}
		<div class="detail-sheet">
			<a href="{repoBase}/pulls" class="ctrl-ghost back-link">
				<ArrowLeft size={13} strokeWidth={1.8} />
				<span>Pulls</span>
			</a>
			<div class="skel-col">
				<div class="skel" style="height:20px;width:256px;"></div>
				<div class="skel" style="height:14px;width:100%;"></div>
			</div>
		</div>
	{:else if prReq.error}
		<StateBox message={prReq.error} actionLabel="Retry" onaction={() => prReq.retry()} />
	{:else if !pr}
		<StateBox message="Pull request not found." />
	{:else}
		<div class="pr-header">
			<a href="{repoBase}/pulls" class="ctrl-ghost back-link">
				<ArrowLeft size={13} strokeWidth={1.8} />
				<span>Pulls</span>
			</a>

			<div class="status-row">
				<TicketStatus kind="pull" state={pr.state} pill />
				<div class="meta-row mono">
					<span>#{pr.id}</span>
					<a href={ownerHref(pr.author)} class="author-link hover-underline">{pr.author}</a>
					{#if pr.date}
						<span>{pr.date}</span>
					{/if}
					<span class="branch-flow">
						<code class="ref-badge">{pr.headRef}</code>
						<span>→</span>
						<code class="ref-badge">{pr.baseRef}</code>
					</span>
				</div>
			</div>

			<h2 class="pr-title">{pr.title}</h2>

			<Segmented
				options={[
					{ value: 'conversation', label: 'Conversation' },
					{ value: 'files', label: 'Files changed', count: files?.length }
				]}
				value={tab}
				onchange={setTab}
			>
				{#snippet leading(opt)}
					{#if opt.value === 'conversation'}
						<MessageSquare size={12} strokeWidth={1.75} />
					{:else}
						<FileDiff size={12} strokeWidth={1.75} />
					{/if}
				{/snippet}
			</Segmented>
		</div>

		{#key tab}
			<div class={switched ? 'view-fade' : ''}>
				{#if tab === 'conversation'}
					<div class="pr-body">
						<DiscussionThread body={pr.body} comments={pr.comments} class="pr-thread" />
					</div>
				{:else if diffReq.loading && !files}
					<div class="detail-sheet">
						<div class="skel-col">
							<div class="skel" style="height:32px;width:100%;"></div>
							<div class="skel" style="height:112px;width:100%;"></div>
						</div>
					</div>
				{:else if diffReq.error}
					<StateBox message={diffReq.error} actionLabel="Retry" onaction={() => diffReq.retry()} />
				{:else}
					<DiffView
						files={files ?? []}
						onviewfile={pr.headOid ? viewFileAtHead : undefined}
					/>
				{/if}
			</div>
		{/key}
	{/if}
</div>

<style>
	.pr-header {
		padding: 16px;
		border-bottom: 1px solid var(--border);
	}
	.pr-body {
		padding: 16px;
	}
	@media (min-width: 640px) {
		.pr-header,
		.pr-body {
			padding: 18px 20px;
		}
	}
	.status-row {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: 10px;
		margin-bottom: 6px;
	}
	.author-link {
		color: var(--fg-muted);
	}
	.branch-flow {
		display: inline-flex;
		align-items: center;
		gap: 6px;
	}
	.ref-badge {
		padding: 1px 6px;
		border-radius: 4px;
		background: var(--bg-well);
		border: 1px solid var(--border);
		color: var(--fg-muted);
	}
	.pr-title {
		font-size: 16.5px;
		font-weight: 500;
		letter-spacing: -0.015em;
		margin-bottom: 14px;
	}
	:global(.pr-thread) {
		max-width: 820px;
	}
</style>
