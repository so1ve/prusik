<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { ArrowLeft, Folder } from '@lucide/svelte';
	import AuthorChip from '#lib/components/AuthorChip.svelte';
	import CopyButton from '#lib/components/CopyButton.svelte';
	import DiffView from '#lib/components/DiffView.svelte';
	import SignatureBadge from '#lib/components/SignatureBadge.svelte';
	import StateBox from '#lib/components/StateBox.svelte';
	import { getCommit } from '#lib/knot/git.ts';
	import { AsyncResource } from '#lib/state/async.svelte.ts';
	import { useRepoContext } from '#lib/state/repo-context.svelte.ts';
	import { uiState } from '#lib/state/ui.svelte.ts';
	import { encodePathSegments } from '#lib/utils/format.ts';

	const repoCtx = useRepoContext();
	let repo = $derived(repoCtx.repo);
	let repoBase = $derived(repoCtx.base);
	let sha = $derived(page.params.sha ?? '');

	const commitReq = new AsyncResource(
		() => (sha ? getCommit(repo.id, sha) : null),
		'Failed to load commit.'
	);
	let commit = $derived(commitReq.data);

	function viewFileAtCommit(path: string) {
		if (!commit) return;
		uiState.setRef(repo.id, commit.fullSha);
		uiState.expandParents(repo.id, path);
		goto(`${repoBase}/blob/${encodePathSegments(path)}`);
	}
</script>

<div class="sheet">
	{#if commitReq.loading && !commit}
		<div class="detail-sheet">
			<div class="skel-col">
				<div class="skel" style="height:20px;width:288px;max-width:100%;"></div>
				<div class="skel" style="height:14px;width:176px;"></div>
				<div class="skel" style="height:128px;width:100%;margin-top:8px;"></div>
			</div>
		</div>
	{:else if commitReq.error}
		<StateBox message={commitReq.error} actionLabel="Retry" onaction={() => commitReq.retry()} />
	{:else if !commit}
		<StateBox message="Commit not found." />
	{:else}
		<div class="commit-header">
			<div class="detail-top">
				<a href="{repoBase}/commits" class="ctrl-ghost back-link detail-back">
					<ArrowLeft size={13} strokeWidth={1.8} />
					<span>Commits</span>
				</a>
				<div class="detail-actions">
					{#if !commit.isRootCommit}
						<div class="diff-stat mono tabular">
							<span class="stat-add">+{commit.added}</span>
							<span class="stat-del">-{commit.removed}</span>
						</div>
					{/if}
					<SignatureBadge signature={commit.signature} />
					<span class="sha-pill mono">{commit.fullSha.slice(0, 12)}</span>
					<CopyButton text={commit.fullSha} label="Copy full SHA" size="xs" iconOnly />
					<button
						type="button"
						onclick={() => repoCtx.browseAt(commit.fullSha)}
						class="ctrl ctrl-sm"
					>
						<Folder size={12.5} strokeWidth={1.75} />
						<span>Browse files</span>
					</button>
				</div>
			</div>

			<h2 class="commit-title">{commit.message}</h2>
			{#if commit.body}
				<pre class="commit-body">{commit.body}</pre>
			{/if}
			<div class="meta-row commit-author-row">
				<AuthorChip
					author={commit.author}
					authorKey={commit.authorKey}
					handle={commit.authorHandle}
					avatar={commit.authorAvatar}
					size={20}
					class="author-name"
				/>
				{#if commit.date}
					<span>{commit.date}</span>
				{/if}
			</div>
		</div>

		{#if commit.isRootCommit}
			<div class="root-wrap">
				<div class="root-note">
					<p>Initial commit — diff against a parent is not available.</p>
					<button
						type="button"
						onclick={() => repoCtx.browseAt(commit.fullSha)}
						class="ctrl ctrl-md"
					>
						Browse files at {commit.sha}
					</button>
				</div>
			</div>
		{:else}
			<DiffView files={commit.files} onviewfile={viewFileAtCommit} />
		{/if}
	{/if}
</div>

<style>
	.commit-header {
		padding: 16px;
		border-bottom: 1px solid var(--border);
	}
	@media (min-width: 640px) {
		.commit-header {
			padding: 18px 20px;
		}
	}
	.detail-top {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		padding-bottom: 12px;
		margin-bottom: 14px;
		border-bottom: 1px solid var(--border-soft);
	}
	.detail-back {
		margin-bottom: 0;
	}
	.detail-actions {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: 8px;
		font-size: 12px;
	}
	.commit-title {
		font-size: 17px;
		font-weight: 500;
		letter-spacing: -0.015em;
	}
	.commit-body {
		font-size: 13px;
		margin-top: 8px;
		max-width: 672px;
		white-space: pre-wrap;
		font-family: inherit;
		line-height: 1.6;
		color: var(--fg-muted);
	}
	.commit-author-row {
		margin-top: 10px;
	}
	.commit-author-row :global(.author-name) {
		font-weight: 500;
		color: var(--fg);
	}
	.root-wrap {
		padding: 16px;
	}
	.root-note {
		padding: 40px 16px;
		text-align: center;
		border-radius: 6px;
		background: var(--bg-well);
		border: 1px solid var(--border);
	}
	.root-note p {
		font-size: 12px;
		margin-bottom: 12px;
		color: var(--fg-muted);
	}
</style>
