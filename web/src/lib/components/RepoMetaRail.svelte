<script lang="ts">
	import { Clock, GitBranch, Tag } from '@lucide/svelte';
	import CopyButton from '#lib/components/CopyButton.svelte';
	import LanguageBar from '#lib/components/LanguageBar.svelte';
	import { useRepoContext } from '#lib/state/repo-context.svelte.ts';
	import { uiState } from '#lib/state/ui.svelte.ts';

	const repoCtx = useRepoContext();
	let repo = $derived(repoCtx.repo);
	let gitRef = $derived(repoCtx.gitRef);
	let branches = $derived(repoCtx.branches);
	let tags = $derived(repoCtx.tags);
	let languages = $derived(repoCtx.languages);
	let updatedAt = $derived(repoCtx.headCommit?.date || repo.updatedAt);
	let visibleTags = $derived(tags.slice(0, 4));
</script>

<div class="meta-rail">
	<section class="meta-section">
		<h2 class="meta-heading">Details</h2>
		<ul class="detail-list">
			{#if !repo.isEmpty}
				<li class="detail-row">
					<GitBranch size={13.5} strokeWidth={1.75} />
					<span class="mono detail-val truncate">{repo.defaultBranch}</span>
					{#if branches.length > 1}
						<span class="detail-sub mono tabular">{branches.length} branches</span>
					{/if}
				</li>
			{/if}
			{#if updatedAt}
				<li class="detail-row">
					<Clock size={13.5} strokeWidth={1.75} />
					<span class="detail-val">Updated {updatedAt}</span>
				</li>
			{/if}
		</ul>
		<div class="did-row">
			<span class="mono did-text truncate" title={repo.id}>{repo.id}</span>
			<CopyButton text={repo.id} label="Copy repository DID" size="xs" iconOnly />
		</div>
	</section>

	{#if visibleTags.length > 0}
		<section class="meta-section">
			<div class="meta-head-row">
				<h2 class="meta-heading">Tags</h2>
				<span class="meta-count mono tabular">{tags.length}</span>
			</div>
			<ul class="tag-list">
				{#each visibleTags as tag, idx (tag.name)}
					<li>
						<button
							type="button"
							onclick={() => uiState.setRef(repo.id, tag.name)}
							class="inset-row tag-btn {gitRef === tag.name ? 'active' : ''}"
						>
							<span class="tag-left">
								<Tag size={12.5} strokeWidth={1.75} />
								<span class="mono tag-name truncate">{tag.name}</span>
								{#if idx === 0}
									<span class="latest-pill">latest</span>
								{/if}
							</span>
							{#if tag.updatedAt}
								<span class="tag-date mono tabular">{tag.updatedAt}</span>
							{/if}
						</button>
					</li>
				{/each}
			</ul>
		</section>
	{/if}

	{#if languages.length > 0}
		<section class="meta-section">
			<h2 class="meta-heading">Languages</h2>
			<LanguageBar {languages} variant="rail" />
		</section>
	{/if}
</div>

<style>
	.meta-rail {
		display: flex;
		flex-direction: column;
	}
	.meta-section {
		padding-block: 16px;
		border-top: 1px solid var(--border-soft);
	}
	.meta-section:first-child {
		padding-top: 4px;
		border-top: 0;
	}
	.meta-head-row {
		display: flex;
		align-items: baseline;
		justify-content: space-between;
		gap: 8px;
		margin-bottom: 10px;
	}
	.meta-head-row .meta-heading {
		margin-bottom: 0;
	}
	.meta-heading {
		font-size: 13px;
		font-weight: 500;
		color: var(--fg);
		margin-bottom: 10px;
	}
	.meta-count {
		font-size: 11.5px;
		color: var(--fg-subtle);
	}
	.detail-list {
		display: flex;
		flex-direction: column;
		gap: 8px;
	}
	.detail-row {
		display: flex;
		align-items: center;
		gap: 8px;
		font-size: 12.5px;
		color: var(--fg-subtle);
	}
	.detail-val {
		color: var(--fg-muted);
		min-width: 0;
	}
	.detail-sub {
		margin-left: auto;
		font-size: 11.5px;
		color: var(--fg-subtle);
		flex-shrink: 0;
	}
	.did-row {
		margin-top: 10px;
		display: flex;
		align-items: center;
		gap: 6px;
	}
	.did-text {
		flex: 1;
		min-width: 0;
		font-size: 11.5px;
		padding: 4px 8px;
		border-radius: 5px;
		background: var(--bg-well);
		border: 1px solid var(--border);
		color: var(--fg-subtle);
	}
	.tag-list {
		display: flex;
		flex-direction: column;
		gap: 2px;
		margin-inline: -6px;
	}
	.tag-btn {
		width: 100%;
		padding: 6px;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 8px;
		font-size: 12px;
		color: var(--fg-subtle);
		cursor: pointer;
		text-align: left;
	}
	.tag-btn.active {
		background: var(--bg-active);
		color: var(--fg);
	}
	.tag-left {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		min-width: 0;
	}
	.tag-name {
		color: var(--fg);
		font-weight: 500;
	}
	.latest-pill {
		font-size: 10.5px;
		padding: 0 6px;
		line-height: 18px;
		border-radius: 999px;
		background: var(--ok-bg);
		color: var(--ok);
		flex-shrink: 0;
	}
	.tag-date {
		font-size: 11.5px;
		color: var(--fg-subtle);
		flex-shrink: 0;
	}
</style>
