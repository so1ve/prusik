<script lang="ts">
	import AuthorChip from '#lib/components/AuthorChip.svelte';
	import SignatureBadge from '#lib/components/SignatureBadge.svelte';
	import type { CommitMeta } from '#lib/knot/types.ts';

	interface Props {
		commit?: CommitMeta;
		loading?: boolean;
		repoBase: string;
		surface?: 'well' | 'sheet';
	}

	let { commit, loading = false, repoBase, surface = 'well' }: Props = $props();
</script>

{#if commit}
	<div class="commit-strip is-{surface}">
		<div class="commit-left">
			<AuthorChip
				author={commit.author}
				authorKey={commit.authorKey}
				handle={commit.authorHandle}
				avatar={commit.authorAvatar}
				size={18}
				class="commit-author"
			/>
			<a href="{repoBase}/commits/{commit.fullSha}" class="commit-subject truncate hover-underline">
				{commit.message}
			</a>
		</div>
		<div class="commit-right mono">
			<SignatureBadge signature={commit.signature} compact />
			<a href="{repoBase}/commits/{commit.fullSha}" class="hover-underline">
				{commit.sha}
			</a>
			{#if commit.date}
				<span class="commit-date">{commit.date}</span>
			{/if}
		</div>
	</div>
{:else if loading}
	<div class="commit-strip is-{surface}" aria-hidden="true">
		<div class="commit-left">
			<div class="skel skel-avatar"></div>
			<div class="skel" style="height:12px;width:72px;"></div>
			<div class="skel" style="height:12px;width:210px;max-width:45%;"></div>
		</div>
		<div class="commit-right">
			<div class="skel" style="height:12px;width:54px;"></div>
		</div>
	</div>
{/if}

<style>
	.commit-strip {
		flex-shrink: 0;
		height: 36px;
		padding: 0 14px;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		font-size: 12px;
		border-bottom: 1px solid var(--border-soft);
	}
	.commit-strip.is-well {
		background: var(--bg-well);
	}
	.commit-strip.is-sheet {
		background: var(--bg-sheet);
	}
	.commit-left {
		display: flex;
		align-items: center;
		gap: 8px;
		min-width: 0;
		flex: 1;
	}
	.commit-left :global(.commit-author) {
		font-weight: 500;
		flex-shrink: 0;
		color: var(--fg);
	}
	.commit-subject {
		color: var(--fg-muted);
	}
	.commit-right {
		display: flex;
		align-items: center;
		gap: 10px;
		flex-shrink: 0;
		color: var(--fg-subtle);
	}
	.commit-date {
		display: none;
	}
	.skel-avatar {
		width: 18px;
		height: 18px;
		border-radius: 50%;
		flex-shrink: 0;
	}
	@media (min-width: 640px) {
		.commit-date {
			display: inline;
		}
	}
</style>
