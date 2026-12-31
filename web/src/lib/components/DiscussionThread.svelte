<script lang="ts">
	import MarkdownView from '#lib/components/MarkdownView.svelte';
	import type { Comment } from '#lib/knot/types.ts';
	import { ownerHref } from '#lib/utils/format.ts';

	interface Props {
		body: string;
		comments: Comment[];
		class?: string;
	}

	let { body, comments, class: className = '' }: Props = $props();
</script>

<div class="thread {className}">
	{#if body}
		<MarkdownView source={body} />
	{:else}
		<p class="no-body">No description provided.</p>
	{/if}

	{#each comments as cm (cm.id)}
		<div class="comment-block">
			<div class="meta-row comment-meta">
				<a href={ownerHref(cm.author)} class="comment-author hover-underline">
					{cm.author}
				</a>
				{#if cm.date}
					<span>{cm.date}</span>
				{/if}
			</div>
			<MarkdownView source={cm.body} />
		</div>
	{/each}
</div>

<style>
	.thread {
		display: flex;
		flex-direction: column;
		gap: 16px;
	}
	.no-body {
		font-size: 12px;
		color: var(--fg-subtle);
	}
	.comment-block {
		padding-top: 14px;
		border-top: 1px solid var(--border-soft);
	}
	.comment-meta {
		margin-bottom: 6px;
	}
	.comment-author {
		font-weight: 500;
		color: var(--fg);
	}
</style>
