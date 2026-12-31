<script lang="ts">
	import type { Snippet } from 'svelte';
	import { MessageSquare } from '@lucide/svelte';
	import TicketStatus from './TicketStatus.svelte';

	interface Props {
		href: string;
		kind: 'issue' | 'pull';
		state: 'open' | 'closed' | 'merged';
		title: string;
		commentsCount: number;
		meta: Snippet;
	}

	let { href, kind, state, title, commentsCount, meta }: Props = $props();
</script>

<a {href} class="typo-row item-row">
	<div class="item-left">
		<span class="item-icon">
			<TicketStatus {kind} {state} />
		</span>
		<div class="item-main">
			<div class="row-title item-title">{title}</div>
			<div class="meta-row mono item-meta">
				{@render meta()}
			</div>
		</div>
	</div>
	{#if commentsCount > 0}
		<span class="comments mono tabular">
			<MessageSquare size={13} strokeWidth={1.75} />
			<span>{commentsCount}</span>
		</span>
	{/if}
</a>

<style>
	.item-row {
		padding: 12px 16px;
		display: flex;
		align-items: flex-start;
		justify-content: space-between;
		gap: 12px;
	}
	.item-left {
		display: flex;
		align-items: flex-start;
		gap: 10px;
		min-width: 0;
		flex: 1;
	}
	.item-icon {
		margin-top: 3px;
		flex-shrink: 0;
		display: inline-flex;
	}
	.item-main {
		min-width: 0;
		flex: 1;
	}
	.item-title {
		font-size: 13.5px;
		font-weight: 500;
		color: var(--fg);
	}
	.item-meta {
		margin-top: 4px;
	}
	.comments {
		display: inline-flex;
		align-items: center;
		gap: 4px;
		font-size: 12px;
		padding-top: 2px;
		flex-shrink: 0;
		color: var(--fg-subtle);
	}
</style>
