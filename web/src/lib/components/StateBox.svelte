<script lang="ts">
	import type { Snippet } from 'svelte';

	interface Props {
		message: string;
		actionLabel?: string;
		actionHref?: string;
		onaction?: () => void;
		compact?: boolean;
		children?: Snippet;
	}

	let {
		message,
		actionLabel,
		actionHref,
		onaction,
		compact = false,
		children
	}: Props = $props();
</script>

<div class="empty-state {compact ? 'compact' : ''}">
	{#if actionLabel || children}
		<p>{message}</p>
		{#if actionHref && actionLabel}
			<a href={actionHref} class="ctrl ctrl-sm">{actionLabel}</a>
		{:else if onaction && actionLabel}
			<button type="button" onclick={onaction} class="ctrl ctrl-sm">{actionLabel}</button>
		{/if}
		{#if children}
			{@render children()}
		{/if}
	{:else}
		{message}
	{/if}
</div>
