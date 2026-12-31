<script lang="ts">
	import {
		CircleCheck,
		CircleDot,
		GitMerge,
		GitPullRequest,
		GitPullRequestClosed
	} from '@lucide/svelte';

	interface Props {
		kind: 'issue' | 'pull';
		state: 'open' | 'closed' | 'merged';
		pill?: boolean;
		size?: number;
	}

	let { kind, state, pill = false, size }: Props = $props();

	let iconSize = $derived(size ?? (pill ? 12 : 14));
	let tone = $derived(
		state === 'open'
			? 'open'
			: state === 'merged' || kind === 'issue'
				? 'merged'
				: 'closed'
	);
	let label = $derived(
		state === 'open' ? 'Open' : state === 'merged' ? 'Merged' : 'Closed'
	);
</script>

{#snippet statusIcon()}
	{#if kind === 'issue'}
		{#if state === 'open'}
			<CircleDot size={iconSize} strokeWidth={1.75} />
		{:else}
			<CircleCheck size={iconSize} strokeWidth={1.75} />
		{/if}
	{:else if state === 'merged'}
		<GitMerge size={iconSize} strokeWidth={1.75} />
	{:else if state === 'closed'}
		<GitPullRequestClosed size={iconSize} strokeWidth={1.75} />
	{:else}
		<GitPullRequest size={iconSize} strokeWidth={1.75} />
	{/if}
{/snippet}

{#if pill}
	<span class="state-pill is-{tone}">
		{@render statusIcon()}
		<span>{label}</span>
	</span>
{:else}
	<span class="state-icon is-{tone}">
		{@render statusIcon()}
	</span>
{/if}

<style>
	.state-icon {
		display: inline-flex;
		flex-shrink: 0;
	}
	.state-pill {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		padding: 2px 10px;
		border-radius: 999px;
		font-size: 12px;
		font-weight: 500;
	}
	.is-open {
		color: var(--ok);
	}
	.state-pill.is-open {
		background: var(--ok-bg);
	}
	.is-merged {
		color: var(--merged);
	}
	.state-pill.is-merged {
		background: var(--merged-bg);
	}
	.is-closed {
		color: var(--danger);
	}
	.state-pill.is-closed {
		background: var(--danger-bg);
	}
</style>
