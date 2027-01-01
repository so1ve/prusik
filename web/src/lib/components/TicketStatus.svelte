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
		state === 'open' ? 'open' : state === 'merged' || kind === 'issue' ? 'merged' : 'closed'
	);
	let label = $derived(state === 'open' ? 'Open' : state === 'merged' ? 'Merged' : 'Closed');
	let Icon = $derived(
		kind === 'issue'
			? state === 'open'
				? CircleDot
				: CircleCheck
			: state === 'merged'
				? GitMerge
				: state === 'closed'
					? GitPullRequestClosed
					: GitPullRequest
	);
</script>

{#if pill}
	<span class="state-pill is-{tone}">
		<Icon size={iconSize} strokeWidth={1.75} />
		<span>{label}</span>
	</span>
{:else}
	<span class="state-icon is-{tone}">
		<Icon size={iconSize} strokeWidth={1.75} />
	</span>
{/if}

<style>
	.state-icon {
		display: inline-flex;
		flex-shrink: 0;
		color: var(--tone);
	}

	.state-pill {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		padding: 2px 10px;
		border-radius: 999px;
		font-size: 12px;
		font-weight: 500;
		color: var(--tone);
		background: var(--tone-bg);
	}

	.is-open {
		--tone: var(--ok);
		--tone-bg: var(--ok-bg);
	}

	.is-merged {
		--tone: var(--merged);
		--tone-bg: var(--merged-bg);
	}

	.is-closed {
		--tone: var(--danger);
		--tone-bg: var(--danger-bg);
	}
</style>
