<script lang="ts">
	import { initialsFor } from '#lib/utils/format.ts';

	interface Props {
		name: string;
		avatar?: string;
		size?: number;
	}

	let { name, avatar, size = 18 }: Props = $props();
	let failedSrc = $state<string | null>(null);
	let failed = $derived(failedSrc !== null && failedSrc === avatar);
</script>

{#if avatar && !failed}
	<img
		src={avatar}
		alt={name}
		width={size}
		height={size}
		onerror={() => (failedSrc = avatar ?? null)}
		class="author-avatar"
		style="width:{size}px;height:{size}px;"
	/>
{:else}
	<span
		class="author-fallback mono"
		style="width:{size}px;height:{size}px;font-size:{Math.max(8, Math.round(size * 0.44))}px;"
		aria-hidden="true"
	>
		{initialsFor(name)}
	</span>
{/if}

<style>
	.author-avatar,
	.author-fallback {
		border-radius: 50%;
		flex-shrink: 0;
		border: 1px solid var(--border);
	}

	.author-avatar {
		object-fit: cover;
		display: block;
		background: var(--bg-sheet);
	}

	.author-fallback {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		font-weight: 500;
		background: var(--bg-subtle);
		color: var(--fg-muted);
		user-select: none;
	}
</style>
