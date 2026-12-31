<script lang="ts">
	import { Check, Copy } from '@lucide/svelte';
	import { copyText } from '#lib/utils/format.ts';

	interface Props {
		text: string;
		label?: string;
		copiedLabel?: string;
		size?: 'xs' | 'sm';
		variant?: 'default' | 'ghost';
		iconOnly?: boolean;
		oncopy?: () => void;
		class?: string;
	}

	let {
		text,
		label = 'Copy',
		copiedLabel = 'Copied',
		size = 'xs',
		variant = 'default',
		iconOnly = false,
		oncopy,
		class: className = ''
	}: Props = $props();

	let copied = $state(false);
	let timer: ReturnType<typeof setTimeout> | undefined;

	$effect(() => () => clearTimeout(timer));

	async function handleCopy() {
		if (!(await copyText(text))) return;
		copied = true;
		oncopy?.();
		clearTimeout(timer);
		timer = setTimeout(() => {
			copied = false;
		}, 1400);
	}

	let sizeClass = $derived(
		iconOnly
			? size === 'sm'
				? 'ctrl-icon-md'
				: 'ctrl-icon-sm'
			: size === 'sm'
				? 'ctrl-md copy-wide-sm'
				: 'ctrl-sm copy-wide-xs'
	);
</script>

<button
	type="button"
	onclick={handleCopy}
	aria-label={iconOnly ? (copied ? copiedLabel : label) : undefined}
	title={iconOnly ? (copied ? copiedLabel : label) : undefined}
	class="{variant === 'ghost' ? 'ctrl-ghost' : 'ctrl'} copy-btn {sizeClass} {className}"
>
	{#if copied}
		<span class="anim-check check-icon">
			<Check size={13} strokeWidth={2} />
		</span>
		{#if !iconOnly}
			<span>{copiedLabel}</span>
		{/if}
	{:else}
		<Copy size={13} strokeWidth={1.75} />
		{#if !iconOnly}
			<span>{label}</span>
		{/if}
	{/if}
</button>

<style>
	.copy-btn {
		flex-shrink: 0;
	}
	.copy-wide-xs {
		width: 72px;
		padding-inline: 0;
	}
	.copy-wide-sm {
		width: 76px;
		padding-inline: 0;
	}
	.check-icon {
		display: inline-flex;
		color: var(--ok);
	}
</style>
