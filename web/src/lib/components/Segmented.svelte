<script module lang="ts">
	export interface SegmentedOption<T extends string> {
		value: T;
		label: string;
		count?: number;
	}
</script>

<script lang="ts" generics="T extends string">
	import type { Snippet } from 'svelte';

	interface Props {
		options: SegmentedOption<T>[];
		value: T;
		onchange: (val: T) => void;
		compact?: boolean;
		fullWidth?: boolean;
		equal?: boolean;
		leading?: Snippet<[SegmentedOption<T>]>;
	}

	let {
		options,
		value,
		onchange,
		compact = false,
		fullWidth = false,
		equal = false,
		leading
	}: Props = $props();

	let isEqual = $derived(equal || fullWidth);
	let activeIndex = $derived(options.findIndex((o) => o.value === value));

	let containerEl = $state<HTMLDivElement | null>(null);
	let btnEls: Record<string, HTMLButtonElement | null> = {};
	let thumb = $state({ x: 0, w: 0, ready: false, animate: false });
	let hasMeasured = false;
	let rafId = 0;

	function syncThumb(animate: boolean) {
		const activeBtn = btnEls[value];
		if (!activeBtn) return;
		const x = activeBtn.offsetLeft;
		const w = activeBtn.offsetWidth;
		if (thumb.ready && thumb.x === x && thumb.w === w && thumb.animate === animate) return;
		thumb = { x, w, ready: true, animate };
		if (!animate) {
			cancelAnimationFrame(rafId);
			rafId = requestAnimationFrame(() => {
				if (thumb.ready && !thumb.animate) thumb = { ...thumb, animate: true };
			});
		}
	}

	$effect(() => {
		if (isEqual) return;
		void value;
		void options.map((o) => `${o.value}:${o.label}:${o.count ?? ''}`).join('|');
		const animate = hasMeasured;
		hasMeasured = true;
		syncThumb(animate);
	});

	$effect(() => {
		if (isEqual || !containerEl) return;
		const ro = new ResizeObserver(() => syncThumb(false));
		ro.observe(containerEl);
		return () => {
			ro.disconnect();
			cancelAnimationFrame(rafId);
		};
	});

	function handleKeydown(e: KeyboardEvent) {
		if (options.length < 2) return;
		let nextIdx = -1;
		if (e.key === 'ArrowRight') nextIdx = (activeIndex + 1) % options.length;
		else if (e.key === 'ArrowLeft') nextIdx = (activeIndex - 1 + options.length) % options.length;
		else if (e.key === 'Home') nextIdx = 0;
		else if (e.key === 'End') nextIdx = options.length - 1;
		if (nextIdx === -1) return;
		e.preventDefault();
		const next = options[nextIdx];
		onchange(next.value);
		btnEls[next.value]?.focus();
	}
</script>

<div
	bind:this={containerEl}
	role="tablist"
	tabindex="-1"
	onkeydown={handleKeydown}
	class="seg {isEqual ? 'equal' : ''} {fullWidth ? 'full' : ''}"
>
	{#if isEqual}
		{#if options.length > 0 && activeIndex >= 0}
			<div
				aria-hidden="true"
				class="seg-thumb seg-thumb-equal"
				style:width="calc((100% - 4px) / {options.length})"
				style:transform="translate3d({activeIndex * 100}%,0,0)"
			></div>
		{/if}
	{:else}
		<div
			aria-hidden="true"
			class="seg-thumb seg-thumb-measured {thumb.animate ? 'is-animated' : ''}"
			style:left="{thumb.x}px"
			style:width="{thumb.w}px"
			style:opacity={thumb.ready ? 1 : 0}
		></div>
	{/if}
	{#each options as opt (opt.value)}
		<button
			type="button"
			role="tab"
			aria-selected={opt.value === value}
			tabindex={opt.value === value ? 0 : -1}
			bind:this={btnEls[opt.value]}
			onclick={() => onchange(opt.value)}
			class="seg-btn {compact ? 'compact' : ''} {opt.value === value ? 'active' : ''}"
		>
			{#if leading}
				{@render leading(opt)}
			{/if}
			<span>{opt.label}</span>
			{#if opt.count !== undefined}
				<span class="seg-count mono tabular">{opt.count}</span>
			{/if}
		</button>
	{/each}
</div>

<style>
	.seg {
		position: relative;
		display: inline-flex;
		padding: 2px;
		border-radius: 7px;
		background: var(--bg-well);
		border: 1px solid var(--border);
		overflow: hidden;
		contain: layout style;
	}
	.seg.equal {
		display: inline-grid;
		grid-auto-flow: column;
		grid-auto-columns: 1fr;
	}
	.seg.full {
		display: grid;
		grid-auto-columns: minmax(0, 1fr);
		width: 100%;
	}
	.seg-thumb {
		position: absolute;
		top: 2px;
		bottom: 2px;
		border-radius: 5px;
		pointer-events: none;
		background: var(--bg-sheet);
		box-shadow: var(--seg-thumb-shadow);
	}
	.seg-thumb-equal {
		left: 2px;
		transition: transform 165ms var(--ease-out);
		will-change: transform;
	}
	.seg-thumb-measured {
		left: 0;
	}
	.seg-thumb-measured.is-animated {
		transition:
			left 165ms var(--ease-out),
			width 165ms var(--ease-out);
	}
	.seg-btn {
		position: relative;
		z-index: 1;
		display: inline-flex;
		align-items: center;
		justify-content: center;
		gap: 6px;
		padding: 4px 10px;
		font-size: 12px;
		font-weight: 500;
		white-space: nowrap;
		color: var(--fg-muted);
		cursor: pointer;
		transition: color 150ms ease;
	}
	.seg-btn.compact {
		padding: 2px 10px;
	}
	.seg-btn.active {
		color: var(--fg);
	}
	.seg-count {
		font-size: 11px;
		color: var(--fg-subtle);
	}
</style>
