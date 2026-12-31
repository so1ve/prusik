<script module lang="ts">
	export interface FolderTabItem {
		id: string;
		label: string;
		count?: number;
		href?: string;
	}
</script>

<script lang="ts">
	interface Props {
		items: FolderTabItem[];
		activeId: string;
		onselect?: (id: string) => void;
		ariaLabel?: string;
	}

	let { items, activeId, onselect, ariaLabel = 'Sections' }: Props = $props();

	let navEl = $state<HTMLElement | null>(null);
	let itemEls: Record<string, HTMLElement | null> = {};
	let cap = $state({ x: 0, w: 0, ready: false, instant: true });
	let hover = $state({ x: 0, w: 0, visible: false, instantPos: true });
	let initialized = false;

	function updateCap(instant = false) {
		const el = itemEls[activeId];
		if (!el) return;
		cap = { x: el.offsetLeft, w: el.offsetWidth, ready: true, instant };
	}

	$effect(() => {
		void activeId;
		void items.map((i) => `${i.id}:${i.count ?? ''}`).join(',');
		if (!initialized) {
			updateCap(true);
			requestAnimationFrame(() => {
				initialized = true;
				updateCap(false);
			});
		} else {
			updateCap(false);
		}
	});

	$effect(() => {
		if (!navEl) return;
		const ro = new ResizeObserver(() => updateCap(true));
		ro.observe(navEl);
		return () => ro.disconnect();
	});

	function handleEnter(id: string) {
		if (id === activeId) {
			hover.visible = false;
			return;
		}
		const el = itemEls[id];
		if (!el) return;
		hover = { x: el.offsetLeft, w: el.offsetWidth, visible: true, instantPos: !hover.visible };
	}
</script>

{#snippet tabLabel(item: FolderTabItem)}
	<span>{item.label}</span>
	{#if item.count !== undefined && item.count > 0}
		<span class="tab-count mono tabular">{item.count}</span>
	{/if}
{/snippet}

<nav
	bind:this={navEl}
	onmouseleave={() => (hover.visible = false)}
	aria-label={ariaLabel}
	class="folder-tabs"
>
	<div
		aria-hidden="true"
		class="tab-hover {hover.instantPos ? 'fade-only' : ''}"
		style:width="{hover.w}px"
		style:transform="translate3d({hover.x}px,0,0)"
		style:opacity={hover.visible ? 1 : 0}
	></div>
	<div
		aria-hidden="true"
		class="tab-cap"
		style:width="{cap.w}px"
		style:transform="translate3d({cap.x}px,0,0)"
		style:opacity={cap.ready ? 1 : 0}
		style:transition={cap.instant ? 'none' : undefined}
	></div>

	{#each items as item (item.id)}
		{#if item.href}
			<a
				href={item.href}
				bind:this={itemEls[item.id]}
				onmouseenter={() => handleEnter(item.id)}
				aria-current={item.id === activeId ? 'page' : undefined}
				class="tab-item {item.id === activeId ? 'active' : ''}"
			>
				{@render tabLabel(item)}
			</a>
		{:else}
			<button
				type="button"
				bind:this={itemEls[item.id]}
				onmouseenter={() => handleEnter(item.id)}
				onclick={() => onselect?.(item.id)}
				aria-pressed={item.id === activeId}
				class="tab-item {item.id === activeId ? 'active' : ''}"
			>
				{@render tabLabel(item)}
			</button>
		{/if}
	{/each}
</nav>

<style>
	.folder-tabs {
		position: relative;
		z-index: 2;
		display: flex;
		align-items: flex-end;
		gap: 2px;
		margin-bottom: -1px;
		white-space: nowrap;
		overflow-x: auto;
	}
	.tab-hover {
		position: absolute;
		top: 3px;
		bottom: 4px;
		left: 0;
		border-radius: 6px;
		pointer-events: none;
		background: var(--bg-hover-pill);
		transition:
			transform 150ms var(--ease-out),
			width 150ms var(--ease-out),
			opacity 110ms ease;
		will-change: transform, width, opacity;
	}
	.tab-hover.fade-only {
		transition: opacity 120ms ease;
	}
	.tab-cap {
		position: absolute;
		top: 0;
		bottom: 0;
		left: 0;
		border-radius: 7px 7px 0 0;
		pointer-events: none;
		background: var(--bg-sheet);
		border: 1px solid var(--border);
		border-bottom: 1px solid var(--bg-sheet);
		transition:
			transform 175ms var(--ease-out),
			width 175ms var(--ease-out);
		will-change: transform, width;
	}
	.tab-item {
		position: relative;
		z-index: 1;
		height: 36px;
		padding-inline: 14px;
		display: inline-flex;
		align-items: center;
		gap: 6px;
		font-size: 13.5px;
		font-weight: 500;
		color: var(--fg-muted);
		cursor: pointer;
		transition: color 150ms ease;
	}
	.tab-item.active {
		color: var(--fg);
	}
	.tab-count {
		font-size: 11.5px;
		color: var(--fg-subtle);
	}
</style>
