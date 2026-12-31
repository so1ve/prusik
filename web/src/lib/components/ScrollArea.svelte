<script module lang="ts">
	import type { PartialOptions } from 'overlayscrollbars';

	export const OVERLAY_SCROLLBAR_THEME: PartialOptions['scrollbars'] = {
		theme: 'os-theme-prusik',
		autoHide: 'leave',
		autoHideDelay: 450,
		clickScroll: true
	};
</script>

<script lang="ts">
	import type { Snippet } from 'svelte';
	import type { OverflowBehavior } from 'overlayscrollbars';
	import { OverlayScrollbarsComponent } from 'overlayscrollbars-svelte';

	interface Props {
		x?: OverflowBehavior;
		y?: OverflowBehavior;
		contain?: boolean;
		defer?: boolean;
		class?: string;
		children: Snippet;
	}

	let {
		x = 'hidden',
		y = 'scroll',
		contain = false,
		defer = false,
		class: className = '',
		children
	}: Props = $props();

	let options = $derived<PartialOptions>({
		overflow: { x, y },
		scrollbars: OVERLAY_SCROLLBAR_THEME
	});

	let classes = $derived(
		[contain ? 'os-contain' : x === 'scroll' ? 'os-contain-x' : '', className]
			.filter(Boolean)
			.join(' ')
	);
</script>

<OverlayScrollbarsComponent {options} {defer} class={classes}>
	{@render children()}
</OverlayScrollbarsComponent>
