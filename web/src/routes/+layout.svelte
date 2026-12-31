<script module lang="ts">
	import { ClickScrollPlugin, OverlayScrollbars } from 'overlayscrollbars';

	OverlayScrollbars.plugin(ClickScrollPlugin);
</script>

<script lang="ts">
	import { onMount, type Snippet } from 'svelte';
	import { onNavigate } from '$app/navigation';
	import { page } from '$app/state';
	import 'overlayscrollbars/overlayscrollbars.css';
	import '../app.css';
	import CommandPalette from '#lib/components/CommandPalette.svelte';
	import Footer from '#lib/components/Footer.svelte';
	import Header from '#lib/components/Header.svelte';
	import { OVERLAY_SCROLLBAR_THEME } from '#lib/components/ScrollArea.svelte';
	import { instanceState } from '#lib/state/instance.svelte.ts';

	interface Props {
		children: Snippet;
	}

	let { children }: Props = $props();

	onMount(() => {
		instanceState.load();
		const os = OverlayScrollbars(
			{
				target: document.body,
				cancel: { body: null }
			},
			{
				overflow: { x: 'hidden', y: 'scroll' },
				scrollbars: OVERLAY_SCROLLBAR_THEME
			}
		);
		return () => os.destroy();
	});

	function scopeKey(params?: Record<string, string> | null): string {
		if (params?.owner && params?.repo) return `repo:${params.owner}/${params.repo}`;
		if (params?.owner) return `owner:${params.owner}`;
		return 'home';
	}

	const supportsViewTransition =
		typeof document !== 'undefined' && typeof document.startViewTransition === 'function';

	let fallbackFade = $state(false);
	let currentScope = $derived(scopeKey(page.params));

	onNavigate((navigation) => {
		if (!navigation.from || !navigation.to) return;
		if (scopeKey(navigation.from.params) === scopeKey(navigation.to.params)) {
			fallbackFade = false;
			return;
		}
		if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
			fallbackFade = false;
			return;
		}

		if (supportsViewTransition) {
			return new Promise<void>((resolve) => {
				document.startViewTransition(async () => {
					resolve();
					await navigation.complete;
				});
			});
		}

		fallbackFade = true;
	});
</script>

<div class="app-shell">
	<Header />
	{#key supportsViewTransition ? 'vt' : currentScope}
		<div class="vt-stage app-stage {fallbackFade ? 'view-fade' : ''}">
			{@render children()}
		</div>
	{/key}
	<Footer />
	<CommandPalette />
</div>

<style>
	.app-shell {
		min-height: 100vh;
		display: flex;
		flex-direction: column;
	}
	.app-stage {
		flex: 1;
		display: flex;
		flex-direction: column;
	}
</style>
