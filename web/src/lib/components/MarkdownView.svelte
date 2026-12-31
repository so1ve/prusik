<script lang="ts">
	import { getImageUrl } from '#lib/knot/git.ts';
	import { themeState } from '#lib/state/theme.svelte.ts';
	import { copyText } from '#lib/utils/format.ts';
	import { markdownState, type MarkdownContext } from '#lib/utils/markdown.ts';

	interface Props {
		source: string;
		context?: Omit<MarkdownContext, 'theme'>;
		class?: string;
	}

	let { source, context, class: className = '' }: Props = $props();
	let articleEl = $state<HTMLElement | null>(null);
	const copyTimers = new WeakMap<HTMLButtonElement, ReturnType<typeof setTimeout>>();

	if (typeof window !== 'undefined' && !markdownState.current) {
		void markdownState.load();
	}

	let html = $derived(
		markdownState.current
			? markdownState.current(source, { ...context, theme: themeState.current })
			: ''
	);

	$effect(() => {
		void html;
		const el = articleEl;
		const repoId = context?.repoId;
		const gitRef = context?.gitRef;
		if (!el || !repoId || !gitRef) return;

		let cancelled = false;
		for (const img of el.querySelectorAll<HTMLImageElement>('img[data-repo-img]')) {
			const imgPath = img.dataset.repoImg;
			if (!imgPath) continue;
			getImageUrl(repoId, gitRef, imgPath)
				.then((url) => {
					if (!cancelled && url) img.src = url;
				})
				.catch(() => {});
		}
		return () => {
			cancelled = true;
		};
	});

	async function handleClick(e: MouseEvent) {
		const btn = (e.target as HTMLElement | null)?.closest<HTMLButtonElement>('[data-md-copy]');
		if (!btn) return;
		const code = btn.nextElementSibling?.textContent ?? '';
		if (!(await copyText(code))) return;
		btn.dataset.copied = 'true';
		clearTimeout(copyTimers.get(btn));
		copyTimers.set(
			btn,
			setTimeout(() => {
				delete btn.dataset.copied;
			}, 1400)
		);
	}
</script>

<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_noninteractive_element_interactions -->
<article bind:this={articleEl} onclick={handleClick} class="prose-forge {className}">
	{@html html}
</article>

<style>
	.prose-forge :global(h1) {
		font-size: 20px;
		font-weight: 550;
		letter-spacing: -0.02em;
		padding-bottom: 8px;
		margin: 0 0 12px;
		border-bottom: 1px solid var(--border-soft);
		color: var(--fg);
	}
	.prose-forge :global(h2) {
		font-size: 15.5px;
		font-weight: 550;
		letter-spacing: -0.01em;
		margin: 22px 0 8px;
		color: var(--fg);
	}
	.prose-forge :global(h3) {
		font-size: 14px;
		font-weight: 550;
		margin: 18px 0 6px;
		color: var(--fg);
	}
	.prose-forge :global(p) {
		font-size: 14px;
		line-height: 1.65;
		margin: 9px 0;
		color: var(--fg-muted);
	}
	.prose-forge :global(a) {
		color: var(--fg);
		text-decoration: underline;
		text-decoration-color: var(--border-strong);
		text-underline-offset: 3px;
	}
	.prose-forge :global(a:hover) {
		text-decoration-color: var(--fg);
	}
	.prose-forge :global(ul),
	.prose-forge :global(ol) {
		padding-left: 20px;
		margin: 10px 0;
		display: flex;
		flex-direction: column;
		gap: 6px;
		font-size: 14px;
		line-height: 1.6;
		color: var(--fg-muted);
	}
	.prose-forge :global(ul) {
		list-style: disc;
	}
	.prose-forge :global(ol) {
		list-style: decimal;
	}
	.prose-forge :global(blockquote) {
		margin: 12px 0;
		padding: 2px 14px;
		border-left: 2px solid var(--border-strong);
		color: var(--fg-subtle);
	}
	.prose-forge :global(table) {
		width: 100%;
		border-collapse: collapse;
		margin: 14px 0;
		font-size: 13px;
		display: block;
		overflow-x: auto;
	}
	.prose-forge :global(th),
	.prose-forge :global(td) {
		padding: 6px 10px;
		border: 1px solid var(--border);
		text-align: left;
	}
	.prose-forge :global(th) {
		background: var(--bg-well);
		color: var(--fg);
		font-weight: 550;
	}
	.prose-forge :global(td) {
		color: var(--fg-muted);
	}
	.prose-forge :global(img) {
		max-width: 100%;
		height: auto;
		border-radius: 6px;
	}
	.prose-forge :global(hr) {
		border: 0;
		border-top: 1px solid var(--border-soft);
		margin: 18px 0;
	}
	.prose-forge :global(strong) {
		color: var(--fg);
		font-weight: 550;
	}
	.prose-forge :global(:not(pre) > code) {
		font-family: var(--font-mono);
		font-size: 12.5px;
		padding: 1.5px 5px;
		border-radius: 4px;
		background: var(--bg-inset);
		color: var(--fg);
	}
	.prose-forge :global(.md-code-wrap) {
		position: relative;
		margin: 14px 0;
	}
	.prose-forge :global(pre) {
		margin: 0;
		padding: 13px 15px;
		border-radius: 6px;
		background: var(--bg-well);
		border: 1px solid var(--border);
		overflow-x: auto;
		font-family: var(--font-mono);
		font-size: 12.5px;
		line-height: 20.5px;
	}
	.prose-forge :global(.md-copy-btn) {
		position: absolute;
		top: 8px;
		right: 8px;
		width: 24px;
		height: 24px;
		border-radius: 4px;
		opacity: 0;
		transition:
			opacity 130ms ease,
			background-color 110ms ease;
	}
	.prose-forge :global(.md-code-wrap:hover .md-copy-btn),
	.prose-forge :global(.md-copy-btn:focus-visible),
	.prose-forge :global(.md-copy-btn[data-copied]) {
		opacity: 1;
	}
	.prose-forge :global(.md-copy-btn .md-icon-check) {
		display: none;
		color: var(--ok);
	}
	.prose-forge :global(.md-copy-btn[data-copied] .md-icon-copy) {
		display: none;
	}
	.prose-forge :global(.md-copy-btn[data-copied] .md-icon-check) {
		display: block;
	}
</style>
