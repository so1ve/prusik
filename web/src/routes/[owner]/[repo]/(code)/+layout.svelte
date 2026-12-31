<script lang="ts">
	import { page } from '$app/state';
	import type { Snippet } from 'svelte';
	import CodeWorkbench from '#lib/components/CodeWorkbench.svelte';
	import MarkdownView from '#lib/components/MarkdownView.svelte';
	import RepoMetaRail from '#lib/components/RepoMetaRail.svelte';
	import { getBlob, getTree } from '#lib/knot/git.ts';
	import { AsyncResource } from '#lib/state/async.svelte.ts';
	import { useRepoContext } from '#lib/state/repo-context.svelte.ts';
	import { uiState } from '#lib/state/ui.svelte.ts';
	import { encodePathSegments } from '#lib/utils/format.ts';

	interface Props {
		children: Snippet;
	}

	let { children }: Props = $props();

	const repoCtx = useRepoContext();
	let repo = $derived(repoCtx.repo);
	let repoBaseHref = $derived(repoCtx.base);
	let gitRef = $derived(repoCtx.gitRef);
	let currentPath = $derived(page.params.path ?? '');
	let isFile = $derived(page.route.id === '/[owner]/[repo]/(code)/blob/[...path]');
	let sidebarOpen = $derived(!repo.isEmpty && uiState.isSidebarOpen(isFile));
	let showMetaRail = $derived(!isFile && !currentPath && !sidebarOpen);

	async function loadReadme(repoId: string, ref: string) {
		const listing = await getTree(repoId, ref, '').catch(() => undefined);
		const match = listing?.entries.find(
			(entry) => entry.type === 'file' && /^readme(\.(md|markdown|txt))?$/i.test(entry.name)
		);
		if (!match) return undefined;
		const blob = await getBlob(repoId, ref, match.path).catch(() => undefined);
		return blob?.kind === 'text' ? blob : undefined;
	}

	const readmeReq = new AsyncResource(
		() => (repo.isEmpty || isFile || currentPath ? null : loadReadme(repo.id, gitRef)),
		''
	);

	let readme = $derived(readmeReq.data);
</script>

<div class="overview-grid {showMetaRail ? 'has-meta' : ''}">
	<div class="overview-main">
		<div class="sheet flush-tl">
			<CodeWorkbench {currentPath} {isFile}>
				{@render children()}
			</CodeWorkbench>
		</div>

		{#if readme}
			<div class="sheet clip readme-card">
				<div class="readme-head">
					<span class="mono readme-name">{readme.path}</span>
					<a
						href="{repoBaseHref}/blob/{encodePathSegments(readme.path)}"
						class="subtle-link source-link"
					>
						Source
					</a>
				</div>
				<div class="readme-body {showMetaRail ? 'in-column' : ''}">
					<MarkdownView
						source={readme.content}
						context={{ repoId: repo.id, gitRef, repoBaseHref, currentDir: '' }}
					/>
				</div>
			</div>
		{/if}
	</div>

	{#if showMetaRail}
		<aside class="overview-meta">
			<RepoMetaRail />
		</aside>
	{/if}
</div>

<style>
	.overview-grid {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 20px;
		align-items: start;
	}
	.overview-main,
	.overview-meta {
		min-width: 0;
	}
	.readme-card {
		margin-top: 12px;
	}
	.readme-head {
		padding: 8px 16px;
		display: flex;
		align-items: center;
		justify-content: space-between;
		font-size: 12px;
		background: var(--bg-well);
		border-bottom: 1px solid var(--border-soft);
		color: var(--fg-muted);
	}
	.readme-name {
		font-weight: 500;
	}
	.source-link {
		font-size: 11.5px;
	}
	.readme-body {
		padding: 20px;
		max-width: 820px;
		margin: 0 auto;
	}
	.readme-body.in-column {
		max-width: none;
		margin: 0;
	}
	@media (min-width: 640px) {
		.readme-body {
			padding: 24px 28px;
		}
	}
	@media (min-width: 1024px) {
		.overview-grid.has-meta {
			grid-template-columns: minmax(0, 1fr) 280px;
			gap: 24px;
		}
	}
</style>
