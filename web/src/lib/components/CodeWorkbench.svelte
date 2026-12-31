<script lang="ts">
	import { beforeNavigate } from '$app/navigation';
	import type { Snippet } from 'svelte';
	import { GitBranch, PanelLeft, Tag } from '@lucide/svelte';
	import { useRepoContext } from '#lib/state/repo-context.svelte.ts';
	import { uiState } from '#lib/state/ui.svelte.ts';
	import { encodePathSegments } from '#lib/utils/format.ts';
	import FileTreeNode from './FileTreeNode.svelte';
	import RefSwitcher from './RefSwitcher.svelte';
	import ScrollArea from './ScrollArea.svelte';

	interface Props {
		currentPath?: string;
		isFile?: boolean;
		children: Snippet;
	}

	let { currentPath = '', isFile = false, children }: Props = $props();

	const repoCtx = useRepoContext();
	let repo = $derived(repoCtx.repo);
	let repoBase = $derived(repoCtx.base);
	let gitRef = $derived(repoCtx.gitRef);
	let branches = $derived(repoCtx.branches);
	let tags = $derived(repoCtx.tags);

	let refOpen = $state(false);
	let refTab = $state<'branches' | 'tags'>('branches');
	let inWorkbenchNav = $state(false);

	let sidebarOpen = $derived(!repo.isEmpty && uiState.isSidebarOpen(isFile));
	let splitBounded = $derived(!repo.isEmpty && (isFile || sidebarOpen));
	let pathParts = $derived(currentPath.split('/').filter(Boolean));
	let contentKey = $derived(`${repo.id}:${isFile ? 'blob' : 'tree'}:${currentPath}:${gitRef}`);

	$effect(() => {
		if (!repo.isEmpty && currentPath) {
			uiState.expandParents(repo.id, currentPath);
		}
	});

	beforeNavigate(({ from, to }) => {
		inWorkbenchNav = Boolean(
			from &&
				to &&
				from.params?.owner === to.params?.owner &&
				from.params?.repo === to.params?.repo
		);
	});

	function handleRefChange(nextRef: string) {
		if (nextRef === gitRef) return;
		inWorkbenchNav = true;
		uiState.setRef(repo.id, nextRef);
	}
</script>

<div class="toolbar">
	<div class="toolbar-left">
		{#if !repo.isEmpty}
			<button
				type="button"
				onclick={() => uiState.toggleSidebar(isFile)}
				title={sidebarOpen ? 'Hide file tree' : 'Show file tree'}
				aria-label="Toggle file tree"
				class="ctrl ctrl-icon-md rail-toggle {sidebarOpen ? 'is-open' : ''}"
			>
				<PanelLeft size={14.5} strokeWidth={1.75} />
			</button>

			<RefSwitcher
				{branches}
				{tags}
				value={gitRef}
				onchange={handleRefChange}
				bind:open={refOpen}
				bind:initialTab={refTab}
			/>
		{/if}

		{#if pathParts.length > 0}
			<nav class="path-crumbs mono" aria-label="Path">
				<a href={repoBase} class="path-root hover-underline">{repo.name}</a>
				{#each pathParts as part, idx (idx)}
					<span class="path-sep">/</span>
					{#if idx === pathParts.length - 1}
						<span class="path-leaf">{part}</span>
					{:else}
						<a
							href="{repoBase}/tree/{encodePathSegments(pathParts.slice(0, idx + 1).join('/'))}"
							class="path-seg hover-underline"
						>
							{part}
						</a>
					{/if}
				{/each}
			</nav>
		{/if}
	</div>

	{#if !repo.isEmpty}
		<div class="ref-counts mono">
			<button
				type="button"
				onclick={() => {
					refTab = 'branches';
					refOpen = true;
				}}
				class="count-btn"
				title="Branches"
			>
				<GitBranch size={13} strokeWidth={1.75} />
				<span class="tabular">{branches.length}</span>
			</button>
			<button
				type="button"
				onclick={() => {
					refTab = 'tags';
					refOpen = true;
				}}
				class="count-btn"
				title="Tags"
			>
				<Tag size={13} strokeWidth={1.75} />
				<span class="tabular">{tags.length}</span>
			</button>
		</div>
	{/if}
</div>

<div class="inner-split {sidebarOpen ? 'sidebar-open' : ''} {splitBounded ? 'split-bounded' : ''}">
	{#if !repo.isEmpty}
		<aside class="inner-rail">
			{#if sidebarOpen}
				<ScrollArea class="rail-scroll" x="hidden" y="scroll">
					<div class="rail-body">
						<FileTreeNode
							repoId={repo.id}
							owner={repo.owner}
							repoName={repo.name}
							{gitRef}
							dirPath=""
							activeFile={isFile ? currentPath : undefined}
						/>
					</div>
				</ScrollArea>
			{/if}
		</aside>
	{/if}
	<div class="pane">
		{#key contentKey}
			<div class="pane-stage {inWorkbenchNav ? 'view-fade' : ''}">
				{@render children()}
			</div>
		{/key}
	</div>
</div>

<style>
	.toolbar {
		padding: 8px 14px;
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 8px;
		border-bottom: 1px solid var(--border);
	}
	.toolbar-left {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: 8px;
		min-width: 0;
	}
	.rail-toggle {
		color: var(--fg-muted);
	}
	.rail-toggle.is-open {
		color: var(--fg);
	}
	.path-crumbs {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: 4px;
		font-size: 12px;
		padding-left: 2px;
	}
	.path-root {
		font-weight: 500;
		color: var(--fg-muted);
	}
	.path-seg {
		color: var(--fg-muted);
	}
	.path-sep {
		color: var(--fg-faint);
	}
	.path-leaf {
		font-weight: 500;
		color: var(--fg);
	}
	.ref-counts {
		display: none;
		align-items: center;
		gap: 14px;
		font-size: 12px;
		color: var(--fg-subtle);
	}
	.count-btn {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		cursor: pointer;
		color: inherit;
		transition: color 130ms ease;
	}
	.count-btn:hover {
		color: var(--fg);
	}
	.inner-split {
		--rail-w: 244px;
		display: grid;
		grid-template-columns: minmax(0, 1fr);
	}
	.inner-rail {
		min-height: 0;
		overflow: hidden;
		background: var(--bg-well);
		opacity: 0;
		transition: opacity 130ms ease;
		display: none;
		border-bottom: 1px solid var(--border);
	}
	.inner-split.sidebar-open .inner-rail {
		display: flex;
		flex-direction: column;
		opacity: 1;
	}
	.inner-rail > :global(.rail-scroll) {
		max-height: 280px;
		width: 100%;
	}
	.rail-body {
		padding: 8px;
		width: 100%;
	}
	.pane {
		min-width: 0;
		min-height: 0;
		display: flex;
		flex-direction: column;
	}
	.pane-stage {
		min-width: 0;
		min-height: 0;
		flex: 1;
		display: flex;
		flex-direction: column;
	}
	@media (min-width: 640px) {
		.ref-counts {
			display: flex;
		}
	}
	@media (min-width: 860px) {
		.inner-split {
			grid-template-columns: 0px minmax(0, 1fr);
			transition: grid-template-columns 180ms var(--ease-out);
		}
		.inner-split.sidebar-open {
			grid-template-columns: var(--rail-w) minmax(0, 1fr);
		}
		.inner-split.split-bounded {
			height: max(460px, calc(100dvh - 248px));
			grid-template-rows: minmax(0, 1fr);
		}
		.inner-rail {
			display: flex;
			flex-direction: column;
			border-bottom: 0;
			border-right: 1px solid transparent;
			border-bottom-left-radius: 7px;
		}
		.inner-split.sidebar-open .inner-rail {
			border-right-color: var(--border);
		}
		.inner-rail > :global(.rail-scroll) {
			flex: 1;
			min-height: 0;
			max-height: none;
			height: 100%;
		}
		.rail-body {
			width: var(--rail-w);
		}
	}
	@media (min-width: 1280px) {
		.inner-split {
			--rail-w: 256px;
		}
	}
</style>
