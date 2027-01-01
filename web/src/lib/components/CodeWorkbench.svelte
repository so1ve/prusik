<script lang="ts">
	import { beforeNavigate } from '$app/navigation';
	import type { Snippet } from 'svelte';
	import { GitBranch, PanelLeft, Tag } from '@lucide/svelte';
	import { isSameRepoNav, useRepoContext } from '#lib/state/repo-context.svelte.ts';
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

	const ctx = useRepoContext();
	let refOpen = $state(false);
	let refTab = $state<'branches' | 'tags'>('branches');
	let inWorkbenchNav = $state(false);

	let sidebarOpen = $derived(!ctx.repo.isEmpty && uiState.isSidebarOpen(isFile));
	let splitBounded = $derived(!ctx.repo.isEmpty && (isFile || sidebarOpen));
	let pathParts = $derived(currentPath.split('/').filter(Boolean));
	let contentKey = $derived(
		`${ctx.repo.id}:${isFile ? 'blob' : 'tree'}:${currentPath}:${ctx.gitRef}`
	);

	$effect(() => {
		if (!ctx.repo.isEmpty && currentPath) {
			uiState.expandParents(ctx.repo.id, currentPath);
		}
	});

	beforeNavigate(({ from, to }) => {
		inWorkbenchNav = isSameRepoNav(from, to);
	});

	function handleRefChange(nextRef: string) {
		if (nextRef === ctx.gitRef) return;

		inWorkbenchNav = true;
		uiState.setRef(ctx.repo.id, nextRef);
	}
</script>

<div class="pane-toolbar">
	<div class="toolbar-left">
		{#if !ctx.repo.isEmpty}
			<button
				type="button"
				onclick={() => uiState.toggleSidebar(isFile)}
				title={sidebarOpen ? 'Hide file tree' : 'Show file tree'}
				aria-label="Toggle file tree"
				class="ctrl ctrl-icon-md rail-toggle {sidebarOpen ? 'is-open' : ''}"
			>
				<PanelLeft size={14.5} strokeWidth={1.75} />
			</button>

			<RefSwitcher onchange={handleRefChange} bind:open={refOpen} bind:initialTab={refTab} />
		{/if}

		{#if pathParts.length > 0}
			<nav class="path-crumbs mono" aria-label="Path">
				<a href={ctx.base} class="path-root hover-underline">{ctx.repo.name}</a>
				{#each pathParts as part, idx (idx)}
					<span class="path-sep">/</span>
					{#if idx === pathParts.length - 1}
						<span class="path-leaf">{part}</span>
					{:else}
						<a
							href="{ctx.base}/tree/{encodePathSegments(pathParts.slice(0, idx + 1).join('/'))}"
							class="path-seg hover-underline"
						>
							{part}
						</a>
					{/if}
				{/each}
			</nav>
		{/if}
	</div>

	{#if !ctx.repo.isEmpty}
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
				<span class="tabular">{ctx.branches.length}</span>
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
				<span class="tabular">{ctx.tags.length}</span>
			</button>
		</div>
	{/if}
</div>

<div
	class="split-layout inner-split {sidebarOpen ? 'sidebar-open' : ''} {splitBounded
		? 'split-bounded'
		: ''}"
>
	{#if !ctx.repo.isEmpty}
		<aside class="split-rail inner-rail">
			{#if sidebarOpen}
				<ScrollArea class="rail-scroll" x="hidden" y="scroll">
					<div class="rail-body">
						<FileTreeNode dirPath="" activeFile={isFile ? currentPath : undefined} />
					</div>
				</ScrollArea>
			{/if}
		</aside>
	{/if}
	<div class="pane">
		{#key contentKey}
			<div class="flex-col-fill {inWorkbenchNav ? 'view-fade' : ''}">
				{@render children()}
			</div>
		{/key}
	</div>
</div>

<style>
	.toolbar-left {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: 8px;
		min-width: 0;
	}

	.path-crumbs {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: 4px;
		font-size: 12px;
		padding-left: 2px;
	}

	.path-root,
	.path-seg {
		color: var(--fg-muted);
	}

	.path-root,
	.path-leaf {
		font-weight: 500;
	}

	.path-sep {
		color: var(--fg-faint);
	}

	.path-leaf {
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

	.inner-rail {
		overflow: hidden;
	}

	.pane {
		min-width: 0;
		min-height: 0;
		display: flex;
		flex-direction: column;
	}

	@media (min-width: 640px) {
		.ref-counts {
			display: flex;
		}
	}

	@media (min-width: 860px) {
		.inner-split.split-bounded {
			height: max(460px, calc(100dvh - 248px));
			grid-template-rows: minmax(0, 1fr);
		}

		.inner-rail > :global(.rail-scroll) {
			height: 100%;
		}
	}
</style>
