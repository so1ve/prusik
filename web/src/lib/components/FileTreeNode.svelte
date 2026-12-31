<script lang="ts">
	import { ChevronRight } from '@lucide/svelte';
	import MaterialIcon from '#lib/components/MaterialIcon.svelte';
	import { getTree } from '#lib/knot/git.ts';
	import { AsyncResource } from '#lib/state/async.svelte.ts';
	import { uiState } from '#lib/state/ui.svelte.ts';
	import {
		encodePathSegments,
		repoHref,
		scrollIntoOverlayViewport
	} from '#lib/utils/format.ts';
	import FileTreeNode from './FileTreeNode.svelte';

	interface Props {
		repoId: string;
		owner: string;
		repoName: string;
		gitRef: string;
		dirPath: string;
		activeFile?: string;
		depth?: number;
	}

	let { repoId, owner, repoName, gitRef, dirPath, activeFile, depth = 0 }: Props = $props();

	const treeReq = new AsyncResource(() => getTree(repoId, gitRef, dirPath), 'Failed to load');
	let entries = $derived(treeReq.data?.entries ?? []);
	let repoBase = $derived(repoHref(owner, repoName));

	function revealInRail(active: boolean) {
		return (node: HTMLElement) => {
			if (active) scrollIntoOverlayViewport(node, 12);
		};
	}
</script>

{#if treeReq.loading && entries.length === 0}
	<div class="tree-status mono" style="padding-left:{22 + depth * 12}px;">Loading…</div>
{:else if treeReq.error}
	<div class="tree-status is-error" style="padding-left:{22 + depth * 12}px;">{treeReq.error}</div>
{:else}
	{#each entries as entry (entry.path)}
		{#if entry.type === 'dir'}
			<div>
				<button
					type="button"
					onclick={() => uiState.toggleDir(repoId, entry.path)}
					aria-expanded={uiState.isExpanded(repoId, entry.path)}
					class="inset-row tree-dir"
					style="padding-left:{6 + depth * 12}px;"
				>
					<span class="tree-chev {uiState.isExpanded(repoId, entry.path) ? 'is-open' : ''}">
						<ChevronRight size={12} strokeWidth={1.9} />
					</span>
					<span class="tree-icon">
						<MaterialIcon
							kind="dir"
							name={entry.name}
							open={uiState.isExpanded(repoId, entry.path)}
							size={16}
						/>
					</span>
					<span class="mono truncate">{entry.name}</span>
				</button>
				{#if uiState.isExpanded(repoId, entry.path)}
					<FileTreeNode
						{repoId}
						{owner}
						{repoName}
						{gitRef}
						dirPath={entry.path}
						{activeFile}
						depth={depth + 1}
					/>
				{/if}
			</div>
		{:else if entry.type === 'submodule'}
			<div class="tree-item is-sub" style="padding-left:{22 + depth * 12}px;" title="Submodule">
				<span class="tree-icon">
					<MaterialIcon kind="submodule" name={entry.name} size={16} />
				</span>
				<span class="mono truncate">{entry.name}</span>
			</div>
		{:else}
			<a
				href="{repoBase}/blob/{encodePathSegments(entry.path)}"
				{@attach revealInRail(entry.path === activeFile)}
				class="inset-row tree-item {entry.path === activeFile ? 'active' : ''}"
				style="padding-left:{22 + depth * 12}px;"
			>
				<span class="tree-icon">
					<MaterialIcon kind="file" name={entry.name} size={16} />
				</span>
				<span class="mono truncate">{entry.name}</span>
			</a>
		{/if}
	{/each}
{/if}

<style>
	.tree-status {
		padding-block: 6px;
		font-size: 11.5px;
		color: var(--fg-subtle);
	}
	.tree-status.is-error {
		color: var(--danger);
	}
	.tree-item.is-sub {
		color: var(--fg-subtle);
	}
</style>
