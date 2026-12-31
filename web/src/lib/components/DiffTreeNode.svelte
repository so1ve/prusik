<script module lang="ts">
	import type { DiffFile } from '#lib/knot/types.ts';

	export type DiffTreeEntry =
		| {
				kind: 'dir';
				name: string;
				iconName: string;
				path: string;
				children: DiffTreeEntry[];
		  }
		| {
				kind: 'file';
				name: string;
				file: DiffFile;
		  };

	interface MutableDir {
		name: string;
		path: string;
		dirs: Map<string, MutableDir>;
		files: { name: string; file: DiffFile }[];
	}

	function finalizeDir(dir: MutableDir): DiffTreeEntry[] {
		const dirs: DiffTreeEntry[] = [...dir.dirs.values()]
			.sort((a, b) => a.name.localeCompare(b.name))
			.map((child) => {
				let cur = child;
				let label = child.name;
				while (cur.files.length === 0 && cur.dirs.size === 1) {
					const [next] = cur.dirs.values();
					label = `${label}/${next.name}`;
					cur = next;
				}
				return {
					kind: 'dir',
					name: label,
					iconName: cur.name,
					path: cur.path,
					children: finalizeDir(cur)
				};
			});

		const files: DiffTreeEntry[] = dir.files
			.sort((a, b) => a.name.localeCompare(b.name))
			.map((f) => ({ kind: 'file', name: f.name, file: f.file }));

		return [...dirs, ...files];
	}

	export function buildDiffTree(files: readonly DiffFile[]): DiffTreeEntry[] {
		const root: MutableDir = { name: '', path: '', dirs: new Map(), files: [] };
		for (const file of files) {
			const parts = file.path.split('/').filter(Boolean);
			if (parts.length === 0) continue;
			let cur = root;
			for (let i = 0; i < parts.length - 1; i++) {
				const seg = parts[i];
				let next = cur.dirs.get(seg);
				if (!next) {
					next = {
						name: seg,
						path: cur.path ? `${cur.path}/${seg}` : seg,
						dirs: new Map(),
						files: []
					};
					cur.dirs.set(seg, next);
				}
				cur = next;
			}
			cur.files.push({ name: parts[parts.length - 1], file });
		}
		return finalizeDir(root);
	}
</script>

<script lang="ts">
	import { ChevronRight } from '@lucide/svelte';
	import MaterialIcon from '#lib/components/MaterialIcon.svelte';
	import DiffTreeNode from './DiffTreeNode.svelte';

	interface Props {
		nodes: DiffTreeEntry[];
		activePath: string | null;
		collapsedDirs: Record<string, boolean>;
		ontoggledir: (path: string) => void;
		onselect: (path: string) => void;
		depth?: number;
	}

	let {
		nodes,
		activePath,
		collapsedDirs,
		ontoggledir,
		onselect,
		depth = 0
	}: Props = $props();

	const CHANGE_BADGE: Record<DiffFile['change'], string> = {
		added: 'A',
		deleted: 'D',
		renamed: 'R',
		modified: 'M'
	};
</script>

{#each nodes as node (node.kind === 'dir' ? `d:${node.path}` : `f:${node.file.path}`)}
	{#if node.kind === 'dir'}
		<div>
			<button
				type="button"
				onclick={() => ontoggledir(node.path)}
				aria-expanded={!collapsedDirs[node.path]}
				title={node.path}
				class="inset-row tree-dir"
				style="padding-left:{6 + depth * 12}px;"
			>
				<span class="tree-chev {!collapsedDirs[node.path] ? 'is-open' : ''}">
					<ChevronRight size={12} strokeWidth={1.9} />
				</span>
				<span class="tree-icon">
					<MaterialIcon
						kind="dir"
						name={node.iconName}
						open={!collapsedDirs[node.path]}
						size={16}
					/>
				</span>
				<span class="mono truncate">{node.name}</span>
			</button>
			{#if !collapsedDirs[node.path]}
				<DiffTreeNode
					nodes={node.children}
					{activePath}
					{collapsedDirs}
					{ontoggledir}
					{onselect}
					depth={depth + 1}
				/>
			{/if}
		</div>
	{:else}
		<button
			type="button"
			onclick={() => onselect(node.file.path)}
			title={node.file.oldPath ? `${node.file.oldPath} → ${node.file.path}` : node.file.path}
			class="inset-row tree-item tree-file-btn {activePath === node.file.path ? 'active' : ''}"
			style="padding-left:{22 + depth * 12}px;"
		>
			<span class="file-left">
				<span class="tree-icon">
					<MaterialIcon kind="file" name={node.name} size={16} />
				</span>
				<span class="mono truncate">{node.name}</span>
			</span>
			<span class="change-tag mono is-{node.file.change}" aria-label={node.file.change}>
				{CHANGE_BADGE[node.file.change]}
			</span>
		</button>
	{/if}
{/each}

<style>
	.tree-file-btn {
		justify-content: space-between;
		cursor: pointer;
	}
	.file-left {
		display: inline-flex;
		align-items: center;
		gap: 8px;
		min-width: 0;
	}
	.change-tag {
		font-size: 10.5px;
		font-weight: 600;
		flex-shrink: 0;
	}
	.change-tag.is-added {
		color: var(--ok);
	}
	.change-tag.is-deleted {
		color: var(--danger);
	}
	.change-tag.is-renamed {
		color: var(--merged);
	}
	.change-tag.is-modified {
		color: var(--fg-subtle);
	}
</style>
