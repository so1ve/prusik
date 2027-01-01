<script lang="ts">
	import { ChevronRight, FileCode2, PanelLeft, Search } from '@lucide/svelte';
	import DiffTreeNode, { buildDiffTree } from '#lib/components/DiffTreeNode.svelte';
	import MaterialIcon from '#lib/components/MaterialIcon.svelte';
	import ScrollArea from '#lib/components/ScrollArea.svelte';
	import StateBox from '#lib/components/StateBox.svelte';
	import type { DiffFile, DiffLine } from '#lib/knot/types.ts';
	import { uiState } from '#lib/state/ui.svelte.ts';
	import { highlighterState, plainLines } from '#lib/utils/highlight.ts';

	interface Props {
		files: DiffFile[];
		onviewfile?: (path: string) => void;
	}

	let { files, onviewfile }: Props = $props();

	let treeFilter = $state('');
	let collapsedDirs = $state<Record<string, boolean>>({});
	let collapsedFiles = $state<Record<string, boolean>>({});
	let activePath = $state<string | null>(null);
	let hydratedLines = $state<Record<string, DiffLine[]>>({});
	let loadingPaths = $state<Record<string, boolean>>({});
	let loadErrors = $state<Record<string, string>>({});
	let cardEls: Record<string, HTMLElement | null> = {};

	let sidebarOpen = $derived(uiState.isSidebarOpen(true));

	$effect(() => {
		void files;
		treeFilter = '';
		collapsedDirs = {};
		collapsedFiles = {};
		hydratedLines = {};
		loadingPaths = {};
		loadErrors = {};
		activePath = files[0]?.path ?? null;
	});

	$effect(() => {
		if (
			!highlighterState.current &&
			(files.some((f) => f.lines.length > 0) || Object.keys(hydratedLines).length > 0)
		) {
			void highlighterState.load();
		}
	});

	let filteredFiles = $derived.by(() => {
		const q = treeFilter.trim().toLowerCase();
		if (!q) return files;

		return files.filter(
			(f) =>
				f.path.toLowerCase().includes(q) ||
				(f.oldPath ? f.oldPath.toLowerCase().includes(q) : false)
		);
	});

	let treeNodes = $derived(buildDiffTree(filteredFiles));

	let highlightedFiles = $derived.by(() => {
		const hl = highlighterState.current;

		return files.map((file) => {
			const effectiveLines = hydratedLines[file.path] ?? file.lines;
			const isHydrated = Boolean(hydratedLines[file.path]);
			const effectiveStatus = isHydrated ? undefined : file.status;

			if (effectiveLines.length === 0) {
				return { ...file, effectiveStatus, renderedLines: [] };
			}

			const codeText = effectiveLines
				.filter((l) => l.kind !== 'hunk')
				.map((l) => l.text)
				.join('\n');
			const tokens = hl ? hl.highlightLinesForPath(codeText, file.path) : plainLines(codeText);
			let ci = 0;

			return {
				...file,
				effectiveStatus,
				renderedLines: effectiveLines.map((line) => ({
					...line,
					html: line.kind === 'hunk' ? '' : (tokens[ci++] ?? '')
				}))
			};
		});
	});

	const STATUS_NOTES = {
		binary: 'Binary file changed.',
		submodule: 'Submodule updated.',
		truncated: 'Diff omitted for large file.'
	} as const;

	async function hydrateFile(file: DiffFile) {
		if (!file.loadDiff || loadingPaths[file.path] || hydratedLines[file.path]) return;

		loadingPaths[file.path] = true;
		delete loadErrors[file.path];

		try {
			const loaded = await file.loadDiff();
			hydratedLines[file.path] = loaded;
		} catch (err) {
			loadErrors[file.path] = err instanceof Error ? err.message : 'Failed to load diff.';
		} finally {
			loadingPaths[file.path] = false;
		}
	}

	function selectFile(path: string) {
		activePath = path;
		if (collapsedFiles[path]) {
			collapsedFiles[path] = false;
		}

		const target = files.find((f) => f.path === path);
		if (target?.loadDiff && !hydratedLines[path]) {
			void hydrateFile(target);
		}

		cardEls[path]?.scrollIntoView({ behavior: 'smooth', block: 'start' });
	}

	function toggleDir(path: string) {
		collapsedDirs[path] = !collapsedDirs[path];
	}

	function toggleFile(path: string) {
		collapsedFiles[path] = !collapsedFiles[path];
	}
</script>

{#if highlightedFiles.length === 0}
	<StateBox message="No file changes to display." />
{:else}
	<div class="pane-toolbar">
		<div class="toolbar-left">
			<button
				type="button"
				onclick={() => uiState.toggleSidebar(true)}
				title={sidebarOpen ? 'Hide file tree' : 'Show file tree'}
				aria-label="Toggle file tree"
				aria-expanded={sidebarOpen}
				class="ctrl ctrl-icon-md rail-toggle {sidebarOpen ? 'is-open' : ''}"
			>
				<PanelLeft size={14.5} strokeWidth={1.75} />
			</button>
			<span class="diff-summary mono tabular">
				{files.length} {files.length === 1 ? 'file' : 'files'} changed
			</span>
		</div>

		{#if files.length >= 6}
			<div class="filter-wrap diff-filter">
				<span class="filter-icon">
					<Search size={13.5} strokeWidth={1.8} />
				</span>
				<input
					type="search"
					bind:value={treeFilter}
					placeholder="Filter changed files"
					aria-label="Filter changed files"
					class="search-input filter-input"
				/>
			</div>
		{/if}
	</div>

	<div class="split-layout {sidebarOpen ? 'sidebar-open' : ''}">
		<aside class="split-rail" aria-label="Changed files">
			{#if sidebarOpen}
				<div class="diff-rail-sticky">
					<ScrollArea class="rail-scroll" x="hidden" y="scroll">
						<div class="rail-body">
							{#if treeNodes.length === 0}
								<div class="tree-empty">No matching files.</div>
							{:else}
								<DiffTreeNode
									nodes={treeNodes}
									{activePath}
									{collapsedDirs}
									ontoggledir={toggleDir}
									onselect={selectFile}
								/>
							{/if}
						</div>
					</ScrollArea>
				</div>
			{/if}
		</aside>

		<div class="diff-pane">
			{#each highlightedFiles as file (file.path)}
				<div
					bind:this={cardEls[file.path]}
					class="diff-card {activePath === file.path && files.length > 1 ? 'is-active' : ''} {collapsedFiles[
						file.path
					]
						? 'is-collapsed'
						: ''}"
				>
					<div class="diff-head">
						<button
							type="button"
							onclick={() => toggleFile(file.path)}
							aria-expanded={!collapsedFiles[file.path]}
							class="diff-title"
						>
							<span class="tree-chev {!collapsedFiles[file.path] ? 'is-open' : ''}">
								<ChevronRight size={13} strokeWidth={1.9} />
							</span>
							<MaterialIcon kind="file" name={file.path.split('/').pop() ?? file.path} size={15} />
							<span class="mono diff-path truncate">
								{#if file.oldPath}
									{file.oldPath} → {file.path}
								{:else}
									{file.path}
								{/if}
							</span>
						</button>
						<div class="diff-head-right">
							<div class="diff-stat mono tabular">
								{#if file.added > 0}
									<span class="stat-add">+{file.added}</span>
								{/if}
								{#if file.removed > 0}
									<span class="stat-del">-{file.removed}</span>
								{/if}
							</div>
							{#if onviewfile && file.change !== 'deleted'}
								<button
									type="button"
									onclick={() => onviewfile(file.path)}
									title="View file at this commit"
									aria-label="View {file.path} at this commit"
									class="ctrl-ghost view-file-btn"
								>
									<FileCode2 size={13} strokeWidth={1.75} />
								</button>
							{/if}
						</div>
					</div>

					{#if !collapsedFiles[file.path]}
						{#if loadingPaths[file.path]}
							<div class="diff-note">Loading diff…</div>
						{:else if loadErrors[file.path]}
							<div class="diff-note diff-action-row">
								<span class="diff-err">{loadErrors[file.path]}</span>
								<button type="button" onclick={() => hydrateFile(file)} class="ctrl ctrl-sm">
									Retry
								</button>
							</div>
						{:else if file.effectiveStatus === 'truncated' && file.loadDiff}
							<div class="diff-note diff-action-row">
								<span>Diff deferred for large commit.</span>
								<button type="button" onclick={() => hydrateFile(file)} class="ctrl ctrl-sm">
									Load diff
								</button>
							</div>
						{:else if file.effectiveStatus || file.renderedLines.length === 0}
							<div class="diff-note">
								{(file.effectiveStatus && STATUS_NOTES[file.effectiveStatus]) ||
									'File changed without line diff.'}
							</div>
						{:else}
							<ScrollArea class="diff-scroll mono" x="scroll" y="hidden">
								<table class="diff-table">
									<tbody>
										{#each file.renderedLines as line, idx (idx)}
											{#if line.kind === 'hunk'}
												<tr class="row-hunk">
													<td class="num"></td>
													<td class="num num-right"></td>
													<td colspan="2" class="hunk-text">{line.text}</td>
												</tr>
											{:else}
												<tr class="row-{line.kind}">
													<td class="num tabular">{line.oldLine ?? ''}</td>
													<td class="num num-right tabular">{line.newLine ?? ''}</td>
													<td class="sign">
														{line.kind === 'add' ? '+' : line.kind === 'del' ? '−' : ' '}
													</td>
													<td class="diff-code">{@html line.html}</td>
												</tr>
											{/if}
										{/each}
									</tbody>
								</table>
							</ScrollArea>
						{/if}
					{/if}
				</div>
			{/each}
		</div>
	</div>
{/if}

<style>
	.toolbar-left {
		display: flex;
		align-items: center;
		gap: 10px;
		min-width: 0;
	}

	.diff-summary {
		font-size: 12px;
		color: var(--fg-subtle);
	}

	.diff-rail-sticky {
		display: flex;
		flex-direction: column;
	}

	.tree-empty {
		padding: 16px 8px;
		text-align: center;
		font-size: 12px;
		color: var(--fg-subtle);
	}

	.diff-pane {
		min-width: 0;
		padding: 14px;
		display: flex;
		flex-direction: column;
		gap: 12px;
	}

	@media (min-width: 640px) {
		.diff-filter {
			width: 240px;
		}
	}

	@media (min-width: 860px) {
		.diff-rail-sticky {
			position: sticky;
			top: 49px;
			max-height: calc(100dvh - 49px);
		}
	}

	.diff-card {
		border-radius: 6px;
		overflow: hidden;
		border: 1px solid var(--border);
		background: var(--bg-well);
		scroll-margin-top: 64px;
		transition: border-color 140ms ease;
	}

	.diff-card.is-active {
		border-color: var(--border-strong);
	}

	.diff-head {
		padding: 6px 12px;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 8px;
		font-size: 12px;
		background: var(--bg-subtle);
		border-bottom: 1px solid var(--border);
	}

	.diff-card.is-collapsed .diff-head {
		border-bottom: 0;
	}

	.diff-title {
		display: inline-flex;
		align-items: center;
		gap: 7px;
		min-width: 0;
		flex: 1;
		text-align: left;
		cursor: pointer;
	}

	.diff-path {
		font-weight: 500;
		color: var(--fg);
	}

	.diff-head-right {
		display: inline-flex;
		align-items: center;
		gap: 8px;
		flex-shrink: 0;
	}

	.view-file-btn {
		width: 24px;
		height: 24px;
		border-radius: 5px;
	}

	.diff-note {
		padding: 12px;
		font-size: 12px;
		color: var(--fg-subtle);
	}

	.diff-action-row {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
	}

	.diff-err {
		color: var(--danger);
	}

	.diff-card :global(.diff-scroll) {
		font-size: 12.5px;
		line-height: 21px;
	}

	.diff-table {
		width: 100%;
		border-collapse: collapse;
	}

	.num {
		width: 40px;
		padding-inline: 8px;
		text-align: right;
		user-select: none;
		color: var(--fg-subtle);
	}

	.num-right {
		border-right: 1px solid var(--border);
	}

	.sign {
		width: 20px;
		text-align: center;
		user-select: none;
		font-weight: 500;
		color: var(--fg-faint);
	}

	.diff-code {
		padding-right: 12px;
		white-space: pre;
	}

	.row-hunk {
		background: var(--diff-hunk-bg);
		color: var(--diff-hunk-fg);
	}

	.hunk-text {
		padding: 2px 12px;
		white-space: pre;
		font-size: 11.5px;
	}

	.row-add {
		background: var(--diff-add-bg);
	}

	.row-add .num {
		background: var(--diff-add-gutter);
	}

	.row-add .sign {
		color: var(--diff-add-fg);
	}

	.row-del {
		background: var(--diff-del-bg);
	}

	.row-del .num {
		background: var(--diff-del-gutter);
	}

	.row-del .sign {
		color: var(--diff-del-fg);
	}
</style>
