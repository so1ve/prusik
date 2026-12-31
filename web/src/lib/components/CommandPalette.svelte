<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { Dialog } from 'bits-ui';
	import {
		BookMarked,
		CircleDot,
		CornerDownLeft,
		FolderCode,
		GitBranch,
		GitCommitHorizontal,
		GitPullRequest,
		Moon,
		Search,
		Sun,
		Tag,
		X
	} from '@lucide/svelte';
	import AuthorAvatar from '#lib/components/AuthorAvatar.svelte';
	import MaterialIcon from '#lib/components/MaterialIcon.svelte';
	import ScrollArea from '#lib/components/ScrollArea.svelte';
	import { getCachedFiles, getFileIndexStatus, indexRepoFiles } from '#lib/knot/file-index.ts';
	import { getRepoRefs, listOwners, listRepos } from '#lib/knot/git.ts';
	import type { GitRef, OwnerProfile, Repo } from '#lib/knot/types.ts';
	import { themeState } from '#lib/state/theme.svelte.ts';
	import { uiState } from '#lib/state/ui.svelte.ts';
	import {
		buildCommandPalette,
		type PaletteItem
	} from '#lib/utils/command-search.ts';
	import {
		encodePathSegments,
		repoHref,
		scrollIntoOverlayViewport
	} from '#lib/utils/format.ts';
	import type { TextSpan } from '#lib/utils/fuzzy.ts';

	let query = $state('');
	let activeIdx = $state(0);
	let owners = $state<OwnerProfile[]>([]);
	let repos = $state<Repo[]>([]);
	let branches = $state<GitRef[]>([]);
	let tags = $state<GitRef[]>([]);
	let loading = $state(false);
	let indexing = $state(false);
	let indexCapped = $state(false);
	let filesRev = $state(0);
	let inputEl = $state<HTMLInputElement | null>(null);
	let rowEls: Record<number, HTMLButtonElement | null> = {};

	let activeRepo = $derived.by(() => {
		const ownerParam = page.params.owner?.toLowerCase();
		const repoParam = page.params.repo;
		if (!ownerParam || !repoParam) return undefined;
		return repos.find(
			(r) =>
				r.name === repoParam &&
				(r.owner.toLowerCase() === ownerParam || r.ownerDid.toLowerCase() === ownerParam)
		);
	});

	let activeRef = $derived(
		activeRepo ? uiState.getRef(activeRepo.id, activeRepo.defaultBranch) : ''
	);
	let repoBase = $derived(activeRepo ? repoHref(activeRepo.owner, activeRepo.name) : '');

	$effect(() => {
		if (!uiState.cmdOpen) return;
		query = '';
		activeIdx = 0;
		let cancelled = false;
		loading = true;
		Promise.all([listOwners(), listRepos()])
			.then(([o, r]) => {
				if (!cancelled) {
					owners = o;
					repos = r;
				}
			})
			.catch(() => {})
			.finally(() => {
				if (!cancelled) loading = false;
			});
		return () => {
			cancelled = true;
		};
	});

	$effect(() => {
		if (!uiState.cmdOpen || !activeRepo || activeRepo.isEmpty) {
			branches = [];
			tags = [];
			indexing = false;
			indexCapped = false;
			return;
		}
		const repoId = activeRepo.id;
		const ref = activeRef;
		const ac = new AbortController();

		getRepoRefs(repoId)
			.catch(() => ({ defaultBranch: 'main', branches: [] as GitRef[], tags: [] as GitRef[] }))
			.then(({ branches: b, tags: t }) => {
				if (!ac.signal.aborted) {
					branches = b;
					tags = t;
				}
			});

		const initialStatus = getFileIndexStatus(repoId, ref);
		indexCapped = initialStatus.capped;
		if (!initialStatus.done) {
			indexing = true;
			indexRepoFiles(
				repoId,
				ref,
				() => {
					if (!ac.signal.aborted) filesRev++;
				},
				ac.signal
			)
				.then((status) => {
					if (!ac.signal.aborted) {
						indexing = false;
						indexCapped = status.capped;
						filesRev++;
					}
				})
				.catch(() => {
					if (!ac.signal.aborted) indexing = false;
				});
		} else {
			indexing = false;
		}

		return () => {
			ac.abort();
		};
	});

	let repoFiles = $derived.by(() => {
		void filesRev;
		return activeRepo && !activeRepo.isEmpty ? getCachedFiles(activeRepo.id, activeRef) : [];
	});

	let palette = $derived(
		buildCommandPalette({
			query,
			repos,
			owners,
			activeRepo,
			activeRef,
			repoBase,
			repoFiles,
			branches,
			tags,
			theme: themeState.current,
			actions: {
				openFile: (repoId, fp) => {
					uiState.expandParents(repoId, fp);
					goto(`${repoBase}/blob/${encodePathSegments(fp)}`);
				},
				setRef: (repoId, ref) => uiState.setRef(repoId, ref),
				go: (href) => goto(href),
				toggleTheme: () => themeState.toggle()
			}
		})
	);

	let flatItems = $derived(palette.flatItems);
	let sections = $derived(palette.sections);
	let safeActiveIdx = $derived(Math.min(activeIdx, Math.max(0, flatItems.length - 1)));

	let placeholder = $derived(
		activeRepo
			? `Search files in ${activeRepo.name}, refs, or repositories`
			: 'Search repositories, users, or actions'
	);

	function handleOpenAutoFocus(e: Event) {
		e.preventDefault();
		inputEl?.focus();
	}

	function selectItem(item: PaletteItem | undefined) {
		if (!item) return;
		uiState.cmdOpen = false;
		item.run();
	}

	function handleKeydown(e: KeyboardEvent) {
		if (flatItems.length === 0) return;
		if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
			e.preventDefault();
			const delta = e.key === 'ArrowDown' ? 1 : -1;
			activeIdx = (safeActiveIdx + delta + flatItems.length) % flatItems.length;
			requestAnimationFrame(() => scrollIntoOverlayViewport(rowEls[activeIdx], 8));
		} else if (e.key === 'Enter') {
			e.preventDefault();
			selectItem(flatItems[safeActiveIdx]);
		}
	}
</script>

{#snippet highlightSpans(spans: TextSpan[])}
	{#each spans as span, i (i)}
		{#if span.hit}<mark class="cmd-hit">{span.text}</mark>{:else}{span.text}{/if}
	{/each}
{/snippet}

<svelte:window
	onkeydown={(e) => {
		if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
			e.preventDefault();
			uiState.cmdOpen = !uiState.cmdOpen;
		}
	}}
/>

<Dialog.Root bind:open={uiState.cmdOpen}>
	<Dialog.Portal>
		<Dialog.Overlay class="bits-overlay" />
		<Dialog.Content onOpenAutoFocus={handleOpenAutoFocus} class="bits-dialog">
			<div class="cmd-head">
				<span class="cmd-search-icon"><Search size={15} strokeWidth={1.8} /></span>
				<input
					bind:this={inputEl}
					type="text"
					bind:value={query}
					oninput={() => (activeIdx = 0)}
					onkeydown={handleKeydown}
					{placeholder}
					aria-label={placeholder}
					class="cmd-input"
				/>
				{#if query}
					<button
						type="button"
						onclick={() => {
							query = '';
							activeIdx = 0;
							inputEl?.focus();
						}}
						aria-label="Clear search"
						class="ctrl-ghost cmd-clear"
					>
						<X size={13} strokeWidth={1.9} />
					</button>
				{/if}
				<kbd class="kbd mono">Esc</kbd>
			</div>

			<ScrollArea class="cmd-scroll" x="hidden" y="scroll" contain>
				<div class="cmd-list" role="listbox" aria-label="Search results">
					{#if loading && flatItems.length === 0}
						<div class="cmd-empty">Loading…</div>
					{:else if flatItems.length === 0}
						<div class="cmd-empty">No matches for “{query.trim()}”.</div>
					{:else}
						{#each sections as section (section.group)}
							<div class="cmd-group">
								<div class="cmd-group-label">{section.label}</div>
								{#each section.items as { item, flatIdx, titleSpans, detailSpans } (item.id)}
									<button
										bind:this={rowEls[flatIdx]}
										type="button"
										role="option"
										aria-selected={flatIdx === safeActiveIdx}
										onmouseenter={() => (activeIdx = flatIdx)}
										onclick={() => selectItem(item)}
										class="cmd-row {flatIdx === safeActiveIdx ? 'active' : ''}"
									>
										<span class="cmd-row-main">
											<span class="cmd-row-icon">
												{#if item.kind === 'file'}
													<MaterialIcon kind="file" name={item.title} size={16} />
												{:else if item.kind === 'repo'}
													<BookMarked size={14} strokeWidth={1.75} />
												{:else if item.kind === 'branch'}
													<GitBranch size={14} strokeWidth={1.75} />
												{:else if item.kind === 'tag'}
													<Tag size={14} strokeWidth={1.75} />
												{:else if item.kind === 'user'}
													<AuthorAvatar name={item.title} avatar={item.avatar} size={18} />
												{:else if item.kind === 'theme'}
													{#if themeState.current === 'dark'}
														<Sun size={14} strokeWidth={1.75} />
													{:else}
														<Moon size={14} strokeWidth={1.75} />
													{/if}
												{:else if item.navIcon === 'commits'}
													<GitCommitHorizontal size={14} strokeWidth={1.75} />
												{:else if item.navIcon === 'issues'}
													<CircleDot size={14} strokeWidth={1.75} />
												{:else if item.navIcon === 'pulls'}
													<GitPullRequest size={14} strokeWidth={1.75} />
												{:else}
													<FolderCode size={14} strokeWidth={1.75} />
												{/if}
											</span>

											<span class="cmd-row-text">
												<span
													class="cmd-row-title {item.kind === 'file' ||
													item.kind === 'branch' ||
													item.kind === 'tag'
														? 'mono'
														: ''} truncate"
												>
													{@render highlightSpans(titleSpans)}
												</span>
												{#if item.detail}
													<span
														class="cmd-row-detail {item.kind === 'file' || item.kind === 'repo'
															? 'mono'
															: ''} truncate"
													>
														{#if detailSpans}
															{@render highlightSpans(detailSpans)}
														{:else}
															{item.detail}
														{/if}
													</span>
												{/if}
											</span>
										</span>

										<span class="cmd-row-right">
											{#if item.badge}
												<span class="cmd-badge mono">{item.badge}</span>
											{/if}
											{#if flatIdx === safeActiveIdx}
												<span class="cmd-enter" aria-hidden="true">
													<CornerDownLeft size={12.5} strokeWidth={1.8} />
												</span>
											{/if}
										</span>
									</button>
								{/each}
							</div>
						{/each}
					{/if}
				</div>
			</ScrollArea>

			<div class="cmd-foot">
				<div class="cmd-hints">
					<span><kbd class="kbd mono">↑↓</kbd> Navigate</span>
					<span><kbd class="kbd mono">↵</kbd> Open</span>
					<span><kbd class="kbd mono">Esc</kbd> Close</span>
				</div>
				<div class="cmd-status mono tabular">
					{#if activeRepo && !activeRepo.isEmpty}
						{#if indexing}
							Indexing {repoFiles.length} files…
						{:else if query.trim()}
							{flatItems.length} {flatItems.length === 1 ? 'result' : 'results'}
						{:else}
							{repoFiles.length}{indexCapped ? '+' : ''} files in {activeRepo.name}
						{/if}
					{:else if query.trim()}
						{flatItems.length} {flatItems.length === 1 ? 'result' : 'results'}
					{/if}
				</div>
			</div>
		</Dialog.Content>
	</Dialog.Portal>
</Dialog.Root>

<style>
	.cmd-head {
		padding-inline: 14px;
		height: 48px;
		display: flex;
		align-items: center;
		gap: 10px;
		border-bottom: 1px solid var(--border);
	}
	.cmd-search-icon {
		color: var(--fg-subtle);
		flex-shrink: 0;
	}
	.cmd-input {
		flex: 1;
		min-width: 0;
		font-size: 14px;
		color: var(--fg);
	}
	.cmd-input::placeholder {
		color: var(--fg-subtle);
	}
	.cmd-input:focus {
		outline: none;
	}
	.cmd-clear {
		width: 24px;
		height: 24px;
		flex-shrink: 0;
	}
	:global(.cmd-scroll) {
		max-height: 368px;
	}
	.cmd-list {
		padding: 6px;
		display: flex;
		flex-direction: column;
		gap: 6px;
	}
	.cmd-empty {
		padding: 36px 12px;
		text-align: center;
		font-size: 12.5px;
		color: var(--fg-subtle);
	}
	.cmd-group {
		display: flex;
		flex-direction: column;
		gap: 1px;
	}
	.cmd-group-label {
		padding: 5px 10px 4px;
		font-size: 11px;
		font-weight: 500;
		color: var(--fg-subtle);
	}
	.cmd-row {
		width: 100%;
		padding: 7px 10px;
		border-radius: 6px;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		text-align: left;
		cursor: pointer;
		transition: background-color 100ms ease;
	}
	.cmd-row.active {
		background: var(--bg-active);
	}
	.cmd-row-main {
		display: flex;
		align-items: center;
		gap: 10px;
		min-width: 0;
		flex: 1;
	}
	.cmd-row-icon {
		width: 18px;
		display: inline-flex;
		align-items: center;
		justify-content: center;
		flex-shrink: 0;
		color: var(--fg-subtle);
	}
	.cmd-row.active .cmd-row-icon {
		color: var(--fg-muted);
	}
	.cmd-row-text {
		display: flex;
		align-items: baseline;
		gap: 8px;
		min-width: 0;
		flex: 1;
	}
	.cmd-row-title {
		font-size: 13px;
		font-weight: 500;
		color: var(--fg);
		flex-shrink: 0;
		max-width: 65%;
	}
	.cmd-row.active .cmd-row-title {
		color: var(--fg-strong);
	}
	.cmd-row-detail {
		font-size: 12px;
		color: var(--fg-subtle);
		min-width: 0;
	}
	.cmd-hit {
		background: var(--bg-hover-pill);
		color: var(--fg-strong);
		border-radius: 2px;
		padding-inline: 1px;
		font-weight: 600;
	}
	.cmd-row-right {
		display: inline-flex;
		align-items: center;
		gap: 8px;
		flex-shrink: 0;
	}
	.cmd-badge {
		font-size: 11px;
		padding: 1px 6px;
		border-radius: 4px;
		background: var(--bg-subtle);
		color: var(--fg-muted);
	}
	.cmd-enter {
		display: inline-flex;
		color: var(--fg-subtle);
	}
	.cmd-foot {
		padding: 8px 14px;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		font-size: 11.5px;
		color: var(--fg-subtle);
		background: var(--bg-well);
		border-top: 1px solid var(--border-soft);
	}
	.cmd-hints {
		display: flex;
		align-items: center;
		gap: 12px;
	}
	.cmd-hints span {
		display: inline-flex;
		align-items: center;
		gap: 5px;
	}
	.cmd-status {
		font-size: 11px;
		color: var(--fg-subtle);
	}
	@media (max-width: 520px) {
		.cmd-hints {
			display: none;
		}
	}
</style>
