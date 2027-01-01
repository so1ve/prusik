<script lang="ts">
	import { Popover } from 'bits-ui';
	import { Check, ChevronDown, GitBranch } from '@lucide/svelte';
	import { useRepoContext } from '#lib/state/repo-context.svelte.ts';
	import { uiState } from '#lib/state/ui.svelte.ts';
	import ScrollArea from './ScrollArea.svelte';
	import Segmented from './Segmented.svelte';

	interface Props {
		onchange?: (ref: string) => void;
		open?: boolean;
		initialTab?: 'branches' | 'tags';
	}

	let {
		onchange,
		open = $bindable(false),
		initialTab = $bindable<'branches' | 'tags'>('branches')
	}: Props = $props();

	const ctx = useRepoContext();
	let search = $state('');
	let switched = $state(false);

	let displayValue = $derived(
		/^[0-9a-f]{40,64}$/i.test(ctx.gitRef) ? ctx.gitRef.slice(0, 7) : ctx.gitRef
	);

	let items = $derived.by(() => {
		const list = initialTab === 'branches' ? ctx.branches : ctx.tags;
		const q = search.trim().toLowerCase();

		return q ? list.filter((i) => i.name.toLowerCase().includes(q)) : list;
	});

	function handleOpenChange(nextOpen: boolean) {
		if (nextOpen) {
			search = '';
			switched = false;
		}
	}

	function switchTab(next: 'branches' | 'tags') {
		if (next === initialTab) return;

		switched = true;
		initialTab = next;
	}

	function pick(name: string) {
		if (onchange) onchange(name);
		else uiState.setRef(ctx.repo.id, name);
		open = false;
	}
</script>

<Popover.Root bind:open onOpenChange={handleOpenChange}>
	<Popover.Trigger class="ctrl ctrl-md ref-trigger">
		<span class="tree-icon">
			<GitBranch size={13.5} strokeWidth={1.8} />
		</span>
		<span class="mono truncate">{displayValue}</span>
		<span class="chev">
			<ChevronDown size={13} strokeWidth={1.9} />
		</span>
	</Popover.Trigger>

	<Popover.Portal>
		<Popover.Content side="bottom" align="start" sideOffset={6} class="bits-pop ref-pop">
			<div class="ref-head">
				<input
					type="search"
					bind:value={search}
					placeholder="Find branch or tag"
					aria-label="Find branch or tag"
					class="search-input filter-input ref-search"
				/>
				<Segmented
					options={[
						{ value: 'branches', label: 'Branches', count: ctx.branches.length },
						{ value: 'tags', label: 'Tags', count: ctx.tags.length }
					]}
					value={initialTab}
					onchange={switchTab}
					compact
					fullWidth
				/>
			</div>
			{#key initialTab}
				<ScrollArea class="ref-scroll {switched ? 'view-fade' : ''}" x="hidden" y="scroll" contain>
					<ul class="ref-list">
						{#if items.length === 0}
							<li class="ref-empty">
								{search.trim()
									? 'No matches.'
									: initialTab === 'branches'
										? 'No branches.'
										: 'No tags.'}
							</li>
						{:else}
							{#each items as item (item.name)}
								<li>
									<button type="button" onclick={() => pick(item.name)} class="inset-row ref-row">
										<span class="ref-row-left">
											<span class="ref-check">
												{#if item.name === ctx.gitRef}
													<Check size={12} strokeWidth={2} />
												{/if}
											</span>
											<span class="mono truncate {item.name === ctx.gitRef ? 'is-selected' : ''}">
												{item.name}
											</span>
										</span>
										{#if item.isDefault}
											<span class="default-tag">default</span>
										{:else}
											<span class="mono ref-sha">{item.sha}</span>
										{/if}
									</button>
								</li>
							{/each}
						{/if}
					</ul>
				</ScrollArea>
			{/key}
		</Popover.Content>
	</Popover.Portal>
</Popover.Root>

<style>
	:global(.ref-trigger) {
		padding-inline: 10px;
		font-weight: 500;
		max-width: 200px;
	}

	:global(.ref-pop) {
		width: 288px;
		overflow: hidden;
	}

	.ref-head {
		padding: 10px;
		display: flex;
		flex-direction: column;
		gap: 8px;
		border-bottom: 1px solid var(--border);
	}

	.ref-search {
		padding-inline: 10px;
	}

	:global(.ref-scroll) {
		max-height: 208px;
	}

	.ref-list {
		padding: 4px;
	}

	.ref-empty {
		padding: 12px;
		text-align: center;
		font-size: 12px;
		color: var(--fg-subtle);
	}

	.ref-row {
		width: 100%;
		padding: 6px 8px;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 8px;
		font-size: 12px;
		text-align: left;
		cursor: pointer;
	}

	.ref-row-left {
		display: flex;
		align-items: center;
		gap: 6px;
		min-width: 0;
	}

	.ref-check {
		width: 12px;
		display: inline-flex;
		justify-content: center;
		flex-shrink: 0;
	}

	.is-selected {
		font-weight: 500;
	}

	.default-tag {
		font-size: 10px;
		padding: 1px 6px;
		border-radius: 4px;
		flex-shrink: 0;
		background: var(--bg-inset);
		color: var(--fg-muted);
	}

	.ref-sha {
		font-size: 11px;
		flex-shrink: 0;
		color: var(--fg-subtle);
	}
</style>
