<script lang="ts">
	import { Download, WrapText } from '@lucide/svelte';
	import { getFileLastCommit } from '#lib/knot/git.ts';
	import type { BlobContent } from '#lib/knot/types.ts';
	import { AsyncResource } from '#lib/state/async.svelte.ts';
	import { highlighterState, plainLines } from '#lib/utils/highlight.ts';
	import { isMarkdownPath } from '#lib/utils/markdown.ts';
	import CommitStrip from './CommitStrip.svelte';
	import CopyButton from './CopyButton.svelte';
	import MarkdownView from './MarkdownView.svelte';
	import ScrollArea from './ScrollArea.svelte';
	import Segmented from './Segmented.svelte';
	import StateBox from './StateBox.svelte';

	interface Props {
		blob: BlobContent;
		repoId?: string;
		gitRef?: string;
		repoBaseHref?: string;
	}

	let { blob, repoId, gitRef, repoBaseHref }: Props = $props();

	let mdView = $state<'preview' | 'code'>('preview');
	let switched = $state(false);
	let wrap = $state(false);
	let selectedLine = $state<number | null>(null);

	$effect(() => {
		void blob.path;
		mdView = 'preview';
		switched = false;
		selectedLine = null;
	});

	const commitReq = new AsyncResource(
		() =>
			repoId && gitRef && blob.path
				? getFileLastCommit(repoId, gitRef, blob.path).catch(() => undefined)
				: null,
		''
	);

	let isMarkdown = $derived(blob.kind === 'text' && isMarkdownPath(blob.path));

	$effect(() => {
		if (blob.kind === 'text' && (!isMarkdown || mdView === 'code') && !highlighterState.current) {
			void highlighterState.load();
		}
	});

	let lines = $derived.by(() => {
		if (blob.kind !== 'text') return [];
		const hl = highlighterState.current;
		return hl ? hl.highlightLinesForPath(blob.content, blob.path) : plainLines(blob.content);
	});

	let currentDir = $derived(
		blob.path.includes('/') ? blob.path.slice(0, blob.path.lastIndexOf('/')) : ''
	);

	function setMdView(next: 'preview' | 'code') {
		if (next === mdView) return;
		switched = true;
		mdView = next;
	}

	function toggleLine(num: number) {
		selectedLine = selectedLine === num ? null : num;
	}
</script>

<div class="code-view">
	{#if repoBaseHref}
		<CommitStrip
			commit={commitReq.data}
			loading={commitReq.loading}
			repoBase={repoBaseHref}
			surface="sheet"
		/>
	{/if}
	<div class="meta-bar">
		<div class="meta-left">
			{#if isMarkdown}
				<Segmented
					options={[
						{ value: 'preview', label: 'Preview' },
						{ value: 'code', label: 'Code' }
					]}
					value={mdView}
					onchange={setMdView}
					compact
				/>
			{/if}
			<div class="file-stats mono tabular">
				{#if blob.kind === 'text'}
					<span>{lines.length} lines</span>
				{/if}
				<span>{blob.size}</span>
			</div>
		</div>

		<div class="meta-actions">
			{#if blob.kind === 'text' && (!isMarkdown || mdView === 'code')}
				<button
					type="button"
					onclick={() => (wrap = !wrap)}
					title="Toggle line wrap"
					class="ctrl-ghost ctrl-sm wrap-btn {wrap ? 'active' : ''}"
				>
					<WrapText size={13} strokeWidth={1.75} />
					<span>Wrap</span>
				</button>
			{/if}
			{#if blob.kind === 'text'}
				<CopyButton text={blob.content} size="xs" />
			{/if}
			<a href={blob.rawUrl} target="_blank" rel="noopener noreferrer" class="ctrl ctrl-sm">
				<Download size={12.5} strokeWidth={1.75} />
				<span>Raw</span>
			</a>
		</div>
	</div>

	{#if blob.kind === 'image'}
		<ScrollArea class="code-scroll-area" x="scroll" y="scroll">
			<div class="image-stage">
				<img src={blob.imageUrl} alt={blob.path} class="preview-img" />
			</div>
		</ScrollArea>
	{:else if blob.kind === 'binary'}
		<StateBox message="Binary or large file ({blob.size}) cannot be displayed inline.">
			<a href={blob.rawUrl} download class="ctrl ctrl-md">
				<Download size={13} strokeWidth={1.75} />
				<span>Download raw file</span>
			</a>
		</StateBox>
	{:else}
		{#key isMarkdown ? mdView : 'code'}
			<div class="code-body-wrap {switched ? 'view-fade' : ''}">
				{#if isMarkdown && mdView === 'preview'}
					<ScrollArea class="code-scroll-area" x="hidden" y="scroll">
						<div class="md-wrap">
							<MarkdownView
								source={blob.content}
								context={{ repoId, gitRef, repoBaseHref, currentDir }}
							/>
						</div>
					</ScrollArea>
				{:else}
					<ScrollArea class="code-scroll-area mono" x={wrap ? 'hidden' : 'scroll'} y="scroll">
						<div class="code-scroll">
							<table class="code-table">
								<tbody>
									{#each lines as html, idx (idx)}
										<tr class="code-line {selectedLine === idx + 1 ? 'is-selected' : ''}">
											<td class="gutter tabular">
												<button
													type="button"
													onclick={() => toggleLine(idx + 1)}
													class="gutter-btn"
													aria-pressed={selectedLine === idx + 1}
												>
													{idx + 1}
												</button>
											</td>
											<td class="code-cell {wrap ? 'is-wrap' : ''}">
												{@html html}
											</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					</ScrollArea>
				{/if}
			</div>
		{/key}
	{/if}
</div>

<style>
	.code-view {
		flex: 1;
		min-width: 0;
		min-height: 0;
		display: flex;
		flex-direction: column;
	}
	.meta-bar {
		flex-shrink: 0;
		padding: 8px 14px;
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 8px;
		font-size: 12px;
		background: var(--bg-well);
		border-bottom: 1px solid var(--border-soft);
	}
	.code-body-wrap {
		flex: 1;
		min-width: 0;
		min-height: 0;
		display: flex;
		flex-direction: column;
	}
	.code-view :global(.code-scroll-area) {
		flex: 1;
		min-width: 0;
		min-height: 0;
	}
	.meta-left {
		display: flex;
		align-items: center;
		gap: 10px;
		min-width: 0;
	}
	.file-stats {
		display: inline-flex;
		align-items: center;
		gap: 12px;
		font-size: 12px;
		color: var(--fg-subtle);
	}
	.meta-actions {
		display: flex;
		align-items: center;
		gap: 6px;
	}
	.wrap-btn.active {
		background: var(--bg-active);
		color: var(--fg);
	}
	.image-stage {
		padding: 24px;
		display: flex;
		align-items: center;
		justify-content: center;
		background: var(--bg-well);
	}
	.preview-img {
		max-width: 100%;
		max-height: 70vh;
		border-radius: 6px;
		border: 1px solid var(--border);
	}
	.md-wrap {
		padding: 24px 20px;
		max-width: 820px;
		margin: 0 auto;
	}
	@media (min-width: 640px) {
		.md-wrap {
			padding: 28px 32px;
		}
	}
	.code-scroll {
		padding: 12px 0;
		font-size: 13px;
		line-height: 21px;
	}
	.code-table {
		width: 100%;
		border-collapse: separate;
		border-spacing: 0;
	}
	.code-line {
		transition: background-color 80ms ease;
	}
	.code-line:hover {
		background: var(--bg-hover-soft);
	}
	.code-line:hover .gutter {
		background: var(--code-gutter-hover);
	}
	.code-line.is-selected {
		background: var(--line-hl-bg);
	}
	.code-line.is-selected .gutter {
		background: var(--code-gutter-selected);
		box-shadow: inset 2px 0 0 var(--line-hl-bar);
		color: var(--fg);
	}
	.gutter {
		position: sticky;
		left: 0;
		z-index: 1;
		width: 48px;
		min-width: 48px;
		padding: 0;
		vertical-align: top;
		user-select: none;
		background: var(--bg-sheet);
		color: var(--fg-subtle);
		border-right: 1px solid var(--border-soft);
		transition:
			background-color 80ms ease,
			box-shadow 110ms ease,
			color 110ms ease;
	}
	.gutter-btn {
		display: block;
		width: 100%;
		padding: 0 14px 0 10px;
		text-align: right;
		cursor: pointer;
	}
	.code-cell {
		padding: 0 16px 0 14px;
		white-space: pre;
	}
	.code-cell.is-wrap {
		white-space: pre-wrap;
		word-break: break-all;
	}
</style>
