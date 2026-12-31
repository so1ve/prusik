<script lang="ts">
	import { Popover } from 'bits-ui';
	import { ChevronDown, Download } from '@lucide/svelte';
	import type { ArchiveLink } from '#lib/knot/types.ts';
	import CopyButton from './CopyButton.svelte';
	import Segmented from './Segmented.svelte';

	type CloneMode = 'https' | 'did';

	const CLONE_MODES: { value: CloneMode; label: string }[] = [
		{ value: 'https', label: 'HTTPS' },
		{ value: 'did', label: 'DID' }
	];

	interface Props {
		cloneUrl: string;
		didCloneUrl?: string;
		archiveLinks?: ArchiveLink[];
	}

	let { cloneUrl, didCloneUrl, archiveLinks = [] }: Props = $props();
	let open = $state(false);
	let mode = $state<CloneMode>('https');
	let copied = $state(false);
	let contentEl = $state<HTMLElement | null>(null);
	let timer: ReturnType<typeof setTimeout> | undefined;

	let activeUrl = $derived(mode === 'did' && didCloneUrl ? didCloneUrl : cloneUrl);

	$effect(() => () => clearTimeout(timer));

	function clearCopied() {
		copied = false;
		clearTimeout(timer);
	}

	function handleOpenChange(nextOpen: boolean) {
		if (!nextOpen) clearCopied();
	}

	function switchMode(next: CloneMode) {
		if (next === mode) return;
		mode = next;
		clearCopied();
	}

	function handleCopied() {
		copied = true;
		clearTimeout(timer);
		timer = setTimeout(() => {
			copied = false;
		}, 1400);
	}

	function handleOpenAutoFocus(e: Event) {
		e.preventDefault();
		contentEl?.focus({ preventScroll: true });
	}
</script>

<Popover.Root bind:open onOpenChange={handleOpenChange}>
	<Popover.Trigger class="ctrl-primary ctrl-md clone-trigger">
		<span>Clone</span>
		<span class="chev">
			<ChevronDown size={13} strokeWidth={2} />
		</span>
	</Popover.Trigger>

	<Popover.Portal>
		<Popover.Content
			bind:ref={contentEl}
			side="bottom"
			align="end"
			sideOffset={6}
			onOpenAutoFocus={handleOpenAutoFocus}
			class="bits-pop clone-pop"
		>
			<div class="clone-head">
				<div class="clone-meta">
					{#if didCloneUrl}
						<Segmented options={CLONE_MODES} value={mode} onchange={switchMode} compact equal />
					{:else}
						<span class="clone-label">HTTPS</span>
					{/if}
					<span class="clone-copied {copied ? 'is-visible' : ''}" aria-hidden={!copied}>
						Copied
					</span>
				</div>
				<div class="url-well">
					<input
						readonly
						value={activeUrl}
						onclick={(e) => e.currentTarget.select()}
						aria-label={mode === 'did' ? 'DID clone URL' : 'HTTPS clone URL'}
						class="url-input mono"
					/>
					<CopyButton
						text={activeUrl}
						label="Copy clone URL"
						copiedLabel="Copied clone URL"
						variant="ghost"
						size="xs"
						iconOnly
						oncopy={handleCopied}
						class="inline-copy"
					/>
				</div>
			</div>

			{#if archiveLinks.length > 0}
				<div class="archive-list">
					{#each archiveLinks as link (link.format)}
						<a
							href={link.url}
							download
							onclick={() => (open = false)}
							class="inset-row archive-row"
						>
							<span class="archive-icon">
								<Download size={13.5} strokeWidth={1.75} />
							</span>
							<span>
								Download <span class="mono archive-ext">.{link.format}</span>
							</span>
						</a>
					{/each}
				</div>
			{/if}
		</Popover.Content>
	</Popover.Portal>
</Popover.Root>

<style>
	:global(.clone-trigger) {
		font-size: 12.5px;
		font-weight: 550;
		letter-spacing: -0.01em;
	}
	:global(.clone-trigger .chev) {
		color: inherit;
	}
	:global(.clone-pop) {
		width: 440px;
		max-width: calc(100vw - 32px);
		overflow: hidden;
	}
	.clone-head {
		padding: 10px 10px 11px;
	}
	.clone-meta {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 8px;
		margin-bottom: 8px;
	}
	.clone-label {
		padding-inline: 2px;
		font-size: 11.5px;
		font-weight: 500;
		line-height: 1.2;
		color: var(--fg-muted);
	}
	.clone-copied {
		padding-right: 2px;
		font-size: 11px;
		font-weight: 500;
		line-height: 1.2;
		color: var(--ok);
		opacity: 0;
		transition: opacity 120ms ease;
	}
	.clone-copied.is-visible {
		opacity: 1;
	}
	.url-well {
		display: flex;
		align-items: center;
		gap: 4px;
		height: 34px;
		padding: 0 4px 0 10px;
		border-radius: 7px;
		background: var(--bg-well);
		border: 1px solid var(--border);
		box-shadow: var(--shadow-well);
		transition:
			border-color 120ms ease,
			background-color 120ms ease;
	}
	.url-well:hover {
		border-color: var(--border-ctrl-hover);
	}
	.url-well:focus-within {
		border-color: var(--border-strong);
		background: var(--bg-sheet);
	}
	.url-input {
		flex: 1;
		min-width: 0;
		height: 100%;
		font-size: 11.5px;
		color: var(--fg);
		background: transparent;
		border: 0;
		outline: none;
	}
	.url-input:focus-visible {
		outline: none;
	}
	.url-well :global(.inline-copy) {
		width: 26px;
		height: 26px;
		border-radius: 5px;
	}
	.archive-list {
		padding: 4px;
		border-top: 1px solid var(--border);
	}
	.archive-row {
		width: 100%;
		height: 32px;
		padding-inline: 8px;
		display: flex;
		align-items: center;
		gap: 8px;
		font-size: 12.5px;
		color: var(--fg);
		transition:
			background-color 110ms ease,
			color 110ms ease;
	}
	.archive-icon {
		display: inline-flex;
		flex-shrink: 0;
		color: var(--fg-subtle);
		transition: color 110ms ease;
	}
	.archive-row:hover .archive-icon {
		color: var(--fg);
	}
	.archive-ext {
		font-size: 12px;
		color: var(--fg-muted);
		transition: color 110ms ease;
	}
	.archive-row:hover .archive-ext {
		color: var(--fg);
	}
</style>
