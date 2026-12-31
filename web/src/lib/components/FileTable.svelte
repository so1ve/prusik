<script lang="ts">
	import CommitStrip from '#lib/components/CommitStrip.svelte';
	import LanguageBar from '#lib/components/LanguageBar.svelte';
	import MaterialIcon from '#lib/components/MaterialIcon.svelte';
	import ScrollArea from '#lib/components/ScrollArea.svelte';
	import StateBox from '#lib/components/StateBox.svelte';
	import { getTree } from '#lib/knot/git.ts';
	import { AsyncResource } from '#lib/state/async.svelte.ts';
	import { useRepoContext } from '#lib/state/repo-context.svelte.ts';
	import { encodePathSegments } from '#lib/utils/format.ts';

	interface Props {
		dirPath?: string;
		showLanguages?: boolean;
	}

	let { dirPath = '', showLanguages = false }: Props = $props();

	const repoCtx = useRepoContext();
	let repo = $derived(repoCtx.repo);
	let repoBase = $derived(repoCtx.base);
	let gitRef = $derived(repoCtx.gitRef);
	let languages = $derived(repoCtx.languages);
	let parentDir = $derived(
		dirPath.includes('/') ? dirPath.slice(0, dirPath.lastIndexOf('/')) : ''
	);

	const listingReq = new AsyncResource(
		() => (repo.isEmpty ? null : getTree(repo.id, gitRef, dirPath)),
		'Failed to load files.'
	);
	let listing = $derived(listingReq.data);
	let topCommit = $derived(
		listing?.lastCommit ??
			(dirPath === '' && gitRef === repo.defaultBranch ? repoCtx.headCommit : undefined)
	);
</script>

{#if repo.isEmpty}
	<StateBox message="This repository is empty.">
		{#if repo.cloneUrl}
			<code class="empty-clone mono">git clone {repo.cloneUrl}</code>
		{/if}
	</StateBox>
{:else}
	<div class="file-table">
		<CommitStrip commit={topCommit} loading={listingReq.loading && !topCommit} {repoBase} />

		<ScrollArea class="rows-scroll" x="hidden" y="scroll">
			<div class="rows">
				{#if dirPath}
					<a
						href={parentDir ? `${repoBase}/tree/${encodePathSegments(parentDir)}` : repoBase}
						class="inset-row parent-row mono"
					>
						<span class="icon-subtle"><MaterialIcon kind="dir" name="" open size={16} /></span>
						<span>..</span>
					</a>
				{/if}

				{#if listingReq.loading && !listing}
					<div class="skel-list">
						{#each [0, 1, 2, 3, 4] as i (i)}
							<div class="skel-row">
								<div class="skel" style="height:14px;width:144px;"></div>
								<div class="skel skel-msg" style="height:12px;width:192px;"></div>
								<div class="skel" style="height:12px;width:48px;"></div>
							</div>
						{/each}
					</div>
				{:else if listingReq.error}
					<StateBox
						message={listingReq.error}
						actionLabel="Retry"
						onaction={() => listingReq.retry()}
					/>
				{:else if listing && listing.entries.length === 0}
					<StateBox message="Empty directory." />
				{:else if listing}
					{#each listing.entries as entry (entry.path)}
						{#if entry.type === 'submodule'}
							<div class="file-row" title="Submodule">
								<span class="cell-name">
									<span class="icon-subtle">
										<MaterialIcon kind="submodule" name={entry.name} size={17} />
									</span>
									<span class="mono name-text is-sub truncate">{entry.name}</span>
								</span>
								<span class="cell-msg is-sub truncate">{entry.lastCommitMessage || 'Submodule'}</span>
								<span class="cell-date mono tabular">{entry.lastCommitDate}</span>
							</div>
						{:else}
							<a
								href={entry.type === 'dir'
									? `${repoBase}/tree/${encodePathSegments(entry.path)}`
									: `${repoBase}/blob/${encodePathSegments(entry.path)}`}
								class="inset-row file-row"
							>
								<span class="cell-name">
									<span class={entry.type === 'dir' ? 'icon-dir' : 'icon-subtle'}>
										<MaterialIcon kind={entry.type} name={entry.name} size={17} />
									</span>
									<span class="mono name-text truncate {entry.type === 'dir' ? 'is-dir' : ''}">
										{entry.name}
									</span>
								</span>
								<span class="cell-msg truncate">{entry.lastCommitMessage}</span>
								<span class="cell-date mono tabular">{entry.lastCommitDate || entry.size || ''}</span>
							</a>
						{/if}
					{/each}
				{/if}
			</div>
		</ScrollArea>

		{#if showLanguages && languages.length > 0}
			<LanguageBar {languages} variant="strip" />
		{/if}
	</div>
{/if}

<style>
	.file-table {
		flex: 1;
		min-width: 0;
		min-height: 0;
		display: flex;
		flex-direction: column;
	}
	.file-table :global(.rows-scroll) {
		flex: 1;
		min-width: 0;
		min-height: 0;
	}
	.empty-clone {
		font-size: 12px;
		padding: 4px 8px;
		border-radius: 4px;
		display: inline-block;
		background: var(--bg-well);
		border: 1px solid var(--border);
		color: var(--fg-subtle);
	}
	.rows {
		padding: 6px;
	}
	.parent-row {
		width: 100%;
		padding: 6px 10px;
		display: flex;
		align-items: center;
		gap: 8px;
		font-size: 12px;
		color: var(--fg-muted);
	}
	.skel-list {
		padding: 6px;
		display: flex;
		flex-direction: column;
		gap: 4px;
	}
	.skel-row {
		height: 32px;
		padding-inline: 6px;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 16px;
	}
	.skel-msg {
		display: none;
	}
	.file-row {
		width: 100%;
		padding: 8px 12px;
		display: grid;
		grid-template-columns: minmax(0, 1fr) auto;
		align-items: center;
		gap: 12px;
		text-align: left;
	}
	.cell-name {
		display: flex;
		align-items: center;
		gap: 10px;
		min-width: 0;
	}
	.icon-dir {
		display: inline-flex;
		flex-shrink: 0;
		color: var(--fg-muted);
	}
	.icon-subtle {
		display: inline-flex;
		flex-shrink: 0;
		color: var(--fg-subtle);
	}
	.name-text {
		font-size: 13px;
		color: var(--fg);
	}
	.name-text.is-dir {
		font-weight: 500;
	}
	.name-text.is-sub {
		color: var(--fg-muted);
	}
	.cell-msg {
		display: none;
		font-size: 12.5px;
		color: var(--fg-muted);
		min-width: 0;
	}
	.cell-msg.is-sub {
		color: var(--fg-subtle);
	}
	.cell-date {
		text-align: right;
		font-size: 12px;
		color: var(--fg-subtle);
		white-space: nowrap;
	}
	@media (min-width: 640px) {
		.skel-msg {
			display: inline;
		}
		.file-row {
			grid-template-columns: minmax(170px, 240px) minmax(0, 1fr) auto;
			gap: 16px;
		}
		.cell-msg {
			display: block;
		}
		.cell-date {
			min-width: 56px;
		}
	}
</style>
