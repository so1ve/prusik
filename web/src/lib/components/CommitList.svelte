<script lang="ts">
	import { Ellipsis, Folder, GitCommitHorizontal } from '@lucide/svelte';
	import AuthorChip from '#lib/components/AuthorChip.svelte';
	import CopyButton from '#lib/components/CopyButton.svelte';
	import SignatureBadge from '#lib/components/SignatureBadge.svelte';
	import type { CommitSummary } from '#lib/knot/types.ts';

	interface Props {
		commits: CommitSummary[];
		repoBase: string;
		onbrowse: (fullSha: string) => void;
	}

	let { commits, repoBase, onbrowse }: Props = $props();

	let expandedBodies = $state<Record<string, boolean>>({});

	let groups = $derived.by(() => {
		const byLabel = new Map<string, CommitSummary[]>();
		for (const commit of commits) {
			const list = byLabel.get(commit.group);
			if (list) list.push(commit);
			else byLabel.set(commit.group, [commit]);
		}
		return [...byLabel.entries()].map(([label, items]) => ({ label, items }));
	});

	function toggleBody(sha: string) {
		expandedBodies[sha] = !expandedBodies[sha];
	}
</script>

<div class="timeline">
	{#each groups as group (group.label)}
		<section class="day-group">
			<header class="day-head">
				<span class="day-marker" aria-hidden="true">
					<GitCommitHorizontal size={14} strokeWidth={1.75} />
				</span>
				<span class="day-label">{group.label}</span>
				<span class="day-count mono tabular">{group.items.length}</span>
			</header>

			<div class="day-card list-divided">
				{#each group.items as commit (commit.fullSha)}
					<div class="typo-row commit-row">
						<div class="commit-main">
							<div class="commit-subject-row">
								<a
									href="{repoBase}/commits/{commit.fullSha}"
									class="row-title commit-subject stretched-link"
								>
									{commit.message}
								</a>
								{#if commit.body}
									<button
										type="button"
										onclick={() => toggleBody(commit.fullSha)}
										aria-expanded={!!expandedBodies[commit.fullSha]}
										aria-label="Toggle commit description"
										title="Toggle commit description"
										class="body-toggle row-above {expandedBodies[commit.fullSha] ? 'is-open' : ''}"
									>
										<Ellipsis size={13} strokeWidth={1.9} />
									</button>
								{/if}
							</div>

							{#if commit.body && expandedBodies[commit.fullSha]}
								<pre class="commit-body mono row-above">{commit.body}</pre>
							{/if}

							<div class="meta-row commit-meta">
								<AuthorChip
									author={commit.author}
									authorKey={commit.authorKey}
									handle={commit.authorHandle}
									avatar={commit.authorAvatar}
									size={18}
									class="commit-author row-above"
								/>
								{#if commit.date}
									<span class="commit-time">{commit.date}</span>
								{/if}
							</div>
						</div>

						<div class="commit-actions row-above">
							<SignatureBadge signature={commit.signature} />
							<div class="sha-group">
								<a
									href="{repoBase}/commits/{commit.fullSha}"
									class="ctrl ctrl-sm mono sha-btn"
									title="View commit {commit.fullSha}"
								>
									{commit.sha}
								</a>
								<CopyButton
									text={commit.fullSha}
									label="Copy full SHA"
									size="xs"
									iconOnly
									class="sha-copy"
								/>
							</div>
							<button
								type="button"
								onclick={() => onbrowse(commit.fullSha)}
								title="Browse files at {commit.sha}"
								aria-label="Browse files at {commit.sha}"
								class="ctrl ctrl-icon-sm tree-btn"
							>
								<Folder size={13.5} strokeWidth={1.75} />
							</button>
						</div>
					</div>
				{/each}
			</div>
		</section>
	{/each}
</div>

<style>
	.timeline {
		padding: 16px 14px 20px;
		display: flex;
		flex-direction: column;
		gap: 18px;
	}
	@media (min-width: 640px) {
		.timeline {
			padding: 18px 20px 22px;
		}
	}
	.day-group {
		position: relative;
		padding-left: 26px;
	}
	.day-group::before {
		content: '';
		position: absolute;
		left: 8px;
		top: 22px;
		bottom: -18px;
		width: 1px;
		background: var(--border-soft);
	}
	.day-group:last-child::before {
		bottom: 12px;
	}
	.day-head {
		display: flex;
		align-items: center;
		gap: 8px;
		margin-bottom: 10px;
		font-size: 12.5px;
		color: var(--fg-muted);
	}
	.day-marker {
		position: absolute;
		left: 0;
		width: 17px;
		height: 17px;
		display: inline-flex;
		align-items: center;
		justify-content: center;
		background: var(--bg-sheet);
		color: var(--fg-subtle);
	}
	.day-label {
		font-weight: 500;
		color: var(--fg);
	}
	.day-count {
		font-size: 11px;
		padding: 1px 6px;
		border-radius: 999px;
		background: var(--bg-subtle);
		color: var(--fg-subtle);
	}
	.day-card {
		border-radius: 8px;
		border: 1px solid var(--border);
		background: var(--bg-well);
		overflow: hidden;
	}
	.commit-row {
		padding: 11px 14px;
		display: flex;
		flex-direction: column;
		gap: 10px;
		cursor: pointer;
	}
	@media (min-width: 640px) {
		.commit-row {
			flex-direction: row;
			align-items: center;
			justify-content: space-between;
			gap: 16px;
			padding: 11px 16px;
		}
	}
	.commit-main {
		min-width: 0;
		flex: 1;
	}
	.commit-subject-row {
		display: flex;
		align-items: center;
		gap: 8px;
		min-width: 0;
	}
	.commit-subject {
		font-size: 13.5px;
		font-weight: 500;
		line-height: 1.45;
		color: var(--fg);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.body-toggle {
		flex-shrink: 0;
		height: 18px;
		padding-inline: 5px;
		border-radius: 4px;
		display: inline-flex;
		align-items: center;
		justify-content: center;
		background: var(--bg-inset);
		color: var(--fg-muted);
		cursor: pointer;
		transition:
			background-color 110ms ease,
			color 110ms ease;
	}
	.body-toggle:hover,
	.body-toggle.is-open {
		background: var(--bg-active);
		color: var(--fg);
	}
	.commit-body {
		margin-top: 8px;
		padding: 8px 10px;
		border-radius: 6px;
		font-size: 12px;
		line-height: 1.55;
		white-space: pre-wrap;
		word-break: break-word;
		color: var(--fg-muted);
		background: var(--bg-sheet);
		border: 1px solid var(--border-soft);
	}
	.commit-meta {
		margin-top: 6px;
	}
	.commit-meta :global(.commit-author) {
		color: var(--fg-muted);
		font-weight: 500;
	}
	.commit-time {
		color: var(--fg-subtle);
	}
	.commit-actions {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		flex-shrink: 0;
		align-self: flex-start;
	}
	@media (min-width: 640px) {
		.commit-actions {
			align-self: center;
		}
	}
	.sha-group {
		display: inline-flex;
		align-items: center;
	}
	.sha-btn {
		padding-inline: 9px;
		font-size: 11.5px;
		color: var(--fg-muted);
		border-top-right-radius: 0;
		border-bottom-right-radius: 0;
		border-right-width: 0;
	}
	.sha-btn:hover {
		color: var(--fg);
	}
	.sha-group :global(.sha-copy) {
		border-top-left-radius: 0;
		border-bottom-left-radius: 0;
	}
	.tree-btn {
		color: var(--fg-muted);
	}
	.tree-btn:hover {
		color: var(--fg);
	}
</style>
