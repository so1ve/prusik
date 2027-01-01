<script lang="ts">
	import { ArrowUpRight } from '@lucide/svelte';
	import { getRepoHeadCommit, getRepoLanguages } from '#lib/knot/git.ts';
	import type { Repo } from '#lib/knot/types.ts';
	import { AsyncResource } from '#lib/state/async.svelte.ts';
	import { ownerHref, repoHref } from '#lib/utils/format.ts';

	interface Props {
		repo: Repo;
		showOwner?: boolean;
		standalone?: boolean;
	}

	let { repo, showOwner = true, standalone = false }: Props = $props();

	let ownerUrl = $derived(ownerHref(repo.owner));
	let repoUrl = $derived(repoHref(repo.owner, repo.name));
	let headRef = $derived(repo.headOid ?? repo.defaultBranch);

	const headCommitReq = new AsyncResource(() =>
		repo.isEmpty ? null : getRepoHeadCommit(repo.id, headRef).catch(() => undefined)
	);
	const langsReq = new AsyncResource(() =>
		repo.isEmpty ? null : getRepoLanguages(repo.id, headRef).catch(() => [])
	);

	let headCommit = $derived(headCommitReq.data);
	let topLang = $derived(langsReq.data?.[0]);
	let commitSha = $derived(headCommit?.sha ?? repo.headOid?.slice(0, 7));
	let commitFullSha = $derived(headCommit?.fullSha ?? repo.headOid);
	let updatedLabel = $derived(headCommit?.date || (repo.isEmpty ? repo.updatedAt : ''));
</script>

<div class="typo-row repo-row {standalone ? 'is-card' : ''}">
	<div class="repo-main">
		<div class="repo-heading">
			{#if showOwner}
				<a href={ownerUrl} class="owner-link hover-underline truncate row-above">
					{repo.owner}
				</a>
				<span class="slash">/</span>
			{/if}
			<a href={repoUrl} class="row-title repo-name truncate stretched-link">
				{repo.name}
			</a>
		</div>

		{#if repo.description}
			<p class="repo-desc">{repo.description}</p>
		{/if}

		<div class="meta-row repo-meta">
			{#if topLang}
				<span class="lang-item">
					<span class="lang-dot" style="background:{topLang.color};"></span>
					<span>{topLang.name}</span>
				</span>
			{/if}
			{#if repo.isEmpty}
				<span>Empty repository</span>
			{:else if commitFullSha && commitSha}
				<a
					href="{repoUrl}/commits/{commitFullSha}"
					class="mono sha-link hover-underline row-above"
				>
					{commitSha}
				</a>
				{#if headCommit}
					<span class="commit-msg truncate">{headCommit.message}</span>
				{:else if headCommitReq.loading}
					<span class="skel commit-skel" aria-hidden="true"></span>
				{/if}
			{/if}
		</div>
	</div>

	<div class="repo-right">
		{#if updatedLabel}
			<span class="updated mono tabular">{updatedLabel}</span>
		{/if}
		<span class="open-cue" aria-hidden="true">
			<ArrowUpRight size={14} strokeWidth={1.75} />
		</span>
	</div>
</div>

<style>
	.repo-row {
		padding: 16px;
		display: flex;
		align-items: flex-start;
		justify-content: space-between;
		gap: 16px;
		cursor: pointer;
	}

	.repo-row.is-card {
		border-radius: 8px;
		background: var(--bg-well);
		border: 1px solid var(--border);
		transition:
			background-color 140ms ease,
			border-color 140ms ease;
	}

	.repo-row.is-card:hover {
		background: var(--bg-sheet);
		border-color: var(--border-strong);
	}

	.repo-row.is-card:active {
		background: var(--bg-subtle);
	}

	.repo-row.is-card:has(:focus-visible) {
		border-color: var(--border-strong);
	}

	@media (min-width: 640px) {
		.repo-row {
			padding-inline: 20px;
		}
	}

	.repo-main {
		min-width: 0;
		flex: 1;
	}

	.repo-heading {
		display: inline-flex;
		align-items: baseline;
		gap: 6px;
		max-width: 100%;
		font-size: 14.5px;
	}

	.owner-link {
		color: var(--fg-muted);
	}

	.slash {
		color: var(--fg-faint);
	}

	.repo-name {
		font-weight: 500;
	}

	.repo-desc {
		font-size: 13px;
		margin-top: 4px;
		line-height: 1.6;
		max-width: 672px;
		color: var(--fg-muted);
	}

	.repo-meta {
		gap: 4px 16px;
		margin-top: 10px;
	}

	.lang-item {
		display: inline-flex;
		align-items: center;
		gap: 6px;
	}

	.sha-link {
		color: var(--fg-subtle);
	}

	.commit-msg {
		display: none;
		max-width: 448px;
	}

	.commit-skel {
		display: none;
		height: 11px;
		width: 180px;
	}

	@media (min-width: 640px) {
		.commit-msg {
			display: inline;
		}

		.commit-skel {
			display: inline-block;
		}
	}

	.repo-right {
		display: inline-flex;
		align-items: center;
		gap: 8px;
		flex-shrink: 0;
		padding-top: 2px;
	}

	.updated {
		font-size: 12px;
		color: var(--fg-subtle);
		transition: color 130ms ease;
	}

	.open-cue {
		display: inline-flex;
		color: var(--fg-subtle);
		opacity: 0;
		transform: translate(-2px, 2px);
		transition:
			opacity 140ms ease,
			transform 140ms var(--ease-out),
			color 140ms ease;
	}

	.repo-row:hover .updated {
		color: var(--fg-muted);
	}

	.repo-row:hover .open-cue {
		opacity: 1;
		transform: translate(0, 0);
		color: var(--fg-muted);
	}
</style>
