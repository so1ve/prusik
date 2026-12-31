<script lang="ts">
	import { beforeNavigate } from '$app/navigation';
	import { page } from '$app/state';
	import type { Snippet } from 'svelte';
	import { ExternalLink } from '@lucide/svelte';
	import AuthorAvatar from '#lib/components/AuthorAvatar.svelte';
	import ClonePopover from '#lib/components/ClonePopover.svelte';
	import FolderTabs, { type FolderTabItem } from '#lib/components/FolderTabs.svelte';
	import StateBox from '#lib/components/StateBox.svelte';
	import {
		getArchiveLinks,
		getOwner,
		getRepoHeadCommit,
		getRepoLanguages,
		getRepoRefs,
		resolveRepo
	} from '#lib/knot/git.ts';
	import { listIssues, listPulls } from '#lib/knot/social.ts';
	import { AsyncResource } from '#lib/state/async.svelte.ts';
	import { instanceState } from '#lib/state/instance.svelte.ts';
	import { setRepoContext } from '#lib/state/repo-context.svelte.ts';
	import { uiState } from '#lib/state/ui.svelte.ts';
	import { ownerHref, repoHref } from '#lib/utils/format.ts';

	interface Props {
		children: Snippet;
	}

	let { children }: Props = $props();

	let host = $derived(instanceState.info.host);
	let ownerParam = $derived(page.params.owner ?? '');
	let repoParam = $derived(page.params.repo ?? '');

	const repoReq = new AsyncResource(
		() => (ownerParam && repoParam ? resolveRepo(ownerParam, repoParam) : null),
		'Failed to load repository.'
	);
	let repo = $derived(repoReq.data);

	const refsReq = new AsyncResource(
		() => (repo && !repo.isEmpty ? getRepoRefs(repo.id).catch(() => undefined) : null),
		''
	);

	const headCommitReq = new AsyncResource(
		() =>
			repo && !repo.isEmpty
				? getRepoHeadCommit(repo.id, repo.headOid ?? repo.defaultBranch).catch(() => undefined)
				: null,
		''
	);

	const langsReq = new AsyncResource(
		() =>
			repo && !repo.isEmpty
				? getRepoLanguages(repo.id, repo.headOid ?? repo.defaultBranch).catch(() => [])
				: null,
		''
	);

	const ownerReq = new AsyncResource(
		() => (repo ? getOwner(repo.ownerDid).catch(() => undefined) : null),
		''
	);

	const socialReq = new AsyncResource(
		() =>
			repo
				? Promise.all([
						listIssues(repo.id, repo.defaultBranch).catch(() => []),
						listPulls(repo.id, repo.defaultBranch).catch(() => [])
					])
				: null,
		''
	);

	let ownerProfile = $derived(ownerReq.data);
	let openIssuesCount = $derived(
		socialReq.data ? socialReq.data[0].filter((i) => i.state === 'open').length : undefined
	);
	let openPullsCount = $derived(
		socialReq.data ? socialReq.data[1].filter((p) => p.state === 'open').length : undefined
	);

	setRepoContext({
		getRepo: () => repo!,
		getBranches: () => refsReq.data?.branches ?? [],
		getTags: () => refsReq.data?.tags ?? [],
		getRefsLoading: () => refsReq.loading,
		getLanguages: () => langsReq.data ?? [],
		getHeadCommit: () => headCommitReq.data
	});

	let activeTab = $derived.by(() => {
		const id = page.route.id ?? '';
		if (id.startsWith('/[owner]/[repo]/commits')) return 'commits';
		if (id.startsWith('/[owner]/[repo]/issues')) return 'issues';
		if (id.startsWith('/[owner]/[repo]/pulls')) return 'pulls';
		return 'code';
	});

	let panelKey = $derived(
		activeTab === 'code'
			? `${repo?.id ?? ''}:code`
			: `${repo?.id ?? ''}:${page.url.pathname}`
	);
	let inRepoNav = $state(false);

	beforeNavigate(({ from, to }) => {
		inRepoNav = Boolean(
			from &&
				to &&
				from.params?.owner === to.params?.owner &&
				from.params?.repo === to.params?.repo
		);
	});

	let gitRef = $derived(repo ? uiState.getRef(repo.id, repo.defaultBranch) : 'main');
	let ownerUrl = $derived(repo ? ownerHref(repo.owner) : '/');
	let repoUrl = $derived(repo ? repoHref(repo.owner, repo.name) : '/');
	let archiveLinks = $derived(repo && !repo.isEmpty ? getArchiveLinks(repo, gitRef) : []);

	let tabItems = $derived.by<FolderTabItem[]>(() => {
		if (!repo) return [];
		return [
			{ id: 'code', label: 'Overview', href: repoUrl },
			{ id: 'commits', label: 'Commits', href: `${repoUrl}/commits` },
			{ id: 'issues', label: 'Issues', count: openIssuesCount, href: `${repoUrl}/issues` },
			{ id: 'pulls', label: 'Pulls', count: openPullsCount, href: `${repoUrl}/pulls` }
		];
	});
</script>

<svelte:head>
	<title>
		{repo
			? `${repo.owner}/${repo.name}`
			: repoReq.loading
				? `${ownerParam}/${repoParam}`
				: 'Repository not found'}
		— {host}
	</title>
</svelte:head>

<main class="page-main page-wide">
	{#if repoReq.loading && !repo}
		<div class="skel-wrap">
			<div class="skel-head">
				<div class="skel skel-avatar"></div>
				<div class="skel-titles">
					<div class="skel" style="height:16px;width:192px;"></div>
					<div class="skel" style="height:14px;width:288px;max-width:100%;"></div>
				</div>
			</div>
			<div class="sheet skel-body">
				<div class="skel" style="height:16px;width:176px;"></div>
				<div class="skel" style="height:14px;width:100%;"></div>
				<div class="skel" style="height:14px;width:82%;"></div>
			</div>
		</div>
	{:else if repoReq.error}
		<div class="sheet">
			<StateBox message={repoReq.error} actionLabel="Retry" onaction={() => repoReq.retry()} />
		</div>
	{:else if !repo}
		<div class="sheet">
			<StateBox message="Repository not found." actionLabel="Back to repositories" actionHref="/" />
		</div>
	{:else}
		<div class="repo-header">
			<div class="repo-identity">
				<a href={ownerUrl} class="avatar-link">
					<AuthorAvatar name={repo.owner} avatar={ownerProfile?.avatar} size={32} />
				</a>
				<div class="title-col">
					<h1 class="repo-title">
						<a href={ownerUrl} class="owner-seg hover-underline">{repo.owner}</a>
						<span class="slash">/</span>
						<a href={repoUrl} class="name-seg hover-underline">{repo.name}</a>
					</h1>
					{#if repo.description}
						<p class="repo-desc">{repo.description}</p>
					{/if}
				</div>
			</div>

			<div class="repo-actions">
				{#if repo.externalUrl}
					<a
						href={repo.externalUrl}
						target="_blank"
						rel="noopener noreferrer"
						class="ctrl ctrl-md ext-btn"
						title="View on Tangled"
					>
						<span class="ext-label">Tangled</span>
						<ExternalLink size={12.5} strokeWidth={1.8} />
					</a>
				{/if}
				<ClonePopover cloneUrl={repo.cloneUrl} didCloneUrl={repo.didCloneUrl} {archiveLinks} />
			</div>
		</div>

		<FolderTabs items={tabItems} activeId={activeTab} ariaLabel="Repository sections" />

		{#key panelKey}
			<div class={inRepoNav ? 'view-fade' : ''}>
				{@render children()}
			</div>
		{/key}
	{/if}
</main>

<style>
	.skel-wrap {
		display: flex;
		flex-direction: column;
		gap: 16px;
	}
	.skel-head {
		display: flex;
		align-items: center;
		gap: 12px;
	}
	.skel-avatar {
		width: 32px;
		height: 32px;
		border-radius: 50%;
	}
	.skel-titles {
		flex: 1;
		display: flex;
		flex-direction: column;
		gap: 8px;
	}
	.skel-body {
		padding: 24px;
		display: flex;
		flex-direction: column;
		gap: 10px;
	}
	.repo-header {
		display: flex;
		flex-direction: column;
		justify-content: space-between;
		gap: 12px;
		margin-bottom: 16px;
	}
	.repo-identity {
		min-width: 0;
		display: flex;
		align-items: flex-start;
		gap: 12px;
	}
	.avatar-link {
		flex-shrink: 0;
		margin-top: 2px;
		transition: opacity 140ms ease;
	}
	.avatar-link:hover {
		opacity: 0.8;
	}
	.title-col {
		min-width: 0;
	}
	.repo-title {
		font-size: 17px;
		font-weight: 500;
		letter-spacing: -0.02em;
		line-height: 1.35;
		word-break: break-word;
	}
	.owner-seg {
		font-weight: 400;
		color: var(--fg-muted);
	}
	.slash {
		font-weight: 400;
		color: var(--fg-faint);
		margin-inline: 2px;
	}
	.name-seg {
		color: var(--fg);
	}
	.repo-desc {
		font-size: 13px;
		margin-top: 2px;
		max-width: 672px;
		color: var(--fg-muted);
	}
	.repo-actions {
		display: flex;
		align-items: center;
		gap: 8px;
		flex-shrink: 0;
	}
	.ext-btn {
		padding-inline: 11px;
		font-weight: 500;
		color: var(--fg-muted);
	}
	.ext-btn:hover {
		color: var(--fg);
	}
	.ext-label {
		display: none;
	}
	@media (min-width: 640px) {
		.repo-header {
			flex-direction: row;
			align-items: center;
		}
		.ext-label {
			display: inline;
		}
	}
</style>
