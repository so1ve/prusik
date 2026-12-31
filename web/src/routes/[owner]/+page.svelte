<script lang="ts">
	import { page } from '$app/state';
	import { ExternalLink } from '@lucide/svelte';
	import AuthorAvatar from '#lib/components/AuthorAvatar.svelte';
	import FolderTabs from '#lib/components/FolderTabs.svelte';
	import RepoRow from '#lib/components/RepoRow.svelte';
	import StateBox from '#lib/components/StateBox.svelte';
	import { getOwner, listOwnerCommits, listRepos } from '#lib/knot/git.ts';
	import { AsyncResource } from '#lib/state/async.svelte.ts';
	import { instanceState } from '#lib/state/instance.svelte.ts';
	import { repoHref } from '#lib/utils/format.ts';

	let host = $derived(instanceState.info.host);
	let handle = $derived(page.params.owner ?? '');
	let tab = $state<'repos' | 'activity'>('repos');
	let switched = $state(false);
	let activityRequested = $state(false);

	$effect(() => {
		void handle;
		tab = 'repos';
		switched = false;
		activityRequested = false;
	});

	const profileReq = new AsyncResource(
		() => (handle ? getOwner(handle).catch(() => null) : null),
		''
	);
	const reposReq = new AsyncResource(
		() => (handle ? listRepos(handle) : null),
		'Failed to load repositories.'
	);
	let profile = $derived(profileReq.data ?? null);
	let repos = $derived(reposReq.data ?? []);

	const activityReq = new AsyncResource(
		() => (activityRequested && handle ? listOwnerCommits(handle) : null),
		'Failed to load activity.'
	);
	let activity = $derived(activityReq.data ?? []);

	function selectTab(next: 'repos' | 'activity') {
		if (next === tab) return;
		switched = true;
		tab = next;
		if (next === 'activity') activityRequested = true;
	}

	let displayHandle = $derived(profile?.handle ?? handle);
	let displayName = $derived(profile?.displayName ?? handle);
</script>

<svelte:head>
	<title>{displayHandle} — {host}</title>
</svelte:head>

<main class="page-main">
	<div class="profile-head">
		<AuthorAvatar name={displayName} avatar={profile?.avatar} size={44} />
		<div class="profile-info">
			<div class="profile-names">
				<h1 class="truncate">{displayName}</h1>
				{#if displayHandle !== displayName}
					<span class="mono handle truncate">@{displayHandle}</span>
				{/if}
			</div>
			<div class="meta-row profile-meta">
				{#if profile?.bio}
					<span class="bio">{profile.bio}</span>
				{/if}
				{#if profile?.links}
					{#each profile.links.slice(0, 3) as href (href)}
						<a {href} target="_blank" rel="noopener noreferrer" class="subtle-link">
							{href.replace(/^https?:\/\//, '').replace(/\/$/, '')}
						</a>
					{/each}
				{/if}
				{#if profile?.externalUrl}
					<a
						href={profile.externalUrl}
						target="_blank"
						rel="noopener noreferrer"
						class="subtle-link ext-link"
					>
						<span>tangled.org</span>
						<ExternalLink size={10.5} strokeWidth={1.8} />
					</a>
				{/if}
			</div>
		</div>
	</div>

	<FolderTabs
		items={[
			{ id: 'repos', label: 'Repositories', count: reposReq.loading ? undefined : repos.length },
			{ id: 'activity', label: 'Activity' }
		]}
		activeId={tab}
		onselect={(id) => selectTab(id as 'repos' | 'activity')}
		ariaLabel="Profile sections"
	/>

	<div class="sheet clip {tab === 'repos' ? 'flush-tl' : ''}">
		{#key tab}
			<div class={switched ? 'view-fade' : ''}>
				{#if tab === 'repos'}
					{#if reposReq.loading && repos.length === 0}
						<div class="list-divided">
							{#each [0, 1] as i (i)}
								<div class="skel-repo">
									<div class="skel" style="height:16px;width:160px;"></div>
									<div class="skel" style="height:14px;width:288px;max-width:100%;"></div>
								</div>
							{/each}
						</div>
					{:else if reposReq.error}
						<StateBox
							message={reposReq.error}
							actionLabel="Retry"
							onaction={() => reposReq.retry()}
						/>
					{:else if repos.length === 0}
						<StateBox message="No public repositories hosted on this knot." />
					{:else}
						<div class="list-divided">
							{#each repos as repo (repo.id)}
								<RepoRow {repo} showOwner={false} />
							{/each}
						</div>
					{/if}
				{:else if activityReq.loading && activity.length === 0}
					<div class="list-divided">
						{#each [0, 1, 2, 3] as i (i)}
							<div class="skel-act">
								<div class="skel-act-left">
									<div class="skel" style="height:14px;width:256px;max-width:100%;"></div>
									<div class="skel" style="height:12px;width:160px;"></div>
								</div>
								<div class="skel" style="height:20px;width:56px;"></div>
							</div>
						{/each}
					</div>
				{:else if activityReq.error}
					<StateBox
						message={activityReq.error}
						actionLabel="Retry"
						onaction={() => activityReq.retry()}
					/>
				{:else if activity.length === 0}
					<StateBox message="No recent commits." />
				{:else}
					<div class="list-divided">
						{#each activity as item (item.repo.id + item.commit.fullSha)}
							<a
								href="{repoHref(item.repo.owner, item.repo.name)}/commits/{item.commit.fullSha}"
								class="typo-row act-row"
							>
								<div class="act-main">
									<div class="row-title act-msg truncate">{item.commit.message}</div>
									<div class="meta-row act-meta mono">
										<span>{item.repo.owner}/{item.repo.name}</span>
										{#if item.commit.date}
											<span>{item.commit.date}</span>
										{/if}
									</div>
								</div>
								<span class="row-sha sha-pill mono">{item.commit.sha}</span>
							</a>
						{/each}
					</div>
				{/if}
			</div>
		{/key}
	</div>
</main>

<style>
	.profile-head {
		display: flex;
		align-items: center;
		gap: 14px;
		margin-bottom: 16px;
	}
	.profile-info {
		min-width: 0;
		flex: 1;
	}
	.profile-names {
		display: flex;
		align-items: baseline;
		flex-wrap: wrap;
		gap: 8px;
	}
	.profile-names h1 {
		font-size: 18px;
		font-weight: 500;
		letter-spacing: -0.02em;
	}
	.handle {
		font-size: 12px;
		color: var(--fg-subtle);
	}
	.profile-meta {
		margin-top: 4px;
		font-size: 13px;
		color: var(--fg-muted);
	}
	.bio {
		display: -webkit-box;
		-webkit-line-clamp: 2;
		line-clamp: 2;
		-webkit-box-orient: vertical;
		overflow: hidden;
	}
	.ext-link {
		display: inline-flex;
		align-items: center;
		gap: 4px;
	}
	.skel-repo {
		padding: 16px;
		display: flex;
		flex-direction: column;
		gap: 8px;
	}
	.skel-act {
		padding: 12px 16px;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
	}
	.skel-act-left {
		flex: 1;
		display: flex;
		flex-direction: column;
		gap: 6px;
	}
	.act-row {
		padding: 12px 16px;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		text-align: left;
	}
	.act-row .row-sha {
		transition:
			border-color 130ms ease,
			color 130ms ease,
			background-color 130ms ease;
	}
	.act-row:hover .row-sha {
		color: var(--fg);
		border-color: var(--border-strong);
		background: var(--bg-subtle);
	}
	.act-main {
		min-width: 0;
	}
	.act-msg {
		font-size: 13px;
		font-weight: 500;
	}
	.act-meta {
		font-size: 11.5px;
		margin-top: 2px;
	}
	@media (min-width: 640px) {
		.skel-repo {
			padding-inline: 20px;
		}
	}
</style>
