<script lang="ts">
	import { page } from '$app/state';
	import CodeView from '#lib/components/CodeView.svelte';
	import StateBox from '#lib/components/StateBox.svelte';
	import { getBlob } from '#lib/knot/git.ts';
	import { AsyncResource } from '#lib/state/async.svelte.ts';
	import { useRepoContext } from '#lib/state/repo-context.svelte.ts';

	const repoCtx = useRepoContext();
	let repo = $derived(repoCtx.repo);
	let gitRef = $derived(repoCtx.gitRef);
	let repoBaseHref = $derived(repoCtx.base);
	let filePath = $derived(page.params.path ?? '');

	const blobReq = new AsyncResource(
		() => (filePath ? getBlob(repo.id, gitRef, filePath) : null),
		'Failed to load file.'
	);
	let blob = $derived(blobReq.data);
</script>

{#if blobReq.loading && !blob}
	<div class="blob-skel">
		{#each [0, 1, 2, 3, 4, 5] as i (i)}
			<div class="skel" style="height:14px;width:{60 + ((i * 17) % 35)}%;"></div>
		{/each}
	</div>
{:else if blobReq.error}
	<StateBox message={blobReq.error} actionLabel="Retry" onaction={() => blobReq.retry()} />
{:else if blob}
	<CodeView {blob} repoId={repo.id} {gitRef} {repoBaseHref} />
{:else}
	<StateBox message="File not found." />
{/if}

<style>
	.blob-skel {
		padding: 16px;
		display: flex;
		flex-direction: column;
		gap: 8px;
	}
</style>
