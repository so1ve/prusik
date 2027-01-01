<script lang="ts">
	import { page } from '$app/state';
	import CodeView from '#lib/components/CodeView.svelte';
	import StateBox from '#lib/components/StateBox.svelte';
	import { getBlob } from '#lib/knot/git.ts';
	import { AsyncResource } from '#lib/state/async.svelte.ts';
	import { useRepoContext } from '#lib/state/repo-context.svelte.ts';

	const ctx = useRepoContext();
	let filePath = $derived(page.params.path ?? '');

	const blobReq = new AsyncResource(
		() => (filePath ? getBlob(ctx.repo.id, ctx.gitRef, filePath) : null),
		'Failed to load file.'
	);
	let blob = $derived(blobReq.data);
</script>

{#if blobReq.loading && !blob}
	<div class="skel-col" style="padding:16px;gap:8px;">
		{#each [0, 1, 2, 3, 4, 5] as i (i)}
			<div class="skel" style="height:14px;width:{60 + ((i * 17) % 35)}%;"></div>
		{/each}
	</div>
{:else if blobReq.error}
	<StateBox message={blobReq.error} actionLabel="Retry" onaction={() => blobReq.retry()} />
{:else if blob}
	<CodeView {blob} />
{:else}
	<StateBox message="File not found." />
{/if}
