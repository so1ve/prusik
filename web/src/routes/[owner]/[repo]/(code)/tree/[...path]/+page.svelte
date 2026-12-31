<script lang="ts">
	import { page } from '$app/state';
	import FileTable from '#lib/components/FileTable.svelte';

	let dirPath = $derived(page.params.path ?? '');
</script>

<FileTable {dirPath} />
