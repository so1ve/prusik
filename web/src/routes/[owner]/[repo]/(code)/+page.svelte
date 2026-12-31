<script lang="ts">
	import FileTable from '#lib/components/FileTable.svelte';
	import { uiState } from '#lib/state/ui.svelte.ts';
</script>

<FileTable dirPath="" showLanguages={uiState.isSidebarOpen(false)} />
