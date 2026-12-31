<script lang="ts">
	import { themeState } from '#lib/state/theme.svelte.ts';
	import {
		iconManifestState,
		iconUrl,
		resolveFileIcon,
		resolveFolderIcon
	} from '#lib/utils/material-icons.ts';

	interface Props {
		kind: 'dir' | 'file' | 'submodule';
		name: string;
		open?: boolean;
		size?: number;
	}

	let { kind, name, open = false, size = 16 }: Props = $props();

	if (typeof window !== 'undefined' && !iconManifestState.current) {
		void iconManifestState.load();
	}

	let iconName = $derived.by(() => {
		const manifest = iconManifestState.current;
		const theme = themeState.current;
		if (kind === 'dir') return resolveFolderIcon(manifest, name, open, theme);
		if (kind === 'submodule') return 'folder-git';
		return resolveFileIcon(manifest, name, theme);
	});
</script>

<img
	src={iconUrl(iconName)}
	width={size}
	height={size}
	alt=""
	aria-hidden="true"
	loading="lazy"
	decoding="async"
	class="mat-icon"
	style="width:{size}px;height:{size}px;"
/>

<style>
	.mat-icon {
		display: block;
		flex-shrink: 0;
		user-select: none;
		pointer-events: none;
	}
</style>
