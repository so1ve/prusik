import type { MaterialIconsManifest } from 'virtual:material-icons-manifest';
import { ReactiveLazy } from '#lib/state/async.svelte.ts';
import type { Theme } from '#lib/state/theme.svelte.ts';

export const iconManifestState = new ReactiveLazy<MaterialIconsManifest>(async () => {
	const mod = await import('virtual:material-icons-manifest');
	return mod.default;
});

function toExpandedFolderIcon(closed: string): string {
	if (closed.endsWith('_light')) return `${closed.slice(0, -6)}-open_light`;
	if (closed.endsWith('.clone')) return `${closed.slice(0, -6)}-open.clone`;
	return `${closed}-open`;
}

export function resolveFolderIcon(
	manifest: MaterialIconsManifest | null,
	name: string,
	open: boolean,
	theme: Theme
): string {
	if (!manifest) return open ? 'folder-open' : 'folder';
	const key = name.toLowerCase();
	const light = theme === 'light' ? manifest.light : undefined;
	const closed = light?.folderNames[key] ?? manifest.folderNames[key];
	if (closed) {
		if (!open) return closed;
		return (
			light?.expandedOverrides[key] ??
			manifest.expandedOverrides[key] ??
			toExpandedFolderIcon(closed)
		);
	}
	return open ? manifest.folderExpanded : manifest.folder;
}

export function resolveFileIcon(
	manifest: MaterialIconsManifest | null,
	name: string,
	theme: Theme
): string {
	if (!manifest) return 'file';
	const lower = name.toLowerCase();
	const light = theme === 'light' ? manifest.light : undefined;
	const byName = light?.fileNames[lower] ?? manifest.fileNames[lower];
	if (byName) return byName;

	let dot = lower.indexOf('.');
	while (dot !== -1 && dot < lower.length - 1) {
		const ext = lower.slice(dot + 1);
		const byExt = light?.fileExtensions[ext] ?? manifest.fileExtensions[ext];
		if (byExt) return byExt;
		dot = lower.indexOf('.', dot + 1);
	}

	return manifest.file;
}

export function iconUrl(iconName: string): string {
	return `/_icons/${iconName}.svg`;
}
