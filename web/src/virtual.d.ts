declare module 'virtual:material-icons-manifest' {
	export interface MaterialIconsManifest {
		file: string;
		folder: string;
		folderExpanded: string;
		fileNames: Record<string, string>;
		fileExtensions: Record<string, string>;
		folderNames: Record<string, string>;
		expandedOverrides: Record<string, string>;
		light: {
			fileNames: Record<string, string>;
			fileExtensions: Record<string, string>;
			folderNames: Record<string, string>;
			expandedOverrides: Record<string, string>;
		};
	}
	const manifest: MaterialIconsManifest;
	export default manifest;
}
