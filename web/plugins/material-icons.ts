import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import type { Plugin } from 'vite';

const require = createRequire(import.meta.url);
const VIRTUAL_ID = 'virtual:material-icons-manifest';
const RESOLVED_VIRTUAL_ID = `\0${VIRTUAL_ID}`;

interface RawMaterialManifest {
	file: string;
	folder: string;
	folderExpanded: string;
	iconDefinitions: Record<string, { iconPath: string }>;
	fileNames: Record<string, string>;
	fileExtensions: Record<string, string>;
	folderNames: Record<string, string>;
	folderNamesExpanded?: Record<string, string>;
	light?: {
		fileNames?: Record<string, string>;
		fileExtensions?: Record<string, string>;
		folderNames?: Record<string, string>;
		folderNamesExpanded?: Record<string, string>;
	};
}

function defaultExpandedIcon(closed: string): string {
	if (closed.endsWith('_light')) return `${closed.slice(0, -6)}-open_light`;
	if (closed.endsWith('.clone')) return `${closed.slice(0, -6)}-open.clone`;
	return `${closed}-open`;
}

function buildMaterialIconsManifest(manifestPath: string) {
	const raw = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as RawMaterialManifest;

	const resolveIcon = (id: string | undefined): string => {
		if (!id) return '';
		const def = raw.iconDefinitions[id];
		if (!def?.iconPath) return id;
		return path.basename(def.iconPath, '.svg');
	};

	const mapRecord = (rec: Record<string, string> | undefined, skipSlashes = false) => {
		const out: Record<string, string> = {};
		if (!rec) return out;
		for (const [k, v] of Object.entries(rec)) {
			if (skipSlashes && k.includes('/')) continue;
			const resolved = resolveIcon(v);
			if (resolved) out[k.toLowerCase()] = resolved;
		}
		return out;
	};

	const buildExpandedOverrides = (
		closedMap: Record<string, string>,
		rawExpanded: Record<string, string> | undefined
	) => {
		const overrides: Record<string, string> = {};
		if (!rawExpanded) return overrides;
		for (const [k, v] of Object.entries(rawExpanded)) {
			if (k.includes('/')) continue;
			const key = k.toLowerCase();
			const closed = closedMap[key];
			const actual = resolveIcon(v);
			if (closed && actual && actual !== defaultExpandedIcon(closed)) {
				overrides[key] = actual;
			}
		}
		return overrides;
	};

	const folderNames = mapRecord(raw.folderNames, true);
	const lightFolderNames = mapRecord(raw.light?.folderNames, true);

	return {
		file: resolveIcon(raw.file) || 'file',
		folder: resolveIcon(raw.folder) || 'folder',
		folderExpanded: resolveIcon(raw.folderExpanded) || 'folder-open',
		fileNames: mapRecord(raw.fileNames),
		fileExtensions: mapRecord(raw.fileExtensions),
		folderNames,
		expandedOverrides: buildExpandedOverrides(folderNames, raw.folderNamesExpanded),
		light: {
			fileNames: mapRecord(raw.light?.fileNames),
			fileExtensions: mapRecord(raw.light?.fileExtensions),
			folderNames: lightFolderNames,
			expandedOverrides: buildExpandedOverrides(lightFolderNames, raw.light?.folderNamesExpanded)
		}
	};
}

export function materialIconsPlugin(): Plugin {
	const pkgDir = path.dirname(require.resolve('material-icon-theme/package.json'));
	const manifestPath = path.join(pkgDir, 'dist', 'material-icons.json');
	const iconsDir = path.join(pkgDir, 'icons');
	let manifestSource: string | undefined;

	return {
		name: 'prusik-material-icons',
		resolveId(id) {
			if (id === VIRTUAL_ID) return RESOLVED_VIRTUAL_ID;
		},
		load(id) {
			if (id === RESOLVED_VIRTUAL_ID) {
				manifestSource ??= `export default ${JSON.stringify(buildMaterialIconsManifest(manifestPath))};`;
				return manifestSource;
			}
		},
		configureServer(server) {
			server.middlewares.use('/_icons', (req, res, next) => {
				const rawName = (req.url ?? '').split('?')[0].replace(/^\/+/, '');
				if (!/^[a-zA-Z0-9._-]+\.svg$/.test(rawName)) return next();
				const filePath = path.join(iconsDir, rawName);
				if (!fs.existsSync(filePath)) return next();
				res.setHeader('Content-Type', 'image/svg+xml; charset=utf-8');
				res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
				fs.createReadStream(filePath).pipe(res);
			});
		},
		writeBundle(options) {
			if (this.environment?.name !== 'client' || !options.dir) return;
			const destDir = path.join(options.dir, '_icons');
			fs.mkdirSync(destDir, { recursive: true });
			for (const file of fs.readdirSync(iconsDir)) {
				if (file.endsWith('.svg')) {
					fs.copyFileSync(path.join(iconsDir, file), path.join(destDir, file));
				}
			}
		}
	};
}
