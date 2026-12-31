import { peekRepoLanguages } from '#lib/knot/git.ts';
import type { GitRef, OwnerProfile, Repo } from '#lib/knot/types.ts';
import type { Theme } from '#lib/state/theme.svelte.ts';
import { fuzzyMatch, splitHighlights, type TextSpan } from './fuzzy.ts';

export type PaletteGroup = 'files' | 'repos' | 'refs' | 'users' | 'actions';

export interface PaletteItem {
	id: string;
	group: PaletteGroup;
	title: string;
	detail?: string;
	fullText: string;
	titleStart: number;
	indices: number[];
	score: number;
	kind: 'file' | 'repo' | 'branch' | 'tag' | 'user' | 'nav' | 'theme';
	badge?: string;
	avatar?: string;
	navIcon?: 'overview' | 'commits' | 'issues' | 'pulls';
	run: () => void;
}

export interface PaletteSection {
	group: PaletteGroup;
	label: string;
	items: {
		item: PaletteItem;
		flatIdx: number;
		titleSpans: TextSpan[];
		detailSpans: TextSpan[] | null;
	}[];
}

export interface CommandSearchInput {
	query: string;
	repos: Repo[];
	owners: OwnerProfile[];
	activeRepo?: Repo;
	activeRef: string;
	repoBase: string;
	repoFiles: string[];
	branches: GitRef[];
	tags: GitRef[];
	theme: Theme;
	actions: {
		openFile: (repoId: string, filePath: string) => void;
		setRef: (repoId: string, ref: string) => void;
		go: (href: string) => void;
		toggleTheme: () => void;
	};
}

const GROUP_LABELS: Record<PaletteGroup, string> = {
	files: 'Files',
	repos: 'Repositories',
	refs: 'Branches & Tags',
	users: 'Users',
	actions: 'Navigation'
};

const GROUP_ORDER: PaletteGroup[] = ['files', 'repos', 'refs', 'users', 'actions'];

export function buildCommandPalette(input: CommandSearchInput): {
	flatItems: PaletteItem[];
	sections: PaletteSection[];
} {
	const {
		activeRepo: repo,
		activeRef,
		repoBase,
		repoFiles,
		branches,
		tags,
		repos,
		owners,
		theme,
		actions
	} = input;

	const candidates: Omit<PaletteItem, 'indices' | 'score'>[] = [];

	if (repo && !repo.isEmpty) {
		for (const fp of repoFiles) {
			const slash = fp.lastIndexOf('/');
			candidates.push({
				id: `file:${fp}`,
				group: 'files',
				kind: 'file',
				title: slash === -1 ? fp : fp.slice(slash + 1),
				detail: slash === -1 ? undefined : fp.slice(0, slash),
				fullText: fp,
				titleStart: slash + 1,
				run: () => actions.openFile(repo.id, fp)
			});
		}

		for (const b of branches) {
			candidates.push({
				id: `branch:${b.name}`,
				group: 'refs',
				kind: 'branch',
				title: b.name,
				badge: b.name === activeRef ? 'current' : b.isDefault ? 'default' : b.sha,
				fullText: b.name,
				titleStart: 0,
				run: () => actions.setRef(repo.id, b.name)
			});
		}

		for (const t of tags) {
			candidates.push({
				id: `tag:${t.name}`,
				group: 'refs',
				kind: 'tag',
				title: t.name,
				badge: t.name === activeRef ? 'current' : t.sha,
				fullText: t.name,
				titleStart: 0,
				run: () => actions.setRef(repo.id, t.name)
			});
		}
	}

	for (const r of repos) {
		candidates.push({
			id: `repo:${r.id}`,
			group: 'repos',
			kind: 'repo',
			title: r.name,
			detail: r.owner,
			badge: peekRepoLanguages(r.id, r.headOid ?? r.defaultBranch)?.[0]?.name,
			fullText: `${r.owner}/${r.name}`,
			titleStart: r.owner.length + 1,
			run: () => actions.go(`/${encodeURIComponent(r.owner)}/${encodeURIComponent(r.name)}`)
		});
	}

	for (const o of owners) {
		candidates.push({
			id: `user:${o.handle}`,
			group: 'users',
			kind: 'user',
			title: o.handle,
			detail: o.displayName !== o.handle ? o.displayName : undefined,
			avatar: o.avatar,
			fullText: o.handle,
			titleStart: 0,
			run: () => actions.go(`/${encodeURIComponent(o.handle)}`)
		});
	}

	if (repo) {
		const navTargets: {
			id: string;
			title: string;
			href: string;
			navIcon: 'overview' | 'commits' | 'issues' | 'pulls';
		}[] = [
			{ id: 'overview', title: 'Overview', href: repoBase, navIcon: 'overview' },
			{ id: 'commits', title: 'Commits', href: `${repoBase}/commits`, navIcon: 'commits' },
			{ id: 'issues', title: 'Issues', href: `${repoBase}/issues`, navIcon: 'issues' },
			{ id: 'pulls', title: 'Pulls', href: `${repoBase}/pulls`, navIcon: 'pulls' }
		];
		for (const nav of navTargets) {
			candidates.push({
				id: `nav:${nav.id}`,
				group: 'actions',
				kind: 'nav',
				title: nav.title,
				detail: `${repo.owner}/${repo.name}`,
				navIcon: nav.navIcon,
				fullText: nav.title,
				titleStart: 0,
				run: () => actions.go(nav.href)
			});
		}
	}

	const nextTheme = theme === 'dark' ? 'light' : 'dark';
	candidates.push({
		id: 'action:theme',
		group: 'actions',
		kind: 'theme',
		title: `Switch to ${nextTheme} theme`,
		fullText: `Switch to ${nextTheme} theme`,
		titleStart: 0,
		run: actions.toggleTheme
	});

	const q = input.query.trim();
	let flatItems: PaletteItem[];

	if (!q) {
		const limits: Record<PaletteGroup, number> = {
			files: 6,
			repos: 5,
			refs: 0,
			users: 3,
			actions: repo ? 5 : 1
		};
		const byGroup = new Map<PaletteGroup, PaletteItem[]>();
		for (const item of candidates) {
			const cap = limits[item.group];
			if (cap <= 0) continue;
			const list = byGroup.get(item.group) ?? [];
			if (list.length < cap) {
				list.push({ ...item, indices: [], score: 0 });
				byGroup.set(item.group, list);
			}
		}
		const order: PaletteGroup[] = repo
			? ['files', 'actions', 'repos', 'users']
			: ['repos', 'users', 'actions'];
		flatItems = order.flatMap((g) => byGroup.get(g) ?? []);
	} else {
		const scored: PaletteItem[] = [];
		for (const item of candidates) {
			const m = fuzzyMatch(q, item.fullText, item.titleStart);
			if (!m) continue;
			const boost =
				item.group === 'files'
					? 10
					: item.group === 'repos'
						? repo
							? 6
							: 16
						: item.group === 'refs'
							? 2
							: 0;
			scored.push({ ...item, indices: m.indices, score: m.score + boost });
		}

		scored.sort((a, b) => b.score - a.score || a.fullText.length - b.fullText.length);
		const top = scored.slice(0, 40);
		const bestByGroup = new Map<PaletteGroup, number>();
		const grouped = new Map<PaletteGroup, PaletteItem[]>();
		for (const item of top) {
			if (!bestByGroup.has(item.group)) bestByGroup.set(item.group, item.score);
			const list = grouped.get(item.group) ?? [];
			list.push(item);
			grouped.set(item.group, list);
		}
		const orderedGroups = GROUP_ORDER.filter((g) => grouped.has(g)).sort(
			(a, b) => (bestByGroup.get(b) ?? 0) - (bestByGroup.get(a) ?? 0)
		);
		flatItems = orderedGroups.flatMap((g) => grouped.get(g) ?? []);
	}

	const sections: PaletteSection[] = [];
	let idx = 0;
	for (const item of flatItems) {
		const last = sections[sections.length - 1];
		if (!last || last.group !== item.group) {
			sections.push({ group: item.group, label: GROUP_LABELS[item.group], items: [] });
		}
		sections[sections.length - 1].items.push({
			item,
			flatIdx: idx++,
			titleSpans: splitHighlights(item.title, item.indices, item.titleStart),
			detailSpans:
				item.detail && item.titleStart > 0 ? splitHighlights(item.detail, item.indices, 0) : null
		});
	}

	return { flatItems, sections };
}
