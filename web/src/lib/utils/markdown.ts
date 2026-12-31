import { ReactiveLazy } from '#lib/state/async.svelte.ts';
import type { Theme } from '#lib/state/theme.svelte.ts';
import { encodePathSegments } from './format.ts';
import { highlighterState } from './highlight.ts';

export type MarkdownContext = {
	repoId?: string;
	gitRef?: string;
	repoBaseHref?: string;
	currentDir?: string;
	theme?: Theme;
};

type MarkdownRenderer = (source: string, ctx?: MarkdownContext) => string;

const COPY_BTN_HTML =
	`<button type="button" data-md-copy aria-label="Copy code" class="md-copy-btn ctrl">` +
	`<svg class="md-icon-copy" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="13" height="13" x="9" y="9" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>` +
	`<svg class="md-icon-check anim-check" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>` +
	`</button>`;

export function isMarkdownPath(path: string): boolean {
	return /\.(md|markdown|mdx)$/i.test(path);
}

function resolveRelativeRepoPath(rawPath: string, currentDir?: string): string | null {
	if (
		!rawPath ||
		rawPath.startsWith('#') ||
		rawPath.startsWith('/') ||
		/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawPath)
	) {
		return null;
	}
	const baseParts = (currentDir ?? '').split('/').filter(Boolean);
	for (const part of rawPath.split('/')) {
		if (!part || part === '.') continue;
		if (part === '..') baseParts.pop();
		else baseParts.push(part);
	}
	return baseParts.join('/');
}

function parsePictureBlock(
	rawHtml: string,
	theme: Theme
): { src: string; alt: string } | null {
	if (typeof DOMParser === 'undefined') return null;
	const doc = new DOMParser().parseFromString(rawHtml, 'text/html');
	const picture = doc.querySelector('picture');
	if (!picture) return null;

	let darkSrc: string | undefined;
	let lightSrc: string | undefined;
	for (const source of picture.querySelectorAll('source')) {
		const media = source.getAttribute('media') ?? '';
		const srcset = source.getAttribute('srcset')?.trim().split(/\s+/)[0];
		if (!srcset) continue;
		if (/prefers-color-scheme:\s*dark/i.test(media)) darkSrc = srcset;
		else if (/prefers-color-scheme:\s*light/i.test(media)) lightSrc = srcset;
	}

	const img = picture.querySelector('img');
	const src = (theme === 'dark' ? darkSrc : lightSrc) ?? img?.getAttribute('src') ?? undefined;
	if (!src) return null;
	return { src, alt: img?.getAttribute('alt') ?? '' };
}

export const markdownState = new ReactiveLazy<MarkdownRenderer>(async () => {
	const [{ default: MarkdownIt }, hl] = await Promise.all([
		import('markdown-it'),
		highlighterState.load()
	]);
	const md = new MarkdownIt({ html: false, linkify: true, typographer: false });

	// Convert safe GitHub-style <picture> blocks into standard image tokens
	// inside CommonMark block parsing so code fences remain untouched and html stays off.
	md.block.ruler.before('html_block', 'safe_picture', (state, startLine, endLine, silent) => {
		const lineText = (line: number) =>
			state.src.slice(state.bMarks[line] + state.tShift[line], state.eMarks[line]);

		const first = lineText(startLine);
		const wrappedInP = /^<p\b[^>]*>/i.test(first);
		const startsPicture =
			/^<picture\b/i.test(first) ||
			(wrappedInP &&
				(/<picture\b/i.test(first) ||
					(startLine + 1 < endLine && /^<picture\b/i.test(lineText(startLine + 1)))));
		if (!startsPicture) return false;

		let nextLine = startLine;
		let closed = /<\/picture>/i.test(first);
		while (!closed && nextLine + 1 < endLine && nextLine - startLine < 20) {
			nextLine++;
			if (/<\/picture>/i.test(lineText(nextLine))) closed = true;
		}
		if (!closed) return false;
		if (wrappedInP && !/<\/p>/i.test(lineText(nextLine)) && nextLine + 1 < endLine) {
			if (/^<\/p>\s*$/i.test(lineText(nextLine + 1))) nextLine++;
		}

		const raw = state.getLines(startLine, nextLine + 1, 0, false);
		const theme = (state.env as MarkdownContext | undefined)?.theme ?? 'dark';
		const parsed = parsePictureBlock(raw, theme);
		if (!parsed) return false;
		if (silent) return true;

		const open = state.push('paragraph_open', 'p', 1);
		open.map = [startLine, nextLine + 1];

		const inline = state.push('inline', '', 0);
		inline.map = [startLine, nextLine + 1];
		const img = new state.Token('image', 'img', 0);
		img.attrs = [
			['src', parsed.src],
			['alt', '']
		];
		const altToken = new state.Token('text', '', 0);
		altToken.content = parsed.alt;
		img.children = [altToken];
		inline.children = [img];

		state.push('paragraph_close', 'p', -1);
		state.line = nextLine + 1;
		return true;
	});

	md.renderer.rules.fence = (tokens, idx) => {
		const token = tokens[idx];
		const lang = token.info.trim().split(/\s+/)[0] || '';
		const raw = token.content.replace(/\n$/, '');
		const html = hl.highlightCode(raw, lang);
		return `<div class="md-code-wrap">${COPY_BTN_HTML}<pre><code>${html}</code></pre></div>`;
	};

	const defaultLinkOpen =
		md.renderer.rules.link_open ??
		((tokens, idx, options, _env, self) => self.renderToken(tokens, idx, options));

	md.renderer.rules.link_open = (tokens, idx, options, env, self) => {
		const token = tokens[idx];
		const href = token.attrGet('href');
		const ctx = env as MarkdownContext | undefined;
		if (typeof href === 'string') {
			if (ctx?.repoBaseHref) {
				const [rawPath, hash] = href.split('#');
				const resolved = resolveRelativeRepoPath(rawPath, ctx.currentDir);
				if (resolved !== null) {
					const target = resolved
						? `${ctx.repoBaseHref}/blob/${encodePathSegments(resolved)}`
						: ctx.repoBaseHref;
					token.attrSet('href', hash ? `${target}#${hash}` : target);
					return defaultLinkOpen(tokens, idx, options, env, self);
				}
			}
			if (/^https?:\/\//i.test(href)) {
				token.attrSet('target', '_blank');
				token.attrSet('rel', 'noopener noreferrer');
			}
		}
		return defaultLinkOpen(tokens, idx, options, env, self);
	};

	const defaultImage =
		md.renderer.rules.image ??
		((tokens, idx, options, _env, self) => self.renderToken(tokens, idx, options));

	md.renderer.rules.image = (tokens, idx, options, env, self) => {
		const token = tokens[idx];
		const src = token.attrGet('src');
		const ctx = env as MarkdownContext | undefined;
		if (typeof src === 'string' && ctx?.repoId && ctx?.gitRef) {
			const [cleanSrc] = src.split(/[?#]/);
			const resolved = resolveRelativeRepoPath(cleanSrc, ctx.currentDir);
			if (resolved) {
				token.attrSet('data-repo-img', resolved);
				token.attrSet('src', '');
			}
		}
		return defaultImage(tokens, idx, options, env, self);
	};

	return (source: string, ctx?: MarkdownContext) => md.render(source, ctx ?? {});
});
