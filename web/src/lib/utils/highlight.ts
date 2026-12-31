import { ReactiveLazy } from '#lib/state/async.svelte.ts';

interface Highlighter {
	highlightCode(code: string, lang?: string): string;
	highlightLinesForPath(code: string, path: string): string[];
}

function escapeHtml(input: string): string {
	return input
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;');
}

export function plainLines(code: string): string[] {
	if (!code) return [' '];
	return code.split('\n').map((line) => escapeHtml(line) || ' ');
}

export const highlighterState = new ReactiveLazy<Highlighter>(async () => {
	const [hl, langMod, renderMod, themeMod] = await Promise.all([
		import('limn-hl'),
		import('limn-hl/lang'),
		import('limn-hl/render'),
		import('limn-hl/theme')
	]);

	if (typeof document !== 'undefined' && !document.getElementById('limn-hl-theme')) {
		const style = document.createElement('style');
		style.id = 'limn-hl-theme';
		style.textContent = [
			`html[data-theme='dark'] {\n${renderMod.cssVars(themeMod.githubDark)}}`,
			`html[data-theme='light'] {\n${renderMod.cssVars(themeMod.githubLight)}}`,
			renderMod.cssVarRules()
		].join('\n');
		document.head.appendChild(style);
	}

	const registry = langMod.all();
	const blockRenderer = new renderMod.HtmlRenderer({ classes: true, wrapper: 'none' });

	return {
		highlightCode(code: string, lang?: string): string {
			return blockRenderer.highlight(registry, code, lang?.trim() ?? '');
		},
		highlightLinesForPath(code: string, path: string): string[] {
			if (!code) return [' '];
			const grammar = registry.lookupByPath(path);
			if (!grammar) return plainLines(code);

			const tokens = hl.tokenize(code, grammar, registry);
			return hl.splitLines(code, tokens).map((line) => {
				if (line.length === 0) return ' ';
				let out = '';
				for (let i = 0; i < line.length; i++) {
					const tok = line[i];
					const text = escapeHtml(code.slice(tok.start, tok.end));
					out +=
						tok.kind === hl.TokenKind.Plain
							? text
							: `<span class="limn-${hl.kindName(tok.kind)}">${text}</span>`;
				}
				return out || ' ';
			});
		}
	};
});
