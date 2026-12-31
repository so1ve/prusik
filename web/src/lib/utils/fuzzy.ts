interface FuzzyMatch {
	score: number;
	indices: number[];
}

export interface TextSpan {
	text: string;
	hit: boolean;
}

function isBoundary(text: string, idx: number): boolean {
	if (idx === 0) return true;
	const prev = text.charCodeAt(idx - 1);
	// '/', '.', '-', '_', ' '
	if (prev === 47 || prev === 46 || prev === 45 || prev === 95 || prev === 32) return true;
	const cur = text.charCodeAt(idx);
	// camelCase boundary: lower -> Upper
	return prev >= 97 && prev <= 122 && cur >= 65 && cur <= 90;
}

/**
 * Two-pass O(n) fzf-style subsequence matcher: scans forward to find the
 * earliest ending match, then scans backward from that end to tighten spans
 * onto consecutive runs and path/word boundaries with zero matrix allocations.
 */
function scanMatch(qLow: string, text: string, tLow: string, offset: number): FuzzyMatch | null {
	const m = qLow.length;
	const n = tLow.length - offset;
	if (m === 0) return { score: 0, indices: [] };
	if (m > n) return null;

	// Forward pass: find end of earliest subsequence
	let qi = 0;
	let end = -1;
	for (let i = offset; i < tLow.length; i++) {
		if (tLow.charCodeAt(i) === qLow.charCodeAt(qi)) {
			qi++;
			if (qi === m) {
				end = i;
				break;
			}
		}
	}
	if (end === -1) return null;

	// Backward pass: pull positions right to form tightest span
	const indices = new Array<number>(m);
	qi = m - 1;
	for (let i = end; i >= offset; i--) {
		if (tLow.charCodeAt(i) === qLow.charCodeAt(qi)) {
			indices[qi] = i;
			qi--;
			if (qi < 0) break;
		}
	}

	// Score consecutive runs, boundaries, start proximity, and gaps
	let score = 0;
	let run = 0;
	for (let i = 0; i < m; i++) {
		const pos = indices[i];
		score += 1;
		if (pos === offset) score += 10;
		if (isBoundary(text, pos)) score += 10;
		if (i === 0) {
			score -= (pos - offset) * 0.2;
		} else {
			const gap = pos - indices[i - 1] - 1;
			if (gap === 0) {
				run++;
				score += 18 + Math.min(run, 4) * 2;
			} else {
				run = 0;
				score -= Math.min(gap, 20) * 0.45;
			}
		}
	}

	return { score: score - text.length * 0.08, indices };
}

/**
 * Matches a query against a label or file path.
 * When `basenameStart > 0`, matches inside the filename are tested first and
 * strongly boosted over scattered matches across parent directories.
 */
export function fuzzyMatch(query: string, text: string, basenameStart = 0): FuzzyMatch | null {
	const qLow = query.trim().replace(/\s+/g, '').toLowerCase();
	if (!qLow) return { score: 0, indices: [] };

	const tLow = text.toLowerCase();
	if (basenameStart > 0 && basenameStart < text.length) {
		const base = scanMatch(qLow, text, tLow, basenameStart);
		if (base) {
			const baseLow = tLow.slice(basenameStart);
			let bonus = 24;
			if (baseLow === qLow) bonus += 80;
			else if (baseLow.startsWith(qLow)) bonus += 45;
			else if (baseLow.includes(qLow)) bonus += 20;
			return { score: base.score + bonus, indices: base.indices };
		}
	}

	return scanMatch(qLow, text, tLow, 0);
}

export function splitHighlights(text: string, indices: readonly number[], offset = 0): TextSpan[] {
	if (!text) return [];
	if (indices.length === 0) return [{ text, hit: false }];

	const end = offset + text.length;
	const spans: TextSpan[] = [];
	let cursor = 0;

	let i = 0;
	while (i < indices.length) {
		const idx = indices[i];
		if (idx < offset) {
			i++;
			continue;
		}
		if (idx >= end) break;

		const localStart = idx - offset;
		if (localStart > cursor) {
			spans.push({ text: text.slice(cursor, localStart), hit: false });
		}
		let localEnd = localStart + 1;
		while (i + 1 < indices.length && indices[i + 1] === indices[i] + 1 && indices[i + 1] < end) {
			i++;
			localEnd++;
		}
		spans.push({ text: text.slice(localStart, localEnd), hit: true });
		cursor = localEnd;
		i++;
	}

	if (cursor < text.length) {
		spans.push({ text: text.slice(cursor), hit: false });
	}
	return spans;
}
