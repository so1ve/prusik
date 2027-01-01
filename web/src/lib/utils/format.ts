export function ownerHref(owner: string): string {
	return `/${encodeURIComponent(owner)}`;
}

export function repoHref(owner: string, name: string): string {
	return `/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`;
}

export function tangledUrl(owner: string, repo?: string): string {
	const base = `https://tangled.org/${encodeURIComponent(owner)}`;
	return repo ? `${base}/${encodeURIComponent(repo)}` : base;
}

export function formatBytes(bytes: number): string {
	if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
	if (bytes < 1024) return `${bytes} B`;

	const units = ['KB', 'MB', 'GB'];
	let value = bytes / 1024;
	let idx = 0;
	while (value >= 1024 && idx < units.length - 1) {
		value /= 1024;
		idx++;
	}

	return `${value >= 100 ? Math.round(value) : Number(value.toFixed(1))} ${units[idx]}`;
}

export function initialsFor(nameOrHandle: string): string {
	const cleaned = nameOrHandle
		.replace(/^did:[a-z]+:/, '')
		.replace(/^@/, '')
		.trim();
	if (!cleaned) return '?';

	const words = cleaned.split(/[\s._-]+/).filter(Boolean);
	if (words.length >= 2) {
		return (words[0][0] + words[1][0]).toUpperCase();
	}

	return cleaned.slice(0, 2).toUpperCase();
}

export function encodePathSegments(path: string): string {
	return path
		.split('/')
		.filter((s) => s.length > 0)
		.map((s) => encodeURIComponent(s))
		.join('/');
}

export function splitCommitMessage(message: string): { subject: string; body?: string } {
	const trimmed = message.trim();
	const nl = trimmed.indexOf('\n');
	if (nl === -1) {
		return { subject: trimmed || '(no message)' };
	}

	const subject = trimmed.slice(0, nl).trim() || '(no message)';
	const body = trimmed.slice(nl + 1).trim();

	return body ? { subject, body } : { subject };
}

export async function copyText(text: string): Promise<boolean> {
	if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
		try {
			await navigator.clipboard.writeText(text);
			return true;
		} catch {
			// fall through to execCommand fallback
		}
	}

	if (typeof document === 'undefined') return false;

	const ta = document.createElement('textarea');
	ta.value = text;
	ta.style.position = 'fixed';
	ta.style.opacity = '0';
	document.body.appendChild(ta);
	ta.select();

	try {
		return document.execCommand('copy');
	} catch {
		return false;
	} finally {
		document.body.removeChild(ta);
	}
}

export function scrollIntoOverlayViewport(el: HTMLElement | null | undefined, margin = 8) {
	if (!el) return;

	const viewport = el.closest<HTMLElement>('[data-overlayscrollbars-viewport]');
	if (!viewport) return;

	const vr = viewport.getBoundingClientRect();
	const er = el.getBoundingClientRect();
	if (er.top < vr.top + margin) {
		viewport.scrollTop -= vr.top - er.top + margin;
	} else if (er.bottom > vr.bottom - margin) {
		viewport.scrollTop += er.bottom - vr.bottom + margin;
	}
}
