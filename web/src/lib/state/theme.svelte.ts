export type Theme = 'dark' | 'light';

class ThemeState {
	current = $state<Theme>('dark');

	constructor() {
		if (typeof document !== 'undefined') {
			const attr = document.documentElement.dataset.theme;
			if (attr === 'light' || attr === 'dark') {
				this.current = attr;
			}
		}
	}

	toggle() {
		const next: Theme = this.current === 'dark' ? 'light' : 'dark';
		this.current = next;
		if (typeof document !== 'undefined') {
			document.documentElement.dataset.theme = next;
			try {
				localStorage.setItem('prusik:theme', next);
			} catch {
				// ignore storage errors
			}
		}
	}
}

export const themeState = new ThemeState();
