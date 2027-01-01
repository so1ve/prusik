class UiState {
	cmdOpen = $state(false);
	sidebarMode = $state<'auto' | 'open' | 'closed'>('auto');
	expandedDirs = $state<Record<string, boolean>>({});
	selectedRefByRepo = $state<Record<string, string>>({});

	getRef(repoId: string, fallback: string): string {
		return this.selectedRefByRepo[repoId] ?? fallback;
	}

	setRef(repoId: string, ref: string) {
		this.selectedRefByRepo[repoId] = ref;
	}

	isSidebarOpen(inFileView: boolean): boolean {
		return this.sidebarMode === 'open' || (this.sidebarMode === 'auto' && inFileView);
	}

	toggleSidebar(inFileView: boolean) {
		this.sidebarMode = this.isSidebarOpen(inFileView) ? 'closed' : 'open';
	}

	private dirKey(repoId: string, path: string): string {
		return `${repoId}:${path}`;
	}

	isExpanded(repoId: string, path: string): boolean {
		return !!this.expandedDirs[this.dirKey(repoId, path)];
	}

	toggleDir(repoId: string, path: string) {
		const key = this.dirKey(repoId, path);
		this.expandedDirs[key] = !this.expandedDirs[key];
	}

	expandParents(repoId: string, path: string) {
		const parts = path.split('/').filter(Boolean);
		let acc = '';
		for (let i = 0; i < parts.length - 1; i++) {
			acc = acc ? `${acc}/${parts[i]}` : parts[i];
			const key = this.dirKey(repoId, acc);
			if (!this.expandedDirs[key]) {
				this.expandedDirs[key] = true;
			}
		}
	}
}

export const uiState = new UiState();

export class TabState<T extends string> {
	current: T;
	switched = $state(false);
	private visited = $state<Record<string, boolean>>({});
	private readonly initial: T;

	constructor(initial: T) {
		this.initial = initial;
		this.current = $state(initial);
		this.visited = { [initial]: true };
	}

	select = (next: T) => {
		if (next === this.current) return;

		this.switched = true;
		this.current = next;
		this.visited[next] = true;
	};

	hasVisited(tab: T): boolean {
		return !!this.visited[tab];
	}

	reset() {
		this.current = this.initial;
		this.switched = false;
		this.visited = { [this.initial]: true };
	}
}
