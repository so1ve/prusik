export class AsyncResource<T> {
	data = $state<T | undefined>(undefined);
	loading = $state(true);
	error = $state<string | null>(null);
	private tick = $state(0);

	constructor(
		load: () => Promise<T | undefined> | null,
		fallbackError = 'Failed to load.',
		options?: { keepPrevious?: boolean }
	) {
		$effect(() => {
			void this.tick;
			const pending = load();
			if (!pending) {
				this.data = undefined;
				this.loading = false;
				this.error = null;
				return;
			}
			let cancelled = false;
			if (!options?.keepPrevious) this.data = undefined;
			this.loading = true;
			this.error = null;
			pending
				.then((value) => {
					if (!cancelled) this.data = value;
				})
				.catch((err) => {
					if (!cancelled) {
						this.data = undefined;
						this.error = err instanceof Error ? err.message : fallbackError;
					}
				})
				.finally(() => {
					if (!cancelled) this.loading = false;
				});
			return () => {
				cancelled = true;
			};
		});
	}

	retry() {
		this.tick++;
	}
}

export class ReactiveLazy<T> {
	current = $state.raw<T | null>(null);
	private pending?: Promise<T>;
	private readonly loader: () => Promise<T>;

	constructor(loader: () => Promise<T>) {
		this.loader = loader;
	}

	load(): Promise<T> {
		if (this.current) return Promise.resolve(this.current);
		this.pending ??= this.loader()
			.then((value) => {
				this.current = value;
				return value;
			})
			.catch((err) => {
				this.pending = undefined;
				throw err;
			});
		return this.pending;
	}
}
