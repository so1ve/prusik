<script lang="ts">
	import type { LanguageStat } from '#lib/knot/types.ts';

	interface Props {
		languages: LanguageStat[];
		variant: 'strip' | 'rail';
	}

	let { languages, variant }: Props = $props();
</script>

{#if variant === 'rail'}
	<div class="lang-bar is-rail" aria-hidden="true">
		{#each languages as lang (lang.name)}
			<div
				class="lang-seg"
				style="flex:{lang.pct} 1 0%;background:{lang.color};"
				title="{lang.name} {lang.pct}%"
			></div>
		{/each}
	</div>
	<ul class="rail-list">
		{#each languages as lang (lang.name)}
			<li class="rail-item">
				<span class="rail-left">
					<span class="lang-dot" style="background:{lang.color};"></span>
					<span class="lang-name truncate">{lang.name}</span>
				</span>
				<span class="rail-pct mono tabular">{lang.pct}%</span>
			</li>
		{/each}
	</ul>
{:else}
	<div class="lang-strip">
		<div class="strip-list">
			{#each languages as lang (lang.name)}
				<span class="strip-item">
					<span class="lang-dot" style="background:{lang.color};"></span>
					<span class="lang-name">{lang.name}</span>
					<span class="mono tabular">{lang.pct}%</span>
				</span>
			{/each}
		</div>
		<div class="lang-bar is-strip" aria-hidden="true">
			{#each languages as lang (lang.name)}
				<div
					class="lang-seg"
					style="flex:{lang.pct} 1 0%;background:{lang.color};"
					title="{lang.name} {lang.pct}%"
				></div>
			{/each}
		</div>
	</div>
{/if}

<style>
	.lang-bar {
		display: flex;
		border-radius: 999px;
		overflow: hidden;
		gap: 1.5px;
		background: var(--bg-inset);
	}
	.lang-bar.is-rail {
		height: 7px;
		width: 100%;
		margin-bottom: 12px;
	}
	.lang-bar.is-strip {
		display: none;
		height: 6px;
		width: 112px;
		flex-shrink: 0;
	}
	.lang-seg {
		min-width: 3px;
	}
	.lang-name {
		color: var(--fg-muted);
	}
	.rail-list {
		display: grid;
		grid-template-columns: repeat(2, minmax(0, 1fr));
		gap: 7px 14px;
	}
	.rail-item {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 6px;
		font-size: 12px;
		min-width: 0;
	}
	.rail-left {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		min-width: 0;
	}
	.rail-pct {
		font-size: 11.5px;
		color: var(--fg-subtle);
		flex-shrink: 0;
	}
	.lang-strip {
		flex-shrink: 0;
		padding: 10px 16px;
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		font-size: 12px;
		border-top: 1px solid var(--border-soft);
		color: var(--fg-subtle);
	}
	.strip-list {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 6px 12px;
	}
	.strip-item {
		display: inline-flex;
		align-items: center;
		gap: 6px;
	}
	@media (min-width: 640px) {
		.lang-bar.is-strip {
			display: flex;
		}
	}
</style>
