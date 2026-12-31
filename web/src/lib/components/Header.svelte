<script lang="ts">
	import { page } from '$app/state';
	import { Moon, Search, Sun } from '@lucide/svelte';
	import PrusikLogo from '#lib/components/PrusikLogo.svelte';
	import { instanceState } from '#lib/state/instance.svelte.ts';
	import { themeState } from '#lib/state/theme.svelte.ts';
	import { uiState } from '#lib/state/ui.svelte.ts';
	import { ownerHref, repoHref } from '#lib/utils/format.ts';

	let host = $derived(instanceState.info.host);
	let owner = $derived(page.params.owner);
	let repo = $derived(page.params.repo);
	let toggled = $state(false);

	function handleToggleTheme() {
		toggled = true;
		themeState.toggle();
	}
</script>

<header class="site-header vt-header">
	<div class="container header-inner">
		<nav class="crumbs" aria-label="Breadcrumb">
			<a href="/" class="brand">
				<PrusikLogo size={18} />
				<span class="brand-host truncate">{host}</span>
			</a>

			{#if owner}
				<span class="sep">/</span>
				<a
					href={ownerHref(owner)}
					class="crumb truncate hover-underline {repo ? 'crumb-owner-with-repo' : 'crumb-current'}"
				>
					{owner}
				</a>
			{/if}

			{#if owner && repo}
				<span class="sep sep-desktop">/</span>
				<a href={repoHref(owner, repo)} class="crumb crumb-current truncate hover-underline">
					{repo}
				</a>
			{/if}
		</nav>

		<div class="actions">
			<button type="button" onclick={() => (uiState.cmdOpen = true)} class="search-btn">
				<Search size={13.5} strokeWidth={1.8} />
				<span class="search-label">Search</span>
				<kbd class="kbd mono header-kbd">⌘K</kbd>
			</button>
			<button
				type="button"
				onclick={handleToggleTheme}
				class="ctrl ctrl-icon-md theme-btn"
				aria-label="Toggle theme"
				title="Toggle theme"
			>
				{#key themeState.current}
					<span class="theme-icon {toggled ? 'spin-in' : ''}">
						{#if themeState.current === 'dark'}
							<Sun size={15} strokeWidth={1.75} />
						{:else}
							<Moon size={15} strokeWidth={1.75} />
						{/if}
					</span>
				{/key}
			</button>
		</div>
	</div>
</header>

<style>
	.site-header {
		position: sticky;
		top: 0;
		z-index: 30;
		background: color-mix(in srgb, var(--bg-canvas) 86%, transparent);
		backdrop-filter: blur(10px);
		border-bottom: 1px solid var(--border);
	}
	.header-inner {
		height: 48px;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
	}
	.crumbs {
		display: flex;
		align-items: center;
		gap: 8px;
		min-width: 0;
		font-size: 13.5px;
	}
	.brand {
		display: inline-flex;
		align-items: center;
		gap: 8px;
		font-weight: 500;
		min-width: 0;
		color: var(--fg);
		transition: opacity 140ms ease;
	}
	.brand:hover {
		opacity: 0.75;
	}
	.brand-host {
		letter-spacing: -0.01em;
	}
	.sep {
		color: var(--fg-faint);
	}
	.sep-desktop {
		display: none;
	}
	.crumb {
		color: var(--fg-muted);
	}
	.crumb-owner-with-repo {
		display: none;
	}
	.crumb-current {
		color: var(--fg);
		font-weight: 500;
	}
	.actions {
		display: flex;
		align-items: center;
		gap: 8px;
		flex-shrink: 0;
	}
	.search-btn {
		display: inline-flex;
		align-items: center;
		gap: 8px;
		height: 32px;
		padding: 0 7px 0 10px;
		border-radius: 7px;
		font-size: 12px;
		color: var(--fg-muted);
		background: var(--bg-well);
		border: 1px solid var(--border);
		box-shadow: var(--shadow-well);
		cursor: pointer;
		transition:
			background-color 130ms ease,
			border-color 130ms ease,
			color 130ms ease,
			box-shadow 130ms ease;
	}
	.search-btn:hover {
		background: var(--bg-sheet);
		border-color: var(--border-ctrl-hover);
		color: var(--fg);
	}
	.search-btn:active {
		transform: translateY(0.5px);
	}
	.search-label {
		display: none;
		padding-right: 10px;
	}
	.header-kbd {
		height: 20px;
		font-size: 10.5px;
	}
	.theme-btn {
		color: var(--fg-muted);
	}
	.theme-btn:hover {
		color: var(--fg);
	}
	.theme-icon {
		display: inline-flex;
	}
	.theme-icon.spin-in {
		animation: themeSpinIn 200ms cubic-bezier(0.16, 1, 0.3, 1) both;
	}
	@keyframes themeSpinIn {
		from {
			opacity: 0.25;
			transform: rotate(-28deg) scale(0.85);
		}
		to {
			opacity: 1;
			transform: rotate(0deg) scale(1);
		}
	}
	@media (min-width: 640px) {
		.sep-desktop,
		.crumb-owner-with-repo,
		.search-label {
			display: inline;
		}
	}
</style>
