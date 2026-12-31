<script lang="ts">
	import PrusikLogo from '#lib/components/PrusikLogo.svelte';
	import { instanceState } from '#lib/state/instance.svelte.ts';

	let instance = $derived(instanceState.info);
</script>

<footer class="site-footer">
	<div class="container">
		<div class="footer-inner">
			<div class="footer-brand">
				<a href="/" class="subtle-link host-link">
					<PrusikLogo size={15} mono />
					<span>{instance.host}</span>
				</a>
				<a
					href="https://tangled.org/so1ve.dev/prusik"
					target="_blank"
					rel="noopener noreferrer"
					class="subtle-link mono"
				>
					prusik{instance.version ? ` ${instance.version}` : ''}
				</a>
			</div>

			{#if instance.footerLinks.length > 0}
				<nav class="footer-links" aria-label="Footer">
					{#each instance.footerLinks as link (link.label)}
						{#if link.external}
							<a href={link.href} target="_blank" rel="noopener noreferrer" class="subtle-link">
								{link.label}
							</a>
						{:else}
							<a href={link.href} class="subtle-link">{link.label}</a>
						{/if}
					{/each}
				</nav>
			{/if}
		</div>
	</div>
</footer>

<style>
	.site-footer {
		margin-top: auto;
	}
	.footer-inner {
		padding: 20px 0;
		display: flex;
		flex-direction: column;
		justify-content: space-between;
		gap: 10px;
		font-size: 12px;
		border-top: 1px solid var(--border-soft);
		color: var(--fg-subtle);
	}
	.footer-brand {
		display: flex;
		align-items: center;
		gap: 14px;
		min-width: 0;
	}
	.host-link {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		font-weight: 500;
		color: var(--fg-muted);
	}
	.footer-links {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 4px 16px;
	}
	@media (min-width: 640px) {
		.footer-inner {
			flex-direction: row;
			align-items: center;
		}
	}
</style>
