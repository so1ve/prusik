<script lang="ts">
	import { Popover } from 'bits-ui';
	import { ShieldAlert, ShieldCheck, ShieldX } from '@lucide/svelte';
	import type { CommitSignature } from '#lib/knot/types.ts';
	import CopyButton from './CopyButton.svelte';

	interface Props {
		signature?: CommitSignature;
		compact?: boolean;
	}

	let { signature, compact = false }: Props = $props();
	let open = $state(false);
	let contentEl = $state<HTMLElement | null>(null);

	let statusLabel = $derived(
		signature?.status === 'verified'
			? 'Verified'
			: signature?.status === 'invalid'
				? 'Invalid'
				: 'Unverified'
	);

	let formatLabel = $derived(signature?.format === 'gpg' ? 'GPG' : 'SSH');

	function handleOpenAutoFocus(e: Event) {
		e.preventDefault();
		contentEl?.focus({ preventScroll: true });
	}
</script>

{#if signature}
	<Popover.Root bind:open>
		<Popover.Trigger
			type="button"
			onclick={(e) => e.stopPropagation()}
			aria-label="{statusLabel} {formatLabel} signature"
			title="{statusLabel} {formatLabel} signature"
			class="sig-badge is-{signature.status} {compact ? 'is-compact' : ''}"
		>
			{#if signature.status === 'verified'}
				<ShieldCheck size={compact ? 12 : 12.5} strokeWidth={2} />
			{:else if signature.status === 'invalid'}
				<ShieldX size={compact ? 12 : 12.5} strokeWidth={2} />
			{:else}
				<ShieldAlert size={compact ? 12 : 12.5} strokeWidth={2} />
			{/if}
			{#if !compact}
				<span>{statusLabel}</span>
			{/if}
		</Popover.Trigger>

		<Popover.Portal>
			<Popover.Content
				bind:ref={contentEl}
				side="bottom"
				align="end"
				sideOffset={6}
				onOpenAutoFocus={handleOpenAutoFocus}
				onclick={(e) => e.stopPropagation()}
				class="bits-pop sig-pop"
			>
				<div class="sig-head">
					<span class="sig-status is-{signature.status}">
						{#if signature.status === 'verified'}
							<ShieldCheck size={14} strokeWidth={2} />
						{:else if signature.status === 'invalid'}
							<ShieldX size={14} strokeWidth={2} />
						{:else}
							<ShieldAlert size={14} strokeWidth={2} />
						{/if}
						<span>{statusLabel}</span>
					</span>
					<span class="sig-format mono">{formatLabel}</span>
				</div>

				{#if signature.signerDid || signature.keyFingerprint || signature.reason}
					<div class="sig-body">
						{#if signature.signerDid}
							<div class="sig-field">
								<span class="sig-label">Signer</span>
								<a
									href="/{encodeURIComponent(signature.signerDid)}"
									onclick={() => (open = false)}
									class="sig-val mono subtle-link truncate"
								>
									{signature.signerDid}
								</a>
							</div>
						{/if}

						{#if signature.keyFingerprint}
							<div class="sig-field">
								<span class="sig-label">Key</span>
								<div class="sig-key-row">
									<span class="sig-val sig-fp mono truncate">{signature.keyFingerprint}</span>
									<CopyButton
										text={signature.keyFingerprint}
										label="Copy key fingerprint"
										variant="ghost"
										size="xs"
										iconOnly
									/>
								</div>
							</div>
						{/if}

						{#if signature.reason}
							<p class="sig-reason">{signature.reason}</p>
						{/if}
					</div>
				{/if}
			</Popover.Content>
		</Popover.Portal>
	</Popover.Root>
{/if}

<style>
	:global(.sig-badge) {
		display: inline-flex;
		align-items: center;
		gap: 4px;
		height: 24px;
		padding: 0 8px;
		border-radius: 999px;
		font-family: var(--font-sans);
		font-size: 11px;
		font-weight: 500;
		line-height: 1;
		border: 1px solid transparent;
		cursor: pointer;
		flex-shrink: 0;
		transition:
			background-color 120ms ease,
			border-color 120ms ease,
			color 120ms ease;
	}
	:global(.sig-badge.is-compact) {
		width: 22px;
		height: 22px;
		padding: 0;
		justify-content: center;
	}
	:global(.sig-badge.is-verified) {
		color: var(--ok);
		background: var(--ok-bg);
		border-color: color-mix(in srgb, var(--ok) 28%, transparent);
	}
	:global(.sig-badge.is-verified:hover) {
		border-color: color-mix(in srgb, var(--ok) 52%, transparent);
	}
	:global(.sig-badge.is-unverified) {
		color: var(--fg-muted);
		background: var(--bg-well);
		border-color: var(--border);
	}
	:global(.sig-badge.is-unverified:hover) {
		color: var(--fg);
		border-color: var(--border-strong);
	}
	:global(.sig-badge.is-invalid) {
		color: var(--danger);
		background: var(--danger-bg);
		border-color: color-mix(in srgb, var(--danger) 30%, transparent);
	}
	:global(.sig-badge.is-invalid:hover) {
		border-color: color-mix(in srgb, var(--danger) 55%, transparent);
	}
	:global(.sig-pop) {
		width: 300px;
		max-width: calc(100vw - 32px);
		overflow: hidden;
	}
	.sig-head {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 8px;
		padding: 10px 12px;
		border-bottom: 1px solid var(--border-soft);
	}
	.sig-status {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		font-size: 12.5px;
		font-weight: 550;
	}
	.sig-status.is-verified {
		color: var(--ok);
	}
	.sig-status.is-unverified {
		color: var(--fg);
	}
	.sig-status.is-invalid {
		color: var(--danger);
	}
	.sig-format {
		font-size: 10.5px;
		padding: 2px 6px;
		border-radius: 4px;
		background: var(--bg-well);
		border: 1px solid var(--border);
		color: var(--fg-muted);
	}
	.sig-body {
		padding: 10px 12px;
		display: flex;
		flex-direction: column;
		gap: 8px;
	}
	.sig-field {
		display: flex;
		flex-direction: column;
		gap: 2px;
		min-width: 0;
	}
	.sig-label {
		font-size: 11px;
		color: var(--fg-subtle);
	}
	.sig-key-row {
		display: flex;
		align-items: center;
		gap: 4px;
		min-width: 0;
	}
	.sig-val {
		font-size: 11.5px;
		color: var(--fg);
		min-width: 0;
	}
	.sig-fp {
		flex: 1;
	}
	.sig-reason {
		font-size: 11.5px;
		line-height: 1.45;
		color: var(--fg-muted);
	}
</style>
