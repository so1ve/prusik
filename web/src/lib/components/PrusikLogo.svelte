<script lang="ts">
	interface Props {
		size?: number;
		mono?: boolean;
		class?: string;
	}

	let { size = 18, mono = false, class: className = '' }: Props = $props();
</script>

<svg
	width={size}
	height={size}
	viewBox="0 0 64 64"
	fill="none"
	class="prusik-mark {mono ? 'is-mono' : ''} {className}"
	aria-hidden="true"
>
	<path
		class="jaw"
		d="M11.5 45.96V17.3a5.5 5.5 0 0 1 4.17-5.34l4.65-1.16a2.2 2.2 0 0 1 2.73 2.14v9.5a10.7 10.7 0 0 0 3.13 7.56L34 37.82a5.3 5.3 0 0 1 1.55 3.74v3.72a2.2 2.2 0 0 1-1.67 2.14l-15.55 3.87a5.5 5.5 0 0 1-6.83-5.33Z"
	/>
	<path
		class="coil"
		d="M40.95 51.06v-9.5a10.7 10.7 0 0 0-3.13-7.56L30 26.18a5.3 5.3 0 0 1-1.55-3.74v-3.72a2.2 2.2 0 0 1 1.67-2.14h.03L52.5 38.93v7.77a5.5 5.5 0 0 1-4.17 5.34l-4.65 1.16a2.2 2.2 0 0 1-2.73-2.14Z"
	/>
	<path class="coil" d="M32.75 15.93l6.68-1.67L52.5 27.33v8.34L32.75 15.93Z" />
	<path class="coil" d="M42.04 13.61l3.63-.9a5.5 5.5 0 0 1 6.83 5.33v6.03L42.04 13.61Z" />
</svg>

<style>
	.prusik-mark {
		flex-shrink: 0;
	}
	.jaw {
		fill: var(--brand-jaw);
	}
	.coil {
		fill: var(--brand-coil);
	}
	.is-mono .jaw,
	.is-mono .coil {
		fill: currentColor;
	}
</style>
