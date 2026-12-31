import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';
import { materialIconsPlugin } from './plugins/material-icons.ts';

export default defineConfig({
	plugins: [
		materialIconsPlugin(),
		sveltekit({
			adapter: adapter({
				fallback: 'index.html'
			})
		})
	]
});
