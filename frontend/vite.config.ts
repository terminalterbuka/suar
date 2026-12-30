import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';
import tailwindcss from '@tailwindcss/vite';
import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';

export default defineConfig({
	resolve: {
		alias: {
			$lib: fileURLToPath(new URL('./src/lib', import.meta.url))
		}
	},
	plugins: [
		tailwindcss(),
		sveltekit({
			compilerOptions: {
				// Force runes mode for the project, except for libraries. Can be removed in svelte 6.
				runes: ({ filename }) => filename.split(/[/\\]/).includes('node_modules') ? undefined : true
			},

			// Static SPA build served by the Go backend (SUAR_WEB_DIR).
			adapter: adapter({ fallback: 'index.html' }),

			// Build-time CSP with per-build script hashes (layer 1; Go middleware adds
			// frame-ancestors/object-src/base-uri headers without conflicting script-src).
			csp: {
				mode: 'hash',
				directives: {
					'default-src': ['self'],
					'script-src': ['self'],
					'style-src': ['self', 'unsafe-inline'],
					'connect-src': ['self', 'ws:', 'wss:'],
					'img-src': ['self', 'data:', 'blob:'],
					'font-src': ['self', 'data:'],
					'object-src': ['none'],
					'base-uri': ['self'],
					'form-action': ['self']
				}
			}
		})
	],
	server: {
		// In development the Go backend runs separately; proxy API calls to it.
		proxy: {
			'/api': {
				target: process.env.SUAR_API_URL ?? 'http://localhost:8080',
				// The terminal route is a WebSocket upgrade. No changeOrigin:
				// the dev origin gate requires the Origin host to equal the
				// request Host, and rewriting it would break the check.
				ws: true
			}
		}
	},
	test: {
		expect: { requireAssertions: true },
		coverage: {
			provider: 'v8',
			reporter: ['lcov', 'text-summary'],
			reportsDirectory: './coverage'
		},
		projects: [
			{
				extends: './vite.config.ts',
				test: {
					name: 'server',
					environment: 'node',
					include: ['src/**/*.{test,spec}.{js,ts}'],
					exclude: ['src/**/*.svelte.{test,spec}.{js,ts}']
				}
			},
			{
				extends: './vite.config.ts',
				resolve: {
					// Compile components for the browser even under vitest.
					conditions: ['browser']
				},
				test: {
					name: 'client',
					globals: true, // lets @testing-library/svelte auto-cleanup after each test
					environment: 'jsdom',
					include: ['src/**/*.svelte.{test,spec}.{js,ts}'],
					setupFiles: ['src/test-setup.ts']
				}
			}
		]
	}
});
