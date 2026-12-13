<div
	aria-hidden="true"
	data-testid="login-beacon-backdrop"
	class="pointer-events-none fixed inset-0 overflow-hidden select-none"
>
	<!-- Subtle technical grid -->
	<svg class="absolute inset-0 h-full w-full text-foreground/[0.045] dark:text-foreground/[0.055]" xmlns="http://www.w3.org/2000/svg">
		<defs>
			<pattern id="suar-login-grid" width="48" height="48" patternUnits="userSpaceOnUse">
				<path d="M 48 0 L 0 0 0 48" fill="none" stroke="currentColor" stroke-width="1" />
			</pattern>
			<radialGradient id="suar-login-vignette" cx="50%" cy="42%" r="65%">
				<stop offset="0%" stop-color="white" stop-opacity="1" />
				<stop offset="100%" stop-color="white" stop-opacity="0" />
			</radialGradient>
			<mask id="suar-grid-mask">
				<rect width="100%" height="100%" fill="url(#suar-login-vignette)" />
			</mask>
		</defs>
		<rect width="100%" height="100%" fill="url(#suar-login-grid)" mask="url(#suar-grid-mask)" />
	</svg>

	<!-- Concentric Suar beacon waves + subtle lighthouse sweep centered behind the card -->
	<div class="absolute inset-0 flex items-center justify-center">
		<svg
			viewBox="0 0 800 800"
			class="h-[760px] w-[760px] max-w-none text-foreground/15 dark:text-sky-400/20"
			xmlns="http://www.w3.org/2000/svg"
		>
			<defs>
				<radialGradient id="suar-beacon-glow" cx="50%" cy="50%" r="50%">
					<stop offset="0%" stop-color="currentColor" stop-opacity="0.22" />
					<stop offset="60%" stop-color="currentColor" stop-opacity="0.04" />
					<stop offset="100%" stop-color="currentColor" stop-opacity="0" />
				</radialGradient>
				<linearGradient id="suar-beam-grad" x1="50%" y1="50%" x2="100%" y2="20%">
					<stop offset="0%" stop-color="currentColor" stop-opacity="0.16" />
					<stop offset="100%" stop-color="currentColor" stop-opacity="0" />
				</linearGradient>
			</defs>

			<circle cx="400" cy="400" r="320" fill="url(#suar-beacon-glow)" />

			<!-- Static guide rings -->
			<circle cx="400" cy="400" r="140" fill="none" stroke="currentColor" stroke-width="1" stroke-dasharray="4 6" opacity="0.45" />
			<circle cx="400" cy="400" r="240" fill="none" stroke="currentColor" stroke-width="1" opacity="0.3" />
			<circle cx="400" cy="400" r="340" fill="none" stroke="currentColor" stroke-width="1" opacity="0.18" />

			<!-- Animated expanding signal waves -->
			<circle cx="400" cy="400" r="120" fill="none" stroke="currentColor" stroke-width="1.25" class="suar-beacon-ring suar-beacon-ring-1" />
			<circle cx="400" cy="400" r="120" fill="none" stroke="currentColor" stroke-width="1.25" class="suar-beacon-ring suar-beacon-ring-2" />
			<circle cx="400" cy="400" r="120" fill="none" stroke="currentColor" stroke-width="1.25" class="suar-beacon-ring suar-beacon-ring-3" />

			<!-- Gentle lighthouse beam sweep -->
			<g class="suar-beacon-sweep">
				<path d="M400 400 L760 220 A400 400 0 0 1 785 370 Z" fill="url(#suar-beam-grad)" />
			</g>
		</svg>
	</div>
</div>

<style>
	.suar-beacon-ring {
		transform-origin: 400px 400px;
		animation: suar-beacon-pulse 7.5s cubic-bezier(0.22, 0.61, 0.36, 1) infinite;
	}

	.suar-beacon-ring-2 {
		animation-delay: 2.5s;
	}

	.suar-beacon-ring-3 {
		animation-delay: 5s;
	}

	.suar-beacon-sweep {
		transform-origin: 400px 400px;
		animation: suar-beacon-rotate 28s linear infinite;
	}

	@keyframes suar-beacon-pulse {
		0% {
			transform: scale(0.85);
			opacity: 0;
		}
		15% {
			opacity: 0.55;
		}
		100% {
			transform: scale(3);
			opacity: 0;
		}
	}

	@keyframes suar-beacon-rotate {
		from {
			transform: rotate(0deg);
		}
		to {
			transform: rotate(360deg);
		}
	}

	@media (prefers-reduced-motion: reduce) {
		.suar-beacon-ring,
		.suar-beacon-sweep {
			animation: none !important;
		}
		.suar-beacon-ring {
			opacity: 0.25;
		}
	}
</style>
