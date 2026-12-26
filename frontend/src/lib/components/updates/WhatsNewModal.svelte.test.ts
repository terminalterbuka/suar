import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import type { ReleaseNotesResponse } from '$lib/api/updates';
import WhatsNewModal from './WhatsNewModal.svelte';

const sampleNotes: ReleaseNotesResponse = {
	currentVersion: '2.8.1',
	lastSeenVersion: '2.8.0',
	hasUnseen: true,
	current: {
		version: '2.8.1',
		date: '2026-12-25',
		title: 'Security Hardening & UI Precision',
		highlights: [
			{ category: 'Security', text: 'Escaped literal <script>alert(1)</script> safely.' },
			{ category: 'Performance', text: 'Faster backend test pool.' },
			{ category: 'UI & UX', text: 'New 4-tab Server Detail layout.' },
			{ category: 'Other', text: 'General maintenance updates.' }
		]
	},
	releases: [
		{
			version: '2.8.1',
			date: '2026-12-25',
			title: 'Security Hardening & UI Precision',
			highlights: [
				{ category: 'Security', text: 'Escaped literal <script>alert(1)</script> safely.' }
			]
		},
		{
			version: '2.8.0',
			date: '2026-12-24',
			title: 'Network Exposure & Firewall Posture',
			highlights: [{ category: 'Features', text: 'Agentless socket & firewall tracking.' }]
		}
	]
};

describe('WhatsNewModal', () => {
	it('renders inside ModalShell dialog with plain-text highlights, previous releases, and safe GitHub link', async () => {
		const onClose = vi.fn();
		const { container } = render(WhatsNewModal, {
			props: { open: true, releaseNotes: sampleNotes, onClose }
		});

		const dialog = screen.getByRole('dialog');
		expect(dialog).toBeTruthy();
		expect(screen.getByTestId('whats-new-current-version')).toHaveTextContent('v2.8.1');
		expect(screen.getByText('2026-12-25')).toBeTruthy();
		expect(screen.getByText('Security Hardening & UI Precision')).toBeTruthy();

		// Literal <script> text is escaped as plain text (zero script elements injected).
		expect(container.querySelector('script')).toBeNull();
		expect(screen.getByText('Escaped literal <script>alert(1)</script> safely.')).toBeTruthy();

		// Previous release rendered cleanly.
		expect(screen.getByTestId('whats-new-previous')).toHaveTextContent('v2.8.0');
		expect(screen.getByText('Agentless socket & firewall tracking.')).toBeTruthy();

		// Safe GitHub link attributes.
		const ghLink = screen.getByTestId('whats-new-github-link');
		expect(ghLink).toHaveAttribute('target', '_blank');
		expect(ghLink).toHaveAttribute('rel', 'noopener noreferrer');
		expect(ghLink.getAttribute('href')).toMatch(/^https:\/\/github\.com\//);

		await fireEvent.click(screen.getByTestId('whats-new-close-btn'));
		expect(onClose).toHaveBeenCalledTimes(1);
	});

	it('renders loading and empty states calmly', () => {
		const r1 = render(WhatsNewModal, {
			props: { open: true, releaseNotes: null, loading: true, onClose: vi.fn() }
		});
		expect(screen.getByTestId('whats-new-loading')).toHaveTextContent('Loading release notes');
		r1.unmount();

		render(WhatsNewModal, {
			props: { open: true, releaseNotes: null, loading: false, onClose: vi.fn() }
		});
		expect(screen.getByTestId('whats-new-empty')).toHaveTextContent(
			'No release notes available for this build.'
		);
	});
});
