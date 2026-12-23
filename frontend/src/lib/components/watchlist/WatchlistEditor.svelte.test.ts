import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import WatchlistEditor from './WatchlistEditor.svelte';

describe('WatchlistEditor', () => {
	it('validates input, rejects duplicates, toggles mode, adds/removes items, and saves', async () => {
		const onSave = vi.fn();

		render(WatchlistEditor, {
			props: {
				scope: 'server',
				watchlistMode: 'inherit',
				items: [],
				inheritedItems: [
					{
						runtime: 'docker',
						unitName: 'redis',
						displayName: 'Redis',
						enabled: true,
						source: 'group'
					}
				],
				canEdit: true,
				onSave
			}
		});

		expect(screen.getByTestId('watchlist-inherited-preview')).toBeInTheDocument();

		// Invalid name rejected inline.
		await fireEvent.input(screen.getByTestId('watchlist-unit-input'), {
			target: { value: 'nginx;rm -rf /' }
		});
		await fireEvent.click(screen.getByTestId('watchlist-add-btn'));
		expect(screen.getByTestId('watchlist-validation-error')).toBeInTheDocument();

		// Add valid item.
		await fireEvent.input(screen.getByTestId('watchlist-unit-input'), {
			target: { value: 'nginx.service' }
		});
		await fireEvent.input(screen.getByTestId('watchlist-display-input'), {
			target: { value: 'Nginx' }
		});
		await fireEvent.click(screen.getByTestId('watchlist-add-btn'));
		expect(screen.getByTestId('watchlist-item-row-0')).toHaveTextContent('Nginx');

		// Duplicate rejected.
		await fireEvent.input(screen.getByTestId('watchlist-unit-input'), {
			target: { value: 'nginx.service' }
		});
		await fireEvent.click(screen.getByTestId('watchlist-add-btn'));
		expect(screen.getByTestId('watchlist-validation-error')).toHaveTextContent('already');

		// Toggle override and save.
		await fireEvent.click(screen.getByTestId('watchlist-mode-override'));
		await fireEvent.click(screen.getByTestId('watchlist-save-btn'));

		expect(onSave).toHaveBeenCalledWith({
			watchlistMode: 'override',
			items: [
				{ runtime: 'systemd', unitName: 'nginx.service', displayName: 'Nginx', enabled: true }
			]
		});
	});

	it('supports group scope, toggling enabled, removing items, and rendering server errors', async () => {
		const onSave = vi.fn();
		render(WatchlistEditor, {
			props: {
				scope: 'group',
				items: [{ runtime: 'docker', unitName: 'redis', displayName: '', enabled: true }],
				canEdit: true,
				error: 'Save failed',
				onSave
			}
		});

		expect(screen.getByTestId('watchlist-save-error')).toHaveTextContent('Save failed');
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(screen.getByTestId('watchlist-save-btn'));
		expect(onSave).toHaveBeenCalledWith({
			watchlistMode: 'inherit',
			items: [{ runtime: 'docker', unitName: 'redis', displayName: '', enabled: false }]
		});

		await fireEvent.click(screen.getByTestId('watchlist-remove-0'));
		expect(screen.getByTestId('watchlist-editor-empty')).toBeInTheDocument();
	});
});
