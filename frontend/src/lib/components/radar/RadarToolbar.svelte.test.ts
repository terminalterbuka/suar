import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import RadarToolbar from './RadarToolbar.svelte';

const baseProps = {
	groups: [
		{ id: 1, name: 'Core' },
		{ id: 2, name: 'Edge' }
	],
	summary: { total: 10, online: 6, warning: 2, offline: 1, paused: 0, unknown: 1 },
	groupId: null,
	ringMode: 'latency' as const,
	statusFilter: 'all' as const,
	labelMode: 'auto' as const,
	paused: false,
	zoom: 1,
	isFullscreen: false
};

describe('RadarToolbar', () => {
	it('triggers callbacks for group, ring mode, status, and label dropdowns', async () => {
		const onGroupChange = vi.fn();
		const onRingModeChange = vi.fn();
		const onStatusFilterChange = vi.fn();
		const onLabelModeChange = vi.fn();

		render(RadarToolbar, {
			props: {
				...baseProps,
				onGroupChange,
				onRingModeChange,
				onStatusFilterChange,
				onLabelModeChange
			}
		});

		await fireEvent.change(screen.getByTestId('radar-group-select'), { target: { value: '2' } });
		expect(onGroupChange).toHaveBeenCalledWith(2);

		await fireEvent.change(screen.getByTestId('radar-ring-select'), {
			target: { value: 'pressure' }
		});
		expect(onRingModeChange).toHaveBeenCalledWith('pressure');

		await fireEvent.change(screen.getByTestId('radar-status-select'), {
			target: { value: 'issues' }
		});
		expect(onStatusFilterChange).toHaveBeenCalledWith('issues');

		await fireEvent.change(screen.getByTestId('radar-label-select'), { target: { value: 'off' } });
		expect(onLabelModeChange).toHaveBeenCalledWith('off');
	});

	it('toggles status filter when clicking summary pill counts', async () => {
		const onStatusFilterChange = vi.fn();
		const { rerender } = render(RadarToolbar, {
			props: { ...baseProps, onStatusFilterChange }
		});

		expect(screen.getByTestId('radar-summary-unknown')).toHaveTextContent('1 Unknown');

		await fireEvent.click(screen.getByTestId('radar-summary-warning'));
		expect(onStatusFilterChange).toHaveBeenCalledWith('warning');

		await rerender({ ...baseProps, statusFilter: 'warning', onStatusFilterChange });
		await fireEvent.click(screen.getByTestId('radar-summary-warning'));
		expect(onStatusFilterChange).toHaveBeenLastCalledWith('all');
	});

	it('triggers live/pause, zoom controls, reset, and NOC fullscreen', async () => {
		const onTogglePaused = vi.fn();
		const onZoomIn = vi.fn();
		const onZoomOut = vi.fn();
		const onResetView = vi.fn();
		const onToggleFullscreen = vi.fn();

		render(RadarToolbar, {
			props: {
				...baseProps,
				zoom: 1.25,
				onTogglePaused,
				onZoomIn,
				onZoomOut,
				onResetView,
				onToggleFullscreen
			}
		});

		expect(screen.getByTestId('radar-zoom-value')).toHaveTextContent('125%');

		await fireEvent.click(screen.getByTestId('radar-live-toggle'));
		expect(onTogglePaused).toHaveBeenCalledTimes(1);

		await fireEvent.click(screen.getByTestId('radar-zoom-in'));
		expect(onZoomIn).toHaveBeenCalledTimes(1);

		await fireEvent.click(screen.getByTestId('radar-zoom-out'));
		expect(onZoomOut).toHaveBeenCalledTimes(1);

		await fireEvent.click(screen.getByTestId('radar-zoom-reset'));
		expect(onResetView).toHaveBeenCalledTimes(1);

		await fireEvent.click(screen.getByTestId('radar-fullscreen-toggle'));
		expect(onToggleFullscreen).toHaveBeenCalledTimes(1);
	});
});
