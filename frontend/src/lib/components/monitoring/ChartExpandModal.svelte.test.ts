import { describe, expect, it, vi } from 'vitest';
import { createRawSnippet } from 'svelte';
import { fireEvent, render, screen, within } from '@testing-library/svelte';
import ChartExpandModal from './ChartExpandModal.svelte';

const sampleBody = createRawSnippet(() => ({
	render: () => '<div data-testid="expanded-chart-body">Chart canvas</div>',
	setup: () => {}
}));

describe('ChartExpandModal', () => {
	it('renders nothing when closed and renders dialog with title, subtitle, and children when open', () => {
		const onClose = vi.fn();
		const { rerender } = render(ChartExpandModal, {
			props: {
				open: false,
				title: 'CPU Usage',
				subtitle: 'Last 24h',
				onClose,
				children: sampleBody
			}
		});

		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByTestId('expanded-chart-body')).toBeNull();

		rerender({
			open: true,
			title: 'CPU Usage',
			subtitle: 'Last 24h',
			onClose,
			children: sampleBody
		});

		const dialog = screen.getByRole('dialog', { name: 'CPU Usage' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(screen.getByText('Last 24h')).toBeTruthy();
		expect(screen.getByTestId('expanded-chart-body')).toBeTruthy();
		expect(screen.queryByTestId('chart-expand-toolbar')).toBeNull();
	});

	it('calls onClose via Close button, Escape key, and backdrop click', async () => {
		const onClose = vi.fn();
		render(ChartExpandModal, {
			props: {
				open: true,
				title: 'Memory Usage',
				onClose,
				children: sampleBody
			}
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Close expanded chart' }));
		expect(onClose).toHaveBeenCalledTimes(1);

		await fireEvent.keyDown(window, { key: 'Escape' });
		expect(onClose).toHaveBeenCalledTimes(2);

		await fireEvent.click(screen.getByTestId('chart-expand-modal-root'));
		expect(onClose).toHaveBeenCalledTimes(3);
	});

	it('renders range buttons with aria-pressed state and triggers onSelectRange', async () => {
		const onSelectRange = vi.fn();
		render(ChartExpandModal, {
			props: {
				open: true,
				title: 'Network Throughput',
				onClose: vi.fn(),
				ranges: [
					{ value: '1h', label: '1H' },
					{ value: '24h', label: '24H' },
					{ value: '7d', label: '7D' }
				],
				selectedRange: '24h',
				onSelectRange,
				children: sampleBody
			}
		});

		const rangeGroup = screen.getByRole('group', { name: 'Time range' });
		const btn1h = within(rangeGroup).getByRole('button', { name: '1H' });
		const btn24h = within(rangeGroup).getByRole('button', { name: '24H' });
		const btn7d = within(rangeGroup).getByRole('button', { name: '7D' });

		expect(btn1h).toHaveAttribute('aria-pressed', 'false');
		expect(btn24h).toHaveAttribute('aria-pressed', 'true');
		expect(btn7d).toHaveAttribute('aria-pressed', 'false');

		await fireEvent.click(btn7d);
		expect(onSelectRange).toHaveBeenCalledWith('7d');
	});

	it('renders series legend chips with aria-pressed state and triggers onToggleSeries', async () => {
		const onToggleSeries = vi.fn();
		render(ChartExpandModal, {
			props: {
				open: true,
				title: 'CPU & Load',
				onClose: vi.fn(),
				series: [
					{ key: 'avg', label: 'Average', colorClass: 'bg-sky-500', visible: true },
					{ key: 'peak', label: 'Peak', colorClass: 'bg-amber-500', visible: false }
				],
				onToggleSeries,
				children: sampleBody
			}
		});

		const seriesGroup = screen.getByRole('group', { name: 'Chart series' });
		const avgChip = within(seriesGroup).getByRole('button', { name: 'Average' });
		const peakChip = within(seriesGroup).getByRole('button', { name: 'Peak' });

		expect(avgChip).toHaveAttribute('aria-pressed', 'true');
		expect(peakChip).toHaveAttribute('aria-pressed', 'false');
		expect(peakChip.className).toContain('line-through');

		await fireEvent.click(peakChip);
		expect(onToggleSeries).toHaveBeenCalledWith('peak');
	});
});
