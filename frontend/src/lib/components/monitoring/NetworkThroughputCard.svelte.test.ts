import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/svelte';
import NetworkThroughputCard from './NetworkThroughputCard.svelte';

function makePoint(rxErr: number, txErr: number) {
	return {
		timestamp: '2026-12-18T01:00:00Z',
		sampleCount: 1,
		status: 'online' as const,
		cpuPercentAvg: null,
		cpuPercentMax: null,
		memoryPercentAvg: null,
		memoryPercentMax: null,
		diskPercentAvg: null,
		diskPercentMax: null,
		load1Avg: null,
		load1Max: null,
		latencyMsAvg: null,
		latencyMsMax: null,
		netRxBpsAvg: 1024,
		netRxBpsMax: 2048,
		netTxBpsAvg: 512,
		netTxBpsMax: 1024,
		netRxErrorsSum: rxErr,
		netTxErrorsSum: txErr
	};
}

describe('NetworkThroughputCard', () => {
	it('formats compact K/M error counts with exact tooltip on network-errors-badge', () => {
		const { rerender } = render(NetworkThroughputCard, {
			points: [makePoint(1000, 250)],
			netInterface: 'eth0',
			alerts: [],
			from: '2026-12-18T00:00:00Z',
			to: '2026-12-18T01:00:00Z'
		});

		const badgeK = screen.getByTestId('network-errors-badge');
		expect(badgeK).toHaveTextContent('1.25K errors');
		expect(badgeK).toHaveAttribute('title', '1,250 physical interface errors in selected range');

		rerender({
			points: [makePoint(73_600_000, 0)],
			netInterface: 'eth0'
		});

		const badgeM = screen.getByTestId('network-errors-badge');
		expect(badgeM).toHaveTextContent('73.6M errors');
		expect(badgeM).toHaveAttribute('title', '73,600,000 physical interface errors in selected range');
	});
});
