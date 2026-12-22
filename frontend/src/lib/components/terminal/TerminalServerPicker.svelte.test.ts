import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import TerminalServerPicker, { type PickerServer } from './TerminalServerPicker.svelte';

const baseServers: PickerServer[] = [
	{
		id: 1,
		name: 'app-01',
		hostname: '10.0.0.1',
		port: 22,
		status: 'online',
		groups: [],
		tags: []
	},
	{
		id: 2,
		name: 'bastion-hidden',
		hostname: '10.0.0.2',
		port: 22,
		status: 'online',
		groups: [],
		tags: [],
		hiddenFromFleet: true
	}
];

describe('TerminalServerPicker hiddenFromFleet', () => {
	it('hides hidden servers by default and shows them after toggling Show hidden (N)', async () => {
		render(TerminalServerPicker, {
			props: {
				servers: baseServers,
				tabs: [],
				open: true,
				onSelectServer: vi.fn()
			}
		});

		expect(screen.getByText('app-01')).toBeInTheDocument();
		expect(screen.queryByText('bastion-hidden')).not.toBeInTheDocument();

		const toggle = screen.getByTestId('picker-show-hidden-toggle');
		expect(toggle).toHaveTextContent('Show hidden (1)');
		await fireEvent.click(toggle);

		expect(screen.getByText('bastion-hidden')).toBeInTheDocument();
	});

	it('does not render Show hidden toggle when no server is hidden', () => {
		render(TerminalServerPicker, {
			props: {
				servers: [baseServers[0]],
				tabs: [],
				open: true,
				onSelectServer: vi.fn()
			}
		});

		expect(screen.queryByTestId('picker-show-hidden-toggle')).not.toBeInTheDocument();
	});
});
