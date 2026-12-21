import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';

vi.mock('$lib/terminal/TerminalView.svelte', async () => {
	return {
		default: function MockTerminalView() {
			return {};
		}
	};
});

import TerminalSession from './TerminalSession.svelte';

describe('TerminalSession', () => {
	it('renders with optional header, reconnect, and disconnect controls', async () => {
		const onStatusChange = vi.fn();
		render(TerminalSession, {
			props: {
				serverId: 7,
				serverName: 'app-01',
				active: true,
				showHeader: true,
				onStatusChange
			}
		});

		const root = screen.getByTestId('terminal-session');
		expect(root).toHaveAttribute('data-server-id', '7');
		expect(root).toHaveAttribute('data-active', 'true');
		expect(screen.getByText('app-01')).toBeInTheDocument();

		await fireEvent.click(screen.getByTestId('terminal-session-disconnect'));
		expect(onStatusChange).toHaveBeenCalledWith('disconnected');
		expect(screen.getByTestId('terminal-session-disconnected')).toBeInTheDocument();

		await fireEvent.click(screen.getByTestId('terminal-session-reconnect'));
		expect(onStatusChange).toHaveBeenCalledWith('connecting');
	});
});
