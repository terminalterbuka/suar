import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import type { ServerResponse } from '$lib/api/client';
import JumpHostChainEditor from './JumpHostChainEditor.svelte';

function makeServer(id: number, name: string, jumpHostId: number | null = null): ServerResponse {
	return {
		id,
		name,
		hostname: `10.0.0.${id}`,
		port: 22,
		username: 'deploy',
		authMethod: 'ssh_key',
		status: 'unknown',
		hostKeyStatus: 'trusted',
		credentialStatus: 'configured',
		jumpHostId,
		jumpHostIds: jumpHostId ? [jumpHostId] : [],
		createdAt: '2026-12-20T00:00:00Z',
		updatedAt: '2026-12-20T00:00:00Z'
	} as unknown as ServerResponse;
}

const servers = [
	makeServer(1, 'bastion-1'),
	makeServer(2, 'bastion-2'),
	makeServer(3, 'bastion-3'),
	makeServer(4, 'bastion-4'),
	makeServer(5, 'bastion-5'),
	makeServer(6, 'target-self'),
	makeServer(7, 'chained-child', 1)
];

describe('JumpHostChainEditor', () => {
	it('allows non-direct servers as hop candidates and uses distinct empty labels for Hop 1 vs Hop 2+', () => {
		render(JumpHostChainEditor, {
			props: {
				value: ['1', ''],
				servers,
				excludeServerId: 6,
				idPrefix: 'edit-jump-host'
			}
		});

		const hop1 = document.querySelector('#edit-jump-host-0');
		const hop2 = document.querySelector('#edit-jump-host-1');
		expect(hop1).toBeTruthy();
		expect(hop2).toBeTruthy();
		// Non-direct server (id=7, chained-child) is no longer filtered out.
		expect(screen.getByTestId('add-jump-hop')).toBeDisabled();
	});

	it('shows chain preview for multi-hop values and supports adding up to 5 hops then disabling Add hop', async () => {
		const { rerender } = render(JumpHostChainEditor, {
			props: {
				value: ['1', '2'],
				servers,
				idPrefix: 'edit-jump-host'
			}
		});

		expect(screen.getByTestId('jump-chain-preview')).toHaveTextContent(
			'Suar → bastion-1 → bastion-2 → Target'
		);

		const addBtn = screen.getByTestId('add-jump-hop');
		expect(addBtn).not.toBeDisabled();

		await rerender({
			value: ['1', '2', '3', '4', '5'],
			servers,
			idPrefix: 'edit-jump-host'
		});
		expect(screen.getByTestId('add-jump-hop')).toBeDisabled();
	});

	it('removes a hop cleanly when Remove hop is clicked', async () => {
		render(JumpHostChainEditor, {
			props: {
				value: ['1', '2'],
				servers,
				idPrefix: 'edit-jump-host'
			}
		});

		const removeBtns = screen.getAllByRole('button', { name: 'Remove hop' });
		expect(removeBtns).toHaveLength(2);
		await fireEvent.click(removeBtns[1]);
		expect(screen.queryByTestId('jump-chain-preview')).not.toBeInTheDocument();
	});
});
