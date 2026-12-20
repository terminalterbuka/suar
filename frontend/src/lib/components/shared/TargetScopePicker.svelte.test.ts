import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import TargetScopePicker from './TargetScopePicker.svelte';

describe('TargetScopePicker', () => {
	const scopeTypeOptions = [
		{ value: 'all', label: 'All servers' },
		{ value: 'group', label: 'Group' },
		{ value: 'server', label: 'Server' }
	];

	it('hides target selector when scopeType is all', () => {
		render(TargetScopePicker, {
			scopeTypeId: 'scope-type',
			scopeTargetId: 'scope-target',
			scopeTypeOptions,
			scopeType: 'all',
			targetLabel: 'Group',
			targetOptions: [{ value: '1', label: 'prod' }],
			targetValue: '',
			onScopeTypeChange: vi.fn(),
			onTargetChange: vi.fn()
		});

		expect(screen.getByTestId('target-scope-picker')).toBeInTheDocument();
		expect(screen.queryByLabelText('Group')).toBeNull();
	});

	it('renders loading, error retry, and target selector states', async () => {
		const onRetry = vi.fn();
		const { rerender } = render(TargetScopePicker, {
			scopeTypeId: 'scope-type',
			scopeTargetId: 'scope-target',
			scopeTypeOptions,
			scopeType: 'group',
			targetLabel: 'Group',
			targetOptions: [],
			targetValue: '',
			loading: true,
			onScopeTypeChange: vi.fn(),
			onTargetChange: vi.fn(),
			onRetry
		});

		expect(screen.getByText('Loading options…')).toBeInTheDocument();

		await rerender({ loading: false, error: 'Failed to load groups' });
		expect(screen.getByText('Failed to load groups')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(onRetry).toHaveBeenCalledTimes(1);

		await rerender({
			loading: false,
			error: null,
			targetOptions: [{ value: '42', label: 'prod-web' }]
		});
		expect(screen.getByLabelText('Group')).toBeInTheDocument();
	});
});
