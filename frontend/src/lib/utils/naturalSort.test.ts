import { describe, expect, it } from 'vitest';
import { compareNatural } from './naturalSort';

describe('compareNatural', () => {
	it('sorts IPv4 addresses in natural numeric order', () => {
		const ips = [
			'10.8.50.16',
			'10.8.50.2',
			'10.8.50.34',
			'10.8.50.35',
			'10.8.50.4',
			'10.8.50.42',
			'10.8.50.50',
			'10.8.50.51'
		];
		expect([...ips].sort(compareNatural)).toEqual([
			'10.8.50.2',
			'10.8.50.4',
			'10.8.50.16',
			'10.8.50.34',
			'10.8.50.35',
			'10.8.50.42',
			'10.8.50.50',
			'10.8.50.51'
		]);
	});

	it('sorts numbered hostnames case-insensitively', () => {
		const hosts = ['web-10', 'Web-2', 'web-1', 'app-02', 'App-1'];
		expect([...hosts].sort(compareNatural)).toEqual([
			'App-1',
			'app-02',
			'web-1',
			'Web-2',
			'web-10'
		]);
	});
});
