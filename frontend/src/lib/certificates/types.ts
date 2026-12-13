export type CertificateStatus = 'pending' | 'valid' | 'expiring' | 'expired' | 'error';

export interface Certificate {
	id: number;
	name: string;
	host: string;
	port: number;
	sni: string | null;
	serverId: number | null;
	serverName: string | null;
	enabled: boolean;
	warningDays: number;
	criticalDays: number;
	status: CertificateStatus;
	subject: string | null;
	issuer: string | null;
	sans: string[];
	notBefore: string | null;
	notAfter: string | null;
	daysRemaining: number | null;
	chainValid: boolean | null;
	fingerprintSha256: string | null;
	lastError: string | null;
	lastCheckedAt: string | null;
	lastAlertState: string | null;
	lastAlertedAt: string | null;
	createdAt: string;
	updatedAt: string;
}

export interface CertificateSummary {
	total: number;
	valid: number;
	expiring: number;
	expired: number;
	error: number;
	pending: number;
}

export interface CertificateListResponse {
	summary: CertificateSummary;
	certificates: Certificate[];
}

export interface CreateCertificateInput {
	name: string;
	host: string;
	port?: number;
	sni?: string | null;
	serverId?: number | null;
	enabled?: boolean;
	warningDays?: number;
	criticalDays?: number;
}

export interface UpdateCertificateInput {
	name?: string;
	host?: string;
	port?: number;
	sni?: string | null;
	serverId?: number | null;
	enabled?: boolean;
	warningDays?: number;
	criticalDays?: number;
}
