export interface AuditEventRecord {
	id: number;
	userId: number | null;
	username: string | null;
	userRole: string | null;
	action: string;
	resourceType: string;
	resourceId: number | null;
	outcome: string;
	correlationId: string;
	metadata: Record<string, unknown> | null;
	createdAt: string;
}

export interface AuditPagination {
	page: number;
	pageSize: number;
	total: number;
	totalPages: number;
}

export interface AuditFilterUser {
	id: number;
	username: string;
	role: string;
}

export interface AuditFiltersMetadata {
	actions: string[];
	users: AuditFilterUser[];
}

export interface AuditEventsResponse {
	items: AuditEventRecord[];
	pagination: AuditPagination;
	filters: AuditFiltersMetadata;
}

export interface AuditQueryParams {
	q?: string;
	action?: string;
	userId?: number;
	from?: string;
	to?: string;
	page?: number;
	pageSize?: number;
}
