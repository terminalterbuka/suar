export const DOCS_BASE_URL = 'https://suar.terminalterbuka.com/docs';

export const DOCS_URLS = {
	overview: `${DOCS_BASE_URL}/`,
	installation: `${DOCS_BASE_URL}/installation/`,
	configuration: `${DOCS_BASE_URL}/configuration/`,
	upgrading: `${DOCS_BASE_URL}/upgrading/`,
	mcp: `${DOCS_BASE_URL}/mcp/`,
	oidc: `${DOCS_BASE_URL}/oidc/`,
	backupRestore: `${DOCS_BASE_URL}/backup-restore/`,
	incidentOperations: `${DOCS_BASE_URL}/incident-operations/`,
	alertsRouting: `${DOCS_BASE_URL}/alerts-routing/`
} as const;

export type DocsUrlKey = keyof typeof DOCS_URLS;
