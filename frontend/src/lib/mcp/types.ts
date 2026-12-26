export interface MCPScopeDescriptor {
	scope: string;
	label: string;
	description: string;
	default: boolean;
	mutating: boolean;
}

export interface MCPToolDetail {
	name: string;
	scope?: string;
	description: string;
	mutating?: boolean;
}

export interface MCPStatusResponse {
	enabled: boolean;
	rate_limit_rpm: number;
	available_scopes?: MCPScopeDescriptor[];
	available_tools: string[];
	tool_details?: MCPToolDetail[];
}

export interface MCPTokenRecord {
	id: number;
	user_id: number;
	name: string;
	token_prefix: string;
	scopes?: string[];
	allowed_tools?: string[] | null;
	expires_at: string;
	last_used_at?: string | null;
	last_used_ip?: string | null;
	revoked_at?: string | null;
	created_at: string;
}

export interface CreateMCPTokenInput {
	name: string;
	expires_in_days: number;
	scopes?: string[];
	allowed_tools?: string[];
}

export interface CreateMCPTokenResponse {
	token: string;
	token_info: MCPTokenRecord;
}
